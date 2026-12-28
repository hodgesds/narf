// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Navi22 VCN 3.0 media engines: both decode/encode instances and the JPEG
//! 3.0 decoder. Sources: Linux vcn_v3_0.c (`vcn_v3_0_start`, `_stop`,
//! `_mc_resume`, `_disable_clock_gating`, `_disable_static_power_gating`),
//! vcn_v2_0.c ring emitters reused by VCN 3.0, amdgpu_vcn.c (`sw_init`,
//! ring/IB tests), jpeg_v3_0.c, nbio_v2_3.c and vcn_3_0_0_{offset,sh_mask}.h.
//!
//! Power policy: like Linux on GC 10.3.2 (`AMD_PG_SUPPORT_VCN_DPG` with
//! PSP-loaded firmware), each instance starts in dynamic power gating with
//! an indirect register list that PSP writes into the instance's DPG SRAM
//! (`vcn_v3_0_start_dpg_mode`), leaving the firmware and stack windows for
//! PSP to fill in. On the RX 6750 XT the static path's direct writes to
//! those VCPU registers never take (they read back as all ones) and the
//! VCPU never boots. Encode needs the instance paused (`vcn_v3_0_pause_dpg_mode`);
//! idle work releases that pause after encode fences complete and stops
//! drained VCN instances after one second. JPEG has its own idle work, as
//! in Linux: one second after its ring drained it is stopped
//! (`jpeg_v3_0_stop`, UVDJ off with `AMD_PG_SUPPORT_JPEG`) and PMFW powers
//! it down (PowerDownJpeg), and its next use powers it up and restarts it. `amdgpu.rdna2_vcn_dpg=0` selects Linux's static path with
//! `AMD_PG_SUPPORT_VCN` clear instead: every tile powered on through PGFSM
//! and the registers written directly, clock gating as
//! `vcn_v3_0_disable_clock_gating` programs it. As in Linux the SMU boot
//! policy allows MM_DPM_PG (`AMD_PG_SUPPORT_VCN`/`_JPEG`), so the boot sends
//! PowerUpVcn and PowerUpJpeg before any write and the idle gates
//! PowerDownVcn and PowerDownJpeg (`sienna_cichlid_dpm_set_vcn_enable`,
//! `_jpeg_enable`); with
//! `amdgpu.rdna2_vcn_smu_pg=0` it stays off and nothing is sent, and a board
//! where it runs unannounced is refused before any write. Firmware images come from
//! the PSP-loaded TMR (`AMDGPU_FW_LOAD_PSP`). Client submissions use lent
//! MMHUB VMIDs; startup proofs use VMID0.
//!
//! Raphael's owner follows Linux's `pg_flags` under `amdgpu.pg_mask`
//! instead: DPG with `AMD_PG_SUPPORT_VCN_DPG`, otherwise the static path,
//! and the PGFSM steps of both blocks' static power gating ([`StaticPg`]).
//! Its `cg_flags` under `amdgpu.cg_mask` give the media clock gating
//! ([`Mgcg`]).
use crate::{
    amdgpu::AmdGpu, amdgpu_discovery as ip, amdgpu_fence_navi22 as fence, amdgpu_vram::Pool,
    amdgpu_vram::Reservation,
};
use core::sync::atomic::{fence as barrier, Ordering};
use narf_bus::{BusDeviceCap, MmioRegion};
use narf_capabilities::{Cap, CapError, CapOp, Write};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    Unsupported,
    Invalid,
    Busy,
    Allocation,
    Revoked,
    DeviceGone,
    Timeout,
    DataMismatch,
    /// The VCPU never reported after Linux's ten reset retries.
    BootFailed(u8),
    /// The SMU runs MM_DPM_PG: Linux would send PowerUpVcn first.
    PowerGated,
    Power(crate::amdgpu_smu_navi22::Error),
    /// SMU 13.0.5 (Raphael) refused or missed a VCN power message.
    Pmfw(crate::amdgpu_smu_raphael::Error),
    /// SMU 13.0.1/13.0.3 (Rembrandt) refused or missed a VCN power message.
    PmfwRembrandt(crate::amdgpu_smu_rembrandt::Error),
    /// The discovery harvest table could not be trusted.
    Harvest(ip::DiscoveryError),
    /// PSP refused the DPG register list (`amdgpu_vcn_psp_update_sram`).
    Sram(crate::amdgpu_psp_ring::Error),
}

/// Register offsets as (SOC15 BASE_IDX, dword), vcn_3_0_0_offset.h. JPEG 3.0
/// shares the VCN instance-0 register space (`JPEG_HWIP = VCN_HWIP`).
pub(crate) mod regs {
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct Reg(pub u8, pub u32);
    pub const PGFSM_CONFIG: Reg = Reg(1, 0x000); // linux: mmUVD_PGFSM_CONFIG
    pub const PGFSM_STATUS: Reg = Reg(1, 0x001); // linux: mmUVD_PGFSM_STATUS
    pub const POWER_STATUS: Reg = Reg(1, 0x004); // linux: mmUVD_POWER_STATUS
    pub const CC_UVD_HARVESTING: Reg = Reg(1, 0x007); // linux: mmCC_UVD_HARVESTING
    pub const JPEG_POWER_STATUS: Reg = Reg(1, 0x00a); // linux: mmUVD_JPEG_POWER_STATUS
    pub const DPG_LMA_CTL: Reg = Reg(1, 0x011); // linux: mmUVD_DPG_LMA_CTL
    pub const DPG_LMA_DATA: Reg = Reg(1, 0x012); // linux: mmUVD_DPG_LMA_DATA
    pub const DPG_LMA_MASK: Reg = Reg(1, 0x013); // linux: mmUVD_DPG_LMA_MASK
    pub const DPG_PAUSE: Reg = Reg(1, 0x014); // linux: mmUVD_DPG_PAUSE
    pub const SCRATCH2: Reg = Reg(1, 0x016); // linux: mmUVD_SCRATCH2
    pub const SCRATCH9: Reg = Reg(1, 0x01d); // linux: mmUVD_SCRATCH9
    pub const GFX10_ADDR_CONFIG: Reg = Reg(1, 0x04a); // linux: mmUVD_GFX10_ADDR_CONFIG
    pub const STATUS: Reg = Reg(1, 0x080); // linux: mmUVD_STATUS
    pub const SOFT_RESET: Reg = Reg(1, 0x084); // linux: mmUVD_SOFT_RESET
    pub const CGC_GATE: Reg = Reg(1, 0x088); // linux: mmUVD_CGC_GATE
    pub const GPCOM_VCPU_CMD: Reg = Reg(1, 0x08f); // linux: mmUVD_GPCOM_VCPU_CMD
    pub const GPCOM_VCPU_DATA0: Reg = Reg(1, 0x090); // linux: mmUVD_GPCOM_VCPU_DATA0
    pub const GPCOM_VCPU_DATA1: Reg = Reg(1, 0x091); // linux: mmUVD_GPCOM_VCPU_DATA1
    pub const CGC_CTRL: Reg = Reg(1, 0x08a); // linux: mmUVD_CGC_CTRL
    pub const SUVD_CGC_GATE: Reg = Reg(1, 0x08c); // linux: mmUVD_SUVD_CGC_GATE
    pub const SUVD_CGC_CTRL: Reg = Reg(1, 0x08e); // linux: mmUVD_SUVD_CGC_CTRL
    pub const SUVD_CGC_GATE2: Reg = Reg(1, 0x0ff); // linux: mmUVD_SUVD_CGC_GATE2
    pub const MASTINT_EN: Reg = Reg(1, 0x0a1); // linux: mmUVD_MASTINT_EN
    pub const CONTEXT_ID: Reg = Reg(1, 0x0a7); // linux: mmUVD_CONTEXT_ID
    pub const CONTEXT_ID2: Reg = Reg(1, 0x0a8); // linux: mmUVD_CONTEXT_ID2
    /// Encode ring 0 (general purpose) and ring 1 (low latency).
    // linux: mmUVD_RB_BASE_LO; mmUVD_RB_BASE_LO2
    pub const RB_BASE_LO: [Reg; 2] = [Reg(1, 0x0aa), Reg(1, 0x0af)];
    // linux: mmUVD_RB_BASE_HI; mmUVD_RB_BASE_HI2
    pub const RB_BASE_HI: [Reg; 2] = [Reg(1, 0x0ab), Reg(1, 0x0b0)];
    // linux: mmUVD_RB_SIZE; mmUVD_RB_SIZE2
    pub const RB_SIZE: [Reg; 2] = [Reg(1, 0x0ac), Reg(1, 0x0b1)];
    // linux: mmUVD_RB_RPTR; mmUVD_RB_RPTR2
    pub const RB_RPTR: [Reg; 2] = [Reg(1, 0x0ad), Reg(1, 0x0b2)];
    // linux: mmUVD_RB_WPTR; mmUVD_RB_WPTR2
    pub const RB_WPTR: [Reg; 2] = [Reg(1, 0x0ae), Reg(1, 0x0b3)];
    pub const RB_ARB_CTRL: Reg = Reg(1, 0x0c6); // linux: mmUVD_RB_ARB_CTRL
    pub const RBC_XX_IB_REG_CHECK: Reg = Reg(1, 0x26b); // linux: mmUVD_RBC_XX_IB_REG_CHECK
    pub const REG_XX_MASK: Reg = Reg(1, 0x26c); // linux: mmUVD_REG_XX_MASK
    pub const VCPU_CACHE_OFFSET0: Reg = Reg(1, 0x140); // linux: mmUVD_VCPU_CACHE_OFFSET0
    pub const VCPU_CACHE_SIZE0: Reg = Reg(1, 0x141); // linux: mmUVD_VCPU_CACHE_SIZE0
    pub const VCPU_CACHE_OFFSET1: Reg = Reg(1, 0x142); // linux: mmUVD_VCPU_CACHE_OFFSET1
    pub const VCPU_CACHE_SIZE1: Reg = Reg(1, 0x143); // linux: mmUVD_VCPU_CACHE_SIZE1
    pub const VCPU_CACHE_OFFSET2: Reg = Reg(1, 0x144); // linux: mmUVD_VCPU_CACHE_OFFSET2
    pub const VCPU_CACHE_SIZE2: Reg = Reg(1, 0x145); // linux: mmUVD_VCPU_CACHE_SIZE2
    pub const VCPU_NONCACHE_OFFSET0: Reg = Reg(1, 0x152); // linux: mmUVD_VCPU_NONCACHE_OFFSET0
    pub const VCPU_NONCACHE_SIZE0: Reg = Reg(1, 0x153); // linux: mmUVD_VCPU_NONCACHE_SIZE0
    pub const VCPU_CNTL: Reg = Reg(1, 0x156); // linux: mmUVD_VCPU_CNTL
    pub const MPC_CNTL: Reg = Reg(1, 0x2cc); // linux: mmUVD_MPC_CNTL
    pub const MPC_SET_MUXA0: Reg = Reg(1, 0x2ce); // linux: mmUVD_MPC_SET_MUXA0
    pub const MPC_SET_MUXB0: Reg = Reg(1, 0x2d0); // linux: mmUVD_MPC_SET_MUXB0
    pub const MPC_SET_MUX: Reg = Reg(1, 0x2d2); // linux: mmUVD_MPC_SET_MUX
    pub const RBC_RB_CNTL: Reg = Reg(1, 0x2de); // linux: mmUVD_RBC_RB_CNTL
    pub const RBC_RB_RPTR_ADDR: Reg = Reg(1, 0x2df); // linux: mmUVD_RBC_RB_RPTR_ADDR
    pub const RBC_RB_RPTR: Reg = Reg(1, 0x2e0); // linux: mmUVD_RBC_RB_RPTR
    pub const RBC_RB_WPTR: Reg = Reg(1, 0x2e1); // linux: mmUVD_RBC_RB_WPTR
    pub const RBC_RB_WPTR_CNTL: Reg = Reg(1, 0x2e6); // linux: mmUVD_RBC_RB_WPTR_CNTL
    pub const LMI_RBC_RB_BAR_LOW: Reg = Reg(1, 0x432); // linux: mmUVD_LMI_RBC_RB_64BIT_BAR_LOW
    pub const LMI_RBC_RB_BAR_HIGH: Reg = Reg(1, 0x433); // linux: mmUVD_LMI_RBC_RB_64BIT_BAR_HIGH
    pub const LMI_VCPU_NC0_BAR_LOW: Reg = Reg(1, 0x438); // linux: mmUVD_LMI_VCPU_NC0_64BIT_BAR_LOW
    /// linux: mmUVD_LMI_VCPU_NC0_64BIT_BAR_HIGH
    pub const LMI_VCPU_NC0_BAR_HIGH: Reg = Reg(1, 0x439);
    // linux: mmUVD_LMI_VCPU_CACHE_64BIT_BAR_LOW
    pub const LMI_VCPU_CACHE_BAR_LOW: Reg = Reg(1, 0x43c);
    // linux: mmUVD_LMI_VCPU_CACHE_64BIT_BAR_HIGH
    pub const LMI_VCPU_CACHE_BAR_HIGH: Reg = Reg(1, 0x43d);
    // linux: mmUVD_LMI_VCPU_CACHE1_64BIT_BAR_LOW
    pub const LMI_VCPU_CACHE1_BAR_LOW: Reg = Reg(1, 0x468);
    // linux: mmUVD_LMI_VCPU_CACHE1_64BIT_BAR_HIGH
    pub const LMI_VCPU_CACHE1_BAR_HIGH: Reg = Reg(1, 0x469);
    // linux: mmUVD_LMI_VCPU_CACHE2_64BIT_BAR_LOW
    pub const LMI_VCPU_CACHE2_BAR_LOW: Reg = Reg(1, 0x46c);
    // linux: mmUVD_LMI_VCPU_CACHE2_64BIT_BAR_HIGH
    pub const LMI_VCPU_CACHE2_BAR_HIGH: Reg = Reg(1, 0x46d);
    pub const LMI_CTRL2: Reg = Reg(1, 0x4a6); // linux: mmUVD_LMI_CTRL2
    pub const LMI_CTRL: Reg = Reg(1, 0x4a8); // linux: mmUVD_LMI_CTRL
    pub const LMI_STATUS: Reg = Reg(1, 0x4a9); // linux: mmUVD_LMI_STATUS
    pub const LMI_RBC_RB_VMID: Reg = Reg(1, 0x4b0); // linux: mmUVD_LMI_RBC_RB_VMID
    /// linux: mmUVD_LMI_RBC_RB_VMID
    pub const LAST1: u32 = 0x4b0;
    // JPEG 3.0, BASE_IDX 0 of VCN instance 0.
    pub const JPEG_PITCH: Reg = Reg(0, 0x09f); // linux: mmUVD_JPEG_PITCH
    /// linux: mmJPEG_DEC_GFX10_ADDR_CONFIG
    pub const JPEG_DEC_GFX10_ADDR_CONFIG: Reg = Reg(0, 0x0a6);
    // linux: mmJPEG_ENC_GFX10_ADDR_CONFIG
    pub const JPEG_ENC_GFX10_ADDR_CONFIG: Reg = Reg(0, 0x0ec);
    pub const JRBC_RB_WPTR: Reg = Reg(0, 0x100); // linux: mmUVD_JRBC_RB_WPTR
    pub const JRBC_RB_CNTL: Reg = Reg(0, 0x101); // linux: mmUVD_JRBC_RB_CNTL
    pub const JRBC_RB_RPTR: Reg = Reg(0, 0x10a); // linux: mmUVD_JRBC_RB_RPTR
    pub const JRBC_RB_SIZE: Reg = Reg(0, 0x113); // linux: mmUVD_JRBC_RB_SIZE
    pub const LMI_JRBC_RB_VMID: Reg = Reg(0, 0x150); // linux: mmUVD_LMI_JRBC_RB_VMID
    pub const LMI_JRBC_RB_BAR_LOW: Reg = Reg(0, 0x166); // linux: mmUVD_LMI_JRBC_RB_64BIT_BAR_LOW
    pub const LMI_JRBC_RB_BAR_HIGH: Reg = Reg(0, 0x167); // linux: mmUVD_LMI_JRBC_RB_64BIT_BAR_HIGH
    pub const JMI_CNTL: Reg = Reg(0, 0x192); // linux: mmUVD_JMI_CNTL
    pub const JPEG_SYS_INT_EN: Reg = Reg(0, 0x1c1); // linux: mmJPEG_SYS_INT_EN
    pub const JPEG_CGC_GATE: Reg = Reg(0, 0x1e0); // linux: mmJPEG_CGC_GATE
    pub const JPEG_CGC_CTRL: Reg = Reg(0, 0x1e1); // linux: mmJPEG_CGC_CTRL
    pub const LAST0: u32 = 0x1e1; // linux: mmJPEG_CGC_CTRL
    /// gc_10_3_0_offset.h mmGB_ADDR_CONFIG, GC BASE_IDX 0.
    // linux-ctx: hdr=gc seg=0
    pub const GB_ADDR_CONFIG: u32 = 0x13de; // linux: mmGB_ADDR_CONFIG
    /// nbio_2_3_offset.h / nbio_v2_3.c, NBIO BASE_IDX 2.
    // linux-ctx: hdr=nbio seg=2
    pub const NBIO_DOORBELL_APER_EN: u32 = 0x0c0; // linux: mmRCC_DEV0_EPF0_RCC_DOORBELL_APER_EN
    pub const NBIO_CONFIG_MEMSIZE: u32 = 0x0c3; // linux: mmRCC_DEV0_EPF0_RCC_CONFIG_MEMSIZE
    /// linux: mmBIF_MMSCH0_DOORBELL_RANGE; mmBIF_MMSCH1_DOORBELL_RANGE
    pub const NBIO_MMSCH_DOORBELL_RANGE: [u32; 2] = [0x1d3, 0x1d8];
    pub const LAST_NBIO: u32 = 0x1d8; // linux: mmBIF_MMSCH1_DOORBELL_RANGE
}
// linux-ctx: reset
use regs::*;

/// Field values from vcn_3_0_0_sh_mask.h and amdgpu_vcn.h.
pub(crate) mod bits {
    // linux: n/a (literal `status & 2` in vcn_v3_0.c:vcn_v3_0_start)
    pub const VCPU_REPORT_BOOTED: u32 = 2;
    pub const STATUS_UVD_BUSY: u32 = 4; // linux: UVD_STATUS__UVD_BUSY
    /// `UVD_STATUS__IDLE` in the low three bits (stop path).
    pub const STATUS_IDLE: u32 = 2; // linux: UVD_STATUS__IDLE
    pub const VCPU_CLK_EN: u32 = 1 << 9; // linux: UVD_VCPU_CNTL__CLK_EN_MASK
    pub const VCPU_BLK_RST: u32 = 1 << 28; // linux: UVD_VCPU_CNTL__BLK_RST_MASK
    pub const MASTINT_VCPU_EN: u32 = 1 << 1; // linux: UVD_MASTINT_EN__VCPU_EN_MASK
    pub const LMI_CTRL2_STALL_ARB_UMC: u32 = 1 << 8; // linux: UVD_LMI_CTRL2__STALL_ARB_UMC_MASK
    pub const SOFT_RESET_LMI: u32 = 1 << 2; // linux: UVD_SOFT_RESET__LMI_SOFT_RESET_MASK
    pub const SOFT_RESET_LMI_UMC: u32 = 1 << 13; // linux: UVD_SOFT_RESET__LMI_UMC_SOFT_RESET_MASK
    pub const RB_ARB_VCPU_DIS: u32 = 1 << 3; // linux: UVD_RB_ARB_CTRL__VCPU_DIS_MASK
    /// WRITE_CLEAN_TIMER_EN | MASK_MC_URGENT | DATA_COHERENCY_EN |
    /// VCPU_DATA_COHERENCY_EN, OR-ed into UVD_LMI_CTRL.
    // linux: UVD_LMI_CTRL__WRITE_CLEAN_TIMER_EN_MASK | UVD_LMI_CTRL__MASK_MC_URGENT_MASK | UVD_LMI_CTRL__DATA_COHERENCY_EN_MASK | UVD_LMI_CTRL__VCPU_DATA_COHERENCY_EN_MASK
    pub const LMI_CTRL_SET: u32 = 0x0020_3100;
    pub const MPC_REPLACEMENT_MODE: u32 = 0x38; // linux: UVD_MPC_CNTL__REPLACEMENT_MODE_MASK
    /// VARA/VARB_1..4 = 1..4 and SET_0..2 = 0..2.
    // linux: (0x1 << UVD_MPC_SET_MUXA0__VARA_1__SHIFT) | (0x2 << UVD_MPC_SET_MUXA0__VARA_2__SHIFT) | (0x3 << UVD_MPC_SET_MUXA0__VARA_3__SHIFT) | (0x4 << UVD_MPC_SET_MUXA0__VARA_4__SHIFT)
    pub const MPC_MUX0: u32 = (1 << 6) | (2 << 12) | (3 << 18) | (4 << 24);
    // linux: (0x0 << UVD_MPC_SET_MUX__SET_0__SHIFT) | (0x1 << UVD_MPC_SET_MUX__SET_1__SHIFT) | (0x2 << UVD_MPC_SET_MUX__SET_2__SHIFT)
    pub const MPC_MUX: u32 = (1 << 3) | (2 << 6);
    /// Every PGFSM tile except UVDJ set to 1 (power on): the
    /// `!AMD_PG_SUPPORT_VCN` branch of `vcn_v3_0_disable_static_power_gating`.
    // linux: (1 << UVD_PGFSM_CONFIG__UVDM_PWR_CONFIG__SHIFT) | (1 << UVD_PGFSM_CONFIG__UVDU_PWR_CONFIG__SHIFT) | (1 << UVD_PGFSM_CONFIG__UVDF_PWR_CONFIG__SHIFT) | (1 << UVD_PGFSM_CONFIG__UVDC_PWR_CONFIG__SHIFT) | (1 << UVD_PGFSM_CONFIG__UVDB_PWR_CONFIG__SHIFT) | (1 << UVD_PGFSM_CONFIG__UVDIRL_PWR_CONFIG__SHIFT) | (1 << UVD_PGFSM_CONFIG__UVDLM_PWR_CONFIG__SHIFT) | (1 << UVD_PGFSM_CONFIG__UVDTD_PWR_CONFIG__SHIFT) | (1 << UVD_PGFSM_CONFIG__UVDTE_PWR_CONFIG__SHIFT) | (1 << UVD_PGFSM_CONFIG__UVDE_PWR_CONFIG__SHIFT) | (1 << UVD_PGFSM_CONFIG__UVDAB_PWR_CONFIG__SHIFT) | (1 << UVD_PGFSM_CONFIG__UVDATD_PWR_CONFIG__SHIFT) | (1 << UVD_PGFSM_CONFIG__UVDNA_PWR_CONFIG__SHIFT) | (1 << UVD_PGFSM_CONFIG__UVDNB_PWR_CONFIG__SHIFT)
    pub const PGFSM_ALL_ON: u32 = 0x1515_5555;
    // linux: n/a (literal 0x3F3FFFFF in vcn_v3_0_disable_static_power_gating)
    pub const PGFSM_STATUS_MASK: u32 = 0x3f3f_ffff;
    /// UVDM, UVDU and UVDLM set to 1 (on), every other tile except UVDJ to
    /// 2 (off): the `AMD_PG_SUPPORT_VCN` branch of
    /// `vcn_v3_0_disable_static_power_gating`.
    // linux: (1 << UVD_PGFSM_CONFIG__UVDM_PWR_CONFIG__SHIFT) | (1 << UVD_PGFSM_CONFIG__UVDU_PWR_CONFIG__SHIFT) | (2 << UVD_PGFSM_CONFIG__UVDF_PWR_CONFIG__SHIFT) | (2 << UVD_PGFSM_CONFIG__UVDC_PWR_CONFIG__SHIFT) | (2 << UVD_PGFSM_CONFIG__UVDB_PWR_CONFIG__SHIFT) | (2 << UVD_PGFSM_CONFIG__UVDIRL_PWR_CONFIG__SHIFT) | (1 << UVD_PGFSM_CONFIG__UVDLM_PWR_CONFIG__SHIFT) | (2 << UVD_PGFSM_CONFIG__UVDTD_PWR_CONFIG__SHIFT) | (2 << UVD_PGFSM_CONFIG__UVDTE_PWR_CONFIG__SHIFT) | (2 << UVD_PGFSM_CONFIG__UVDE_PWR_CONFIG__SHIFT) | (2 << UVD_PGFSM_CONFIG__UVDAB_PWR_CONFIG__SHIFT) | (2 << UVD_PGFSM_CONFIG__UVDATD_PWR_CONFIG__SHIFT) | (2 << UVD_PGFSM_CONFIG__UVDNA_PWR_CONFIG__SHIFT) | (2 << UVD_PGFSM_CONFIG__UVDNB_PWR_CONFIG__SHIFT)
    pub const PGFSM_VCN_PG_ON: u32 = 0x2a2a_9aa5;
    pub const PGFSM_VCN_PG_ON_STATUS: u32 = 0x2a2a_8aa0; // linux: UVD_PGFSM_STATUS__UVDM_UVDU_UVDLM_PWR_ON_3_0
    /// Every tile except UVDJ set to 2 (off), and the status that reports
    /// it: `vcn_v3_0_enable_static_power_gating`.
    // linux: (2 << UVD_PGFSM_CONFIG__UVDM_PWR_CONFIG__SHIFT) | (2 << UVD_PGFSM_CONFIG__UVDU_PWR_CONFIG__SHIFT) | (2 << UVD_PGFSM_CONFIG__UVDF_PWR_CONFIG__SHIFT) | (2 << UVD_PGFSM_CONFIG__UVDC_PWR_CONFIG__SHIFT) | (2 << UVD_PGFSM_CONFIG__UVDB_PWR_CONFIG__SHIFT) | (2 << UVD_PGFSM_CONFIG__UVDIRL_PWR_CONFIG__SHIFT) | (2 << UVD_PGFSM_CONFIG__UVDLM_PWR_CONFIG__SHIFT) | (2 << UVD_PGFSM_CONFIG__UVDTD_PWR_CONFIG__SHIFT) | (2 << UVD_PGFSM_CONFIG__UVDTE_PWR_CONFIG__SHIFT) | (2 << UVD_PGFSM_CONFIG__UVDE_PWR_CONFIG__SHIFT) | (2 << UVD_PGFSM_CONFIG__UVDAB_PWR_CONFIG__SHIFT) | (2 << UVD_PGFSM_CONFIG__UVDATD_PWR_CONFIG__SHIFT) | (2 << UVD_PGFSM_CONFIG__UVDNA_PWR_CONFIG__SHIFT) | (2 << UVD_PGFSM_CONFIG__UVDNB_PWR_CONFIG__SHIFT)
    pub const PGFSM_ALL_OFF: u32 = 0x2a2a_aaaa;
    /// UVD_POWER_STATUS bits cleared with PG disabled (POWER_STATUS, PG_EN).
    // linux: UVD_POWER_STATUS__UVD_PG_EN_MASK | UVD_POWER_STATUS__UVD_POWER_STATUS_MASK
    pub const POWER_STATUS_CLEAR: u32 = 0x103;
    /// DYN_CLOCK_MODE (VCN_MGCG) | CLK_GATE_DLY_TIMER 1 | CLK_OFF_DELAY 4.
    // linux: (1 << UVD_CGC_CTRL__DYN_CLOCK_MODE__SHIFT) | (1 << UVD_CGC_CTRL__CLK_GATE_DLY_TIMER__SHIFT) | (4 << UVD_CGC_CTRL__CLK_OFF_DELAY__SHIFT)
    pub const CGC_CTRL_DYN: u32 = 1 | (1 << 2) | (4 << 6);
    pub const CGC_DYN_CLOCK_MODE: u32 = 1; // linux: UVD_CGC_CTRL__DYN_CLOCK_MODE_MASK
    /// SYS..MMSCH gates of UVD_CGC_GATE cleared.
    // linux: UVD_CGC_GATE__SYS_MASK | UVD_CGC_GATE__UDEC_MASK | UVD_CGC_GATE__MPEG2_MASK | UVD_CGC_GATE__REGS_MASK | UVD_CGC_GATE__RBC_MASK | UVD_CGC_GATE__LMI_MC_MASK | UVD_CGC_GATE__LMI_UMC_MASK | UVD_CGC_GATE__IDCT_MASK | UVD_CGC_GATE__MPRD_MASK | UVD_CGC_GATE__MPC_MASK | UVD_CGC_GATE__LBSI_MASK | UVD_CGC_GATE__LRBBM_MASK | UVD_CGC_GATE__UDEC_RE_MASK | UVD_CGC_GATE__UDEC_CM_MASK | UVD_CGC_GATE__UDEC_IT_MASK | UVD_CGC_GATE__UDEC_DB_MASK | UVD_CGC_GATE__UDEC_MP_MASK | UVD_CGC_GATE__WCB_MASK | UVD_CGC_GATE__VCPU_MASK | UVD_CGC_GATE__MMSCH_MASK
    pub const CGC_GATE_ALL: u32 = 0x0017_ffff;
    /// UDEC_RE..MMSCH mode bits of UVD_CGC_CTRL.
    // linux: UVD_CGC_CTRL__UDEC_RE_MODE_MASK | UVD_CGC_CTRL__UDEC_CM_MODE_MASK | UVD_CGC_CTRL__UDEC_IT_MODE_MASK | UVD_CGC_CTRL__UDEC_DB_MODE_MASK | UVD_CGC_CTRL__UDEC_MP_MODE_MASK | UVD_CGC_CTRL__SYS_MODE_MASK | UVD_CGC_CTRL__UDEC_MODE_MASK | UVD_CGC_CTRL__MPEG2_MODE_MASK | UVD_CGC_CTRL__REGS_MODE_MASK | UVD_CGC_CTRL__RBC_MODE_MASK | UVD_CGC_CTRL__LMI_MC_MODE_MASK | UVD_CGC_CTRL__LMI_UMC_MODE_MASK | UVD_CGC_CTRL__IDCT_MODE_MASK | UVD_CGC_CTRL__MPRD_MODE_MASK | UVD_CGC_CTRL__MPC_MODE_MASK | UVD_CGC_CTRL__LBSI_MODE_MASK | UVD_CGC_CTRL__LRBBM_MODE_MASK | UVD_CGC_CTRL__WCB_MODE_MASK | UVD_CGC_CTRL__VCPU_MODE_MASK | UVD_CGC_CTRL__MMSCH_MODE_MASK
    pub const CGC_CTRL_MODES: u32 = 0xbfff_f800;
    // linux: UVD_SUVD_CGC_GATE__SRE_MASK | UVD_SUVD_CGC_GATE__SIT_MASK | UVD_SUVD_CGC_GATE__SMP_MASK | UVD_SUVD_CGC_GATE__SCM_MASK | UVD_SUVD_CGC_GATE__SDB_MASK | UVD_SUVD_CGC_GATE__SRE_H264_MASK | UVD_SUVD_CGC_GATE__SRE_HEVC_MASK | UVD_SUVD_CGC_GATE__SIT_H264_MASK | UVD_SUVD_CGC_GATE__SIT_HEVC_MASK | UVD_SUVD_CGC_GATE__SCM_H264_MASK | UVD_SUVD_CGC_GATE__SCM_HEVC_MASK | UVD_SUVD_CGC_GATE__SDB_H264_MASK | UVD_SUVD_CGC_GATE__SDB_HEVC_MASK | UVD_SUVD_CGC_GATE__SCLR_MASK | UVD_SUVD_CGC_GATE__ENT_MASK | UVD_SUVD_CGC_GATE__IME_MASK | UVD_SUVD_CGC_GATE__SIT_HEVC_DEC_MASK | UVD_SUVD_CGC_GATE__SIT_HEVC_ENC_MASK | UVD_SUVD_CGC_GATE__SITE_MASK | UVD_SUVD_CGC_GATE__SRE_VP9_MASK | UVD_SUVD_CGC_GATE__SCM_VP9_MASK | UVD_SUVD_CGC_GATE__SIT_VP9_DEC_MASK | UVD_SUVD_CGC_GATE__SDB_VP9_MASK | UVD_SUVD_CGC_GATE__IME_HEVC_MASK | UVD_SUVD_CGC_GATE__EFC_MASK | UVD_SUVD_CGC_GATE__SAOE_MASK | UVD_SUVD_CGC_GATE__SRE_AV1_MASK | UVD_SUVD_CGC_GATE__FBC_PCLK_MASK | UVD_SUVD_CGC_GATE__FBC_CCLK_MASK | UVD_SUVD_CGC_GATE__SCM_AV1_MASK | UVD_SUVD_CGC_GATE__SMPA_MASK
    pub const SUVD_CGC_GATE_ALL: u32 = 0xffff_bfff;
    // linux: UVD_SUVD_CGC_GATE2__MPBE0_MASK | UVD_SUVD_CGC_GATE2__MPBE1_MASK | UVD_SUVD_CGC_GATE2__SIT_AV1_MASK | UVD_SUVD_CGC_GATE2__SDB_AV1_MASK | UVD_SUVD_CGC_GATE2__MPC1_MASK
    pub const SUVD_CGC_GATE2_ALL: u32 = 0x1f;
    // linux: UVD_SUVD_CGC_CTRL__SRE_MODE_MASK | UVD_SUVD_CGC_CTRL__SIT_MODE_MASK | UVD_SUVD_CGC_CTRL__SMP_MODE_MASK | UVD_SUVD_CGC_CTRL__SCM_MODE_MASK | UVD_SUVD_CGC_CTRL__SDB_MODE_MASK | UVD_SUVD_CGC_CTRL__SCLR_MODE_MASK | UVD_SUVD_CGC_CTRL__ENT_MODE_MASK | UVD_SUVD_CGC_CTRL__IME_MODE_MASK | UVD_SUVD_CGC_CTRL__SITE_MODE_MASK | UVD_SUVD_CGC_CTRL__EFC_MODE_MASK | UVD_SUVD_CGC_CTRL__SAOE_MODE_MASK | UVD_SUVD_CGC_CTRL__SMPA_MODE_MASK | UVD_SUVD_CGC_CTRL__MPBE0_MODE_MASK | UVD_SUVD_CGC_CTRL__MPBE1_MODE_MASK | UVD_SUVD_CGC_CTRL__SIT_AV1_MODE_MASK | UVD_SUVD_CGC_CTRL__SDB_AV1_MODE_MASK | UVD_SUVD_CGC_CTRL__MPC1_MODE_MASK | UVD_SUVD_CGC_CTRL__FBC_PCLK_MASK | UVD_SUVD_CGC_CTRL__FBC_CCLK_MASK
    pub const SUVD_CGC_CTRL_MODES: u32 = 0x3003_ffbf;
    /// VCPU_LMI_WRITE_CLEAN | READ_CLEAN | WRITE_CLEAN | WRITE_CLEAN_RAW.
    // linux: UVD_LMI_STATUS__VCPU_LMI_WRITE_CLEAN_MASK | UVD_LMI_STATUS__READ_CLEAN_MASK | UVD_LMI_STATUS__WRITE_CLEAN_MASK | UVD_LMI_STATUS__WRITE_CLEAN_RAW_MASK
    pub const LMI_STATUS_CLEAN: u32 = 0xf;
    /// UMC_READ_CLEAN_RAW | UMC_WRITE_CLEAN_RAW.
    // linux: UVD_LMI_STATUS__UMC_READ_CLEAN_RAW_MASK | UVD_LMI_STATUS__UMC_WRITE_CLEAN_RAW_MASK
    pub const LMI_STATUS_UMC_CLEAN: u32 = 0x240;
    /// RB_BUFSZ 12 | RB_BLKSZ 1 | RB_NO_FETCH | RB_NO_UPDATE | RB_RPTR_WR_EN.
    // linux: (12 << UVD_RBC_RB_CNTL__RB_BUFSZ__SHIFT) | (1 << UVD_RBC_RB_CNTL__RB_BLKSZ__SHIFT) | (1 << UVD_RBC_RB_CNTL__RB_NO_FETCH__SHIFT) | (1 << UVD_RBC_RB_CNTL__RB_NO_UPDATE__SHIFT) | (1 << UVD_RBC_RB_CNTL__RB_RPTR_WR_EN__SHIFT)
    pub const RBC_RB_CNTL_IDLE: u32 = 12 | (1 << 8) | (1 << 16) | (1 << 24) | (1 << 28);
    pub const CC_UVD_DISABLE: u32 = 1 << 1; // linux: CC_UVD_HARVESTING__UVD_DISABLE_MASK
    pub const PGFSM_UVDJ_ON: u32 = 1 << 22; // linux: 1 << UVD_PGFSM_CONFIG__UVDJ_PWR_CONFIG__SHIFT
    pub const PGFSM_UVDJ_STATUS: u32 = 0x00c0_0000; // linux: UVD_PGFSM_STATUS__UVDJ_PWR_STATUS_MASK
    /// UVDJ set to 2 (off), and its status once off.
    pub const PGFSM_UVDJ_OFF: u32 = 2 << 22; // linux: 2 << UVD_PGFSM_CONFIG__UVDJ_PWR_CONFIG__SHIFT
    /// linux: UVD_JPEG_POWER_STATUS__JPEG_POWER_STATUS_MASK
    pub const JPEG_POWER_STATUS_MASK: u32 = 1;
    pub const JPEG_PG_MODE: u32 = 1 << 4; // linux: UVD_JPEG_POWER_STATUS__JPEG_PG_MODE_MASK
    /// DYN_CLOCK_MODE (JPEG_MGCG) | CLK_GATE_DLY_TIMER 1 | CLK_OFF_DELAY 4.
    // linux: (1 << JPEG_CGC_CTRL__DYN_CLOCK_MODE__SHIFT) | (1 << JPEG_CGC_CTRL__CLK_GATE_DLY_TIMER__SHIFT) | (4 << JPEG_CGC_CTRL__CLK_OFF_DELAY__SHIFT)
    pub const JPEG_CGC_CTRL_DYN: u32 = 1 | (1 << 1) | (4 << 5);
    pub const JPEG_CGC_DYN_CLOCK_MODE: u32 = 1; // linux: JPEG_CGC_CTRL__DYN_CLOCK_MODE_MASK
                                                // linux: JPEG_CGC_GATE__JPEG_DEC_MASK | JPEG_CGC_GATE__JPEG2_DEC_MASK | JPEG_CGC_GATE__JPEG_ENC_MASK | JPEG_CGC_GATE__JMCIF_MASK | JPEG_CGC_GATE__JRBBM_MASK
    pub const JPEG_CGC_GATE_ALL: u32 = 0x1f;
    /// JPEG_DEC | JPEG2_DEC | JMCIF | JRBBM mode bits.
    // linux: JPEG_CGC_CTRL__JPEG_DEC_MODE_MASK | JPEG_CGC_CTRL__JPEG2_DEC_MODE_MASK | JPEG_CGC_CTRL__JMCIF_MODE_MASK | JPEG_CGC_CTRL__JRBBM_MODE_MASK
    pub const JPEG_CGC_CTRL_MODES: u32 = 0x001b_0000;
    pub const JMI_SOFT_RESET: u32 = 1; // linux: UVD_JMI_CNTL__SOFT_RESET_MASK
    pub const JPEG_SYS_INT_DJRBC: u32 = 1 << 1; // linux: JPEG_SYS_INT_EN__DJRBC_MASK
                                                // DPG (vcn_v3_0_start_dpg_mode, _pause_dpg_mode, _stop_dpg_mode).
                                                // linux: UVD_POWER_STATUS__UVD_POWER_STATUS_MASK
    pub const POWER_STATUS_MASK: u32 = 3;
    pub const POWER_PG_MODE: u32 = 1 << 2; // linux: UVD_POWER_STATUS__UVD_PG_MODE_MASK
    pub const POWER_PG_EN: u32 = 1 << 8; // linux: UVD_POWER_STATUS__UVD_PG_EN_MASK
                                         // linux: UVD_POWER_STATUS__STALL_DPG_POWER_UP_MASK
    pub const POWER_STALL_DPG: u32 = 1 << 31;
    /// UVD_POWER_STATUS once a paused instance is powered back up.
    pub const POWER_UVDM_UVDU_ON: u32 = 2; // linux: UVD_PGFSM_CONFIG__UVDM_UVDU_PWR_ON
    /// The indicator set before the static path powers the tiles off.
    pub const POWER_TILES_OFF: u32 = 1; // linux: UVD_POWER_STATUS__UVD_POWER_STATUS_TILES_OFF
    pub const DPG_PAUSE_REQ: u32 = 1 << 2; // linux: UVD_DPG_PAUSE__NJ_PAUSE_DPG_REQ_MASK
    pub const DPG_PAUSE_ACK: u32 = 1 << 3; // linux: UVD_DPG_PAUSE__NJ_PAUSE_DPG_ACK_MASK
    /// PRB_TIMEOUT_VAL 0xff | CLK_EN, the DPG VCPU control word.
    // linux: (0xFF << UVD_VCPU_CNTL__PRB_TIMEOUT_VAL__SHIFT) | UVD_VCPU_CNTL__CLK_EN_MASK
    pub const VCPU_CNTL_DPG: u32 = (0xff << 20) | VCPU_CLK_EN;
    /// 0x8 | WRITE_CLEAN_TIMER_EN | REQ_MODE | CRC_RESET | MASK_MC_URGENT |
    /// DATA_COHERENCY_EN | VCPU_DATA_COHERENCY_EN | WRITE_CLEAN_TIMER 8 |
    /// 0x00100000, the DPG UVD_LMI_CTRL.
    // linux: 0x8 | UVD_LMI_CTRL__WRITE_CLEAN_TIMER_EN_MASK | UVD_LMI_CTRL__REQ_MODE_MASK | UVD_LMI_CTRL__CRC_RESET_MASK | UVD_LMI_CTRL__MASK_MC_URGENT_MASK | UVD_LMI_CTRL__DATA_COHERENCY_EN_MASK | UVD_LMI_CTRL__VCPU_DATA_COHERENCY_EN_MASK | (8 << UVD_LMI_CTRL__WRITE_CLEAN_TIMER__SHIFT) | 0x00100000L
    pub const LMI_CTRL_DPG: u32 = 0x0030_7308;
}
use bits::*;

/// VCN firmware command interface (amdgpu_vcn.h, vcn_v3_0.c internal regs).
pub(crate) mod cmd {
    /// `PACKET0(reg, 0)` (soc15d.h): type 0, one register.
    pub const fn packet0(reg: u32) -> u32 {
        reg & 0xffff // linux: n/a (PACKET0(reg, 0), soc15d.h)
    }
    pub const INTERNAL_CMD: u32 = 0x0f; // linux: mmUVD_GPCOM_VCPU_CMD_INTERNAL_OFFSET@vcn
    pub const INTERNAL_DATA0: u32 = 0x10; // linux: mmUVD_GPCOM_VCPU_DATA0_INTERNAL_OFFSET@vcn
    pub const INTERNAL_DATA1: u32 = 0x11; // linux: mmUVD_GPCOM_VCPU_DATA1_INTERNAL_OFFSET@vcn
    pub const INTERNAL_CONTEXT_ID: u32 = 0x27; // linux: mmUVD_CONTEXT_ID_INTERNAL_OFFSET@vcn
    pub const INTERNAL_NOP: u32 = 0x29; // linux: mmUVD_NO_OP_INTERNAL_OFFSET@vcn
    pub const INTERNAL_IB_SIZE: u32 = 0x25c; // linux: mmUVD_RBC_IB_SIZE_INTERNAL_OFFSET@vcn
    /// linux: mmUVD_LMI_RBC_IB_64BIT_BAR_LOW_INTERNAL_OFFSET@vcn
    pub const INTERNAL_IB_BAR_LOW: u32 = 0x3b4;
    // linux: mmUVD_LMI_RBC_IB_64BIT_BAR_HIGH_INTERNAL_OFFSET@vcn
    pub const INTERNAL_IB_BAR_HIGH: u32 = 0x3b5;
    pub const INTERNAL_IB_VMID: u32 = 0x431; // linux: mmUVD_LMI_RBC_IB_VMID_INTERNAL_OFFSET@vcn
    pub const INTERNAL_SCRATCH9: u32 = 0xc01d; // linux: mmUVD_SCRATCH9_INTERNAL_OFFSET@vcn
    pub const DEC_KMD: u32 = 0x8000_0000; // linux: VCN_DEC_KMD_CMD
    pub const DEC_FENCE: u32 = 0; // linux: VCN_DEC_CMD_FENCE
    pub const DEC_TRAP: u32 = 1; // linux: VCN_DEC_CMD_TRAP
    pub const DEC_PACKET_START: u32 = 0x0a; // linux: VCN_DEC_CMD_PACKET_START
    pub const DEC_PACKET_END: u32 = 0x0b; // linux: VCN_DEC_CMD_PACKET_END
    pub const ENC_NOP: u32 = 0; // linux: VCN_ENC_CMD_NO_OP
    pub const ENC_END: u32 = 1; // linux: VCN_ENC_CMD_END
    pub const ENC_IB: u32 = 2; // linux: VCN_ENC_CMD_IB
    pub const ENC_FENCE: u32 = 3; // linux: VCN_ENC_CMD_FENCE
    pub const ENC_TRAP: u32 = 4; // linux: VCN_ENC_CMD_TRAP
    /// jpeg_v3_0.c `mmUVD_JPEG_PITCH_INTERNAL_OFFSET`.
    pub const JPEG_INTERNAL_PITCH: u32 = 0x401f; // linux: mmUVD_JPEG_PITCH_INTERNAL_OFFSET@vcn
    /// `PACKETJ(0, 0, 0, PACKETJ_TYPE6)`, the JRBC NOP.
    pub const JPEG_NOP: u32 = 6 << 28; // linux: PACKETJ(0, 0, 0, PACKETJ_TYPE6)
}

/// `AMDGPU_NAVI10_DOORBELL64_VCN0_1 << 1`; vcn_v3_0_sw_init assigns the
/// decode ring `base + 8 * i` and encode ring j `base + 2 + j + 8 * i`, and
/// jpeg_v3_0_sw_init the JPEG ring `base + 1` (32-bit doorbells).
pub mod doorbell {
    pub const VCN_BASE: u32 = 0x188 << 1; // linux: AMDGPU_NAVI10_DOORBELL64_VCN0_1 << 1
    pub const fn dec(instance: u32) -> u32 {
        VCN_BASE + 8 * instance
    }
    pub const fn enc(instance: u32, ring: u32) -> u32 {
        VCN_BASE + 2 + ring + 8 * instance
    }
    pub const JPEG: u32 = VCN_BASE + 1;
    /// `BIF_MMSCH0_DOORBELL_RANGE.SIZE` programmed by vcn_doorbell_range.
    // linux: n/a (literal SIZE 8 in nbio_v2_3.c:nbio_v2_3_vcn_doorbell_range)
    pub const RANGE: u32 = 8;
}

// Per-instance VRAM: the VCPU BO (`amdgpu_vcn_sw_init` with PSP-loaded
// firmware: stack, context, then page-aligned fw_shared at the end), the
// three 512-dword rings (4 KiB with amdgpu_sched_hw_submission = 2),
// fence writeback and the IB-test buffers.
pub(crate) const STACK_SIZE: u32 = 128 << 10; // linux: AMDGPU_VCN_STACK_SIZE
pub(crate) const CONTEXT_SIZE: u32 = 512 << 10; // linux: AMDGPU_VCN_CONTEXT_SIZE
pub(crate) const STACK: u64 = 0; // linux: n/a (NARF BO layout; Linux PSP offset 0)
pub(crate) const CONTEXT: u64 = STACK + STACK_SIZE as u64;
pub(crate) const SHARED: u64 = CONTEXT + CONTEXT_SIZE as u64;
// linux: n/a (AMDGPU_GPU_PAGE_ALIGN(sizeof(struct amdgpu_fw_shared)) = 4096; struct not in probe)
pub(crate) const SHARED_SIZE: u32 = 4096;
/// The VCPU BO proper, the part `amdgpu_vcn_suspend` saves: stack, context
/// and fw_shared. The rings and buffers after it are reset at every start.
// linux: n/a (amdgpu_bo_size(vcpu_bo) with PSP load, amdgpu_vcn_sw_init)
pub(crate) const VCPU_BYTES: u64 = SHARED + SHARED_SIZE as u64;
/// Bytes copied per step of a save, between yields to the executor.
const SAVE_CHUNK: u64 = 64 << 10; // linux: n/a (NARF policy)
pub(crate) const DEC_RING: u64 = SHARED + SHARED_SIZE as u64;
pub(crate) const ENC_RING: [u64; 2] = [DEC_RING + 4096, DEC_RING + 8192];
pub(crate) const WB: u64 = DEC_RING + 12288;
/// Fence slots: decode, encode 0, encode 1. Shadow wptrs follow.
pub(crate) const FENCE: [u64; 3] = [WB, WB + 8, WB + 16];
pub(crate) const WPTR: [u64; 3] = [WB + 64, WB + 72, WB + 80];
pub(crate) const IB: u64 = WB + 4096;
/// Decode create/destroy IBs, then encode create/destroy IBs.
pub(crate) const IBS: [u64; 4] = [IB, IB + 0x100, IB + 0x200, IB + 0x300];
pub(crate) const MSG: [u64; 2] = [IB + 4096, IB + 8192];
pub(crate) const SESSION: u64 = IB + 12288;
/// `amdgpu_vcn_enc_ring_test_ib`: 128 KiB + one page session buffer.
// linux: n/a ((128 << 10) + AMDGPU_GPU_PAGE_SIZE, amdgpu_vcn_enc_ring_test_ib)
pub(crate) const SESSION_SIZE: u64 = (128 << 10) + 4096;
pub(crate) const INSTANCE_BYTES: u64 = SESSION + SESSION_SIZE;
// linux: n/a (roundup_pow_of_two(512 * 4 * 2), amdgpu_ring_init)
pub(crate) const RING_BYTES: u64 = 4096;
pub(crate) const RING_DW: u32 = (RING_BYTES / 4) as u32;
/// JPEG ring plus one writeback page for its shadow wptr.
pub(crate) const JPEG_BYTES: u64 = 2 * RING_BYTES;
/// amdgpu_fw_shared byte offsets (natural C layout, not packed).
pub(crate) mod shared {
    pub const PRESENT_FLAG_0: u64 = 0; // linux: n/a (offsetof amdgpu_fw_shared.present_flag_0)
    pub const RB_RPTR: u64 = 48; // linux: n/a (offsetof amdgpu_fw_shared.rb.rptr = 48)
    pub const RB_WPTR: u64 = 52; // linux: n/a (offsetof amdgpu_fw_shared.rb.wptr = 52)
    /// `smu_interface_info.smu_interface_type` and its padding, after
    /// `multi_queue` (57), `sw_ring` (65) and the 4-aligned `fw_log` (72).
    pub const SMU_INTERFACE_INFO: u64 = 88; // linux: n/a (offsetof amdgpu_fw_shared.smu_interface_info = 88)
    /// Dword holding pad1 and the multi_queue decode/encode-GP/encode-LL
    /// mode bytes (offsets 57, 58, 59).
    pub const QUEUE_MODES: u64 = 56; // linux: n/a (offsetof amdgpu_fw_shared.pad1 = 56)
    /// SW_RING | MULTI_QUEUE | FW_SHARED_FLAG_0_RB | SMU_VERSION_INFO.
    // linux: AMDGPU_VCN_SW_RING_FLAG | AMDGPU_VCN_MULTI_QUEUE_FLAG | AMDGPU_VCN_FW_SHARED_FLAG_0_RB | AMDGPU_VCN_SMU_VERSION_INFO_FLAG
    pub const PRESENT: u32 = (1 << 9) | (1 << 8) | (1 << 6) | (1 << 11);
    pub const RING_RESET: u32 = 1; // linux: FW_QUEUE_RING_RESET
    /// linux: n/a (multi_queue.decode_queue_mode at fw_shared byte 57 = QUEUE_MODES + 1)
    pub const DECODE_SHIFT: u32 = 8;
    // linux: n/a (encode_generalpurpose/lowlatency_queue_mode at bytes 58/59)
    pub const ENCODE_SHIFT: [u32; 2] = [16, 24];
}

/// Harvested VCN instances (bit i = instance i), `adev->vcn.harvest_config`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Harvest(pub u8);
impl Harvest {
    /// Discovery harvest-table mask plus `amdgpu_discovery_harvest_config_quirk`:
    /// these Navy Flounder revisions ship a harvest table missing VCN1.
    pub fn navi22(table: u8, revision: u8) -> Self {
        // linux: n/a (revision literals in amdgpu_discovery.c:amdgpu_discovery_harvest_config_quirk)
        let quirk = matches!(revision, 0xc1 | 0xc2 | 0xc3 | 0xc5 | 0xc7 | 0xcf | 0xdf);
        Self(table | if quirk { 2 } else { 0 }) // linux-lit: 2=AMDGPU_VCN_HARVEST_VCN1
    }
    /// Read the harvest table from the discovery copy at the top of VRAM.
    ///
    /// # Safety
    /// Single-CPU boot, caller exclusively owns the GPU's BAR0/BAR5 mappings
    /// and the VRAM index latch (the same contract as probe's discovery read).
    pub unsafe fn read(
        gpu: &AmdGpu,
        authority: &Cap<BusDeviceCap, Write>,
        revision: u8,
    ) -> Result<Self, Error> {
        let offset = gpu
            .vram
            .size
            .checked_sub(ip::DISCOVERY_TMR_OFFSET)
            .ok_or(Error::Invalid)?;
        let mut blob = alloc::vec::Vec::new();
        blob.try_reserve_exact(ip::DISCOVERY_TMR_SIZE)
            .map_err(|_| Error::Allocation)?;
        blob.resize(ip::DISCOVERY_TMR_SIZE, 0);
        let (fb, regs, size) = (gpu.fb_bar, gpu.regs, gpu.vram.size);
        authority
            .invoke(Op(|| {
                // SAFETY: forwarded exclusive mapping/index-latch ownership.
                let mut reader = unsafe { crate::amdgpu_vram_access::MmioReader::new(&fb, &regs) };
                crate::amdgpu_vram_access::read(&mut reader, size, offset, &mut blob)
            }))
            .map_err(|_| Error::Revoked)?
            .map_err(|_| Error::DeviceGone)?;
        let table = ip::parse_vcn_harvest(&blob).map_err(Error::Harvest)?;
        Ok(if gpu.chip.did == crate::amdgpu::NAVI22 {
            Self::navi22(table, revision)
        } else {
            Self(table)
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Layout {
    /// BAR5 byte bases of VCN BASE_IDX 0 and 1 per discovered instance.
    pub vcn: [Option<[u64; 2]>; 2],
    pub gc: u64,
    pub nbio: u64,
    /// HDP 5.0's bank; `None` on HDP 5.2.1, which has no read cache.
    /// Nonzero, so the option costs no space in a layout every register
    /// access copies.
    pub hdp: Option<core::num::NonZeroU64>,
    /// Instance 0's VCN (`UVD_HWIP`) version, which `vcn_v3_0` and
    /// `jpeg_v3_0` key their 3.1.x differences on.
    pub vcn_version: (u8, u8, u8),
}
fn vcn_bases(
    gpu: &AmdGpu,
    profile: &crate::amdgpu_rdna2::Profile,
    instance: u8,
) -> Result<[u64; 2], Error> {
    let mut found = gpu
        .ip_blocks
        .iter()
        .filter(|b| b.hw_id == ip::HW_ID_VCN && b.instance == instance);
    let block = found.next().ok_or(Error::Unsupported)?;
    if found.next().is_some()
        || block.num_bases < 2
        || !profile
            .vcn_versions
            .contains(&(block.major, block.minor, block.revision))
    {
        return Err(Error::Unsupported);
    }
    let mut bases = [0; 2];
    for (index, last) in [(0, LAST0), (1, LAST1)] {
        let base = u64::from(block.base_addrs[index]) * 4;
        if base
            .checked_add((u64::from(last) + 1) * 4)
            .is_none_or(|end| end > gpu.regs.len)
        {
            return Err(Error::Invalid);
        }
        bases[index] = base;
    }
    Ok(bases)
}
impl Layout {
    /// Resolve the instances in `instances` (bit mask) plus GC/NBIO/HDP.
    pub(crate) fn resolve(gpu: &AmdGpu, instances: u8) -> Result<Self, Error> {
        let profile = crate::amdgpu_rdna2::for_pci_id(gpu.chip.vid, gpu.chip.did)
            .ok_or(Error::Unsupported)?;
        if gpu.regs.len < 0x7f004 || instances & !3 != 0 {
            return Err(Error::Unsupported);
        }
        let bank = |id, versions: &[(u8, u8, u8)], index, last| {
            crate::amdgpu_psp_ring::bank(gpu, id, versions, index, last)
                .map_err(|_| Error::Unsupported)
        };
        let mut vcn = [None; 2];
        for (i, slot) in vcn.iter_mut().enumerate() {
            if instances & (1 << i) != 0 {
                *slot = Some(vcn_bases(gpu, profile, i as u8)?);
            }
        }
        Ok(Self {
            vcn,
            vcn_version: vcn_version(gpu)?,
            gc: bank(ip::HW_ID_GC, &[profile.gc_version], 0, GB_ADDR_CONFIG)?,
            nbio: bank(
                ip::HW_ID_NBIF,
                &[
                    (2, 3, 0),
                    (2, 3, 1),
                    (2, 3, 2),
                    (3, 3, 0),
                    (3, 3, 1),
                    (3, 3, 2),
                    (3, 3, 3),
                ],
                2,
                LAST_NBIO,
            )?,
            hdp: Some(
                core::num::NonZeroU64::new(bank(
                    ip::HW_ID_HDP,
                    &[(5, 0, 0), (5, 0, 1), (5, 0, 2), (5, 0, 3), (5, 0, 4)],
                    0,
                    0xd1, // linux-lit: 0xd1=mmHDP_READ_CACHE_INVALIDATE
                )?)
                .ok_or(Error::Unsupported)?,
            ),
        })
    }
    /// Raphael: its one VCN 3.1.2 (`vcn_v3_0`, `vcn_3_0_0_offset.h` like
    /// Navi22's), GC 10.3.6, NBIO 7.2 and HDP 5.2.0/5.2.1. NBIO 7.2's banks come
    /// back beside the layout: its single VCN doorbell range is GDC0's,
    /// through the PCIe port pair, where NBIO 2.3 has MMSCH ranges.
    pub(crate) fn resolve_raphael(
        gpu: &AmdGpu,
        instances: u8,
    ) -> Result<(Self, crate::amdgpu_nbio_v7_2::Banks), Error> {
        let profile = crate::amdgpu_rdna2::apu_for_pci_id(gpu.chip.vid, gpu.chip.did)
            .filter(|p| *p == &crate::amdgpu_rdna2::RAPHAEL)
            .ok_or(Error::Unsupported)?;
        if gpu.regs.len < 0x7f004 || instances != 1 {
            return Err(Error::Unsupported);
        }
        let bank = |id, versions: &[(u8, u8, u8)], index, last| {
            crate::amdgpu_psp_ring::bank(gpu, id, versions, index, last)
                .map_err(|_| Error::Unsupported)
        };
        bank(
            ip::HW_ID_HDP,
            crate::amdgpu_rdna2::RAPHAEL_HDP_VERSIONS,
            0,
            0,
        )?;
        let nbio = crate::amdgpu_nbio_v7_2::Banks::resolve(gpu).ok_or(Error::Unsupported)?;
        let layout = Self {
            vcn: [Some(vcn_bases(gpu, profile, 0)?), None],
            gc: bank(ip::HW_ID_GC, &[profile.gc_version], 0, GB_ADDR_CONFIG)?,
            nbio: nbio.bif,
            // amdgpu_device_invalidate_hdp skips native x86 APUs on either revision.
            hdp: None,
            vcn_version: vcn_version(gpu)?,
        };
        Ok((layout, nbio))
    }
    /// Rembrandt: GC 10.3.3 with `navi10_ih` on OSSSYS 5.0.x/5.2.x, NBIO 7.2 and
    /// HDP 5.2.1. One VCN 3.1.1 instance (`smu_interface_type` 1) with JPEG
    /// (`jpeg_v3_0`, no harvest read), as Raphael's 3.1.2 (`smu_interface_type`
    /// 2). `vcn_bases` checks the profile's `vcn_versions`, so the 3.1.1/3.1.2
    /// split is enforced there, not here.
    pub(crate) fn resolve_rembrandt(
        gpu: &AmdGpu,
        instances: u8,
    ) -> Result<(Self, crate::amdgpu_nbio_v7_2::Banks), Error> {
        let profile = crate::amdgpu_rdna2::apu_for_pci_id(gpu.chip.vid, gpu.chip.did)
            .filter(|p| *p == &crate::amdgpu_rdna2::REMBRANDT)
            .ok_or(Error::Unsupported)?;
        if gpu.regs.len < 0x7f004 || instances != 1 {
            return Err(Error::Unsupported);
        }
        let bank = |id, versions: &[(u8, u8, u8)], index, last| {
            crate::amdgpu_psp_ring::bank(gpu, id, versions, index, last)
                .map_err(|_| Error::Unsupported)
        };
        bank(ip::HW_ID_HDP, &[(5, 2, 1)], 0, 0)?;
        let nbio = crate::amdgpu_nbio_v7_2::Banks::resolve(gpu).ok_or(Error::Unsupported)?;
        let layout = Self {
            vcn: [Some(vcn_bases(gpu, profile, 0)?), None],
            gc: bank(ip::HW_ID_GC, &[profile.gc_version], 0, GB_ADDR_CONFIG)?,
            nbio: nbio.bif,
            hdp: None,
            vcn_version: vcn_version(gpu)?,
        };
        Ok((layout, nbio))
    }
    /// HDP 5.0's `HDP_READ_CACHE_INVALIDATE`, if this HDP has a read cache.
    pub(crate) fn hdp_invalidate(&self) -> Option<u64> {
        // linux-lit: 0xd1=mmHDP_READ_CACHE_INVALIDATE
        self.hdp.map(|hdp| hdp.get() + 0xd1 * 4)
    }
    /// A register whose all-ones read means the device is gone: HDP 5.0's
    /// invalidate, or NBIO's RCC_CONFIG_MEMSIZE where HDP has no read cache.
    pub(crate) fn liveness(&self) -> u64 {
        self.hdp_invalidate()
            .unwrap_or(self.nbio(NBIO_CONFIG_MEMSIZE))
    }
    /// `fw_shared->smu_interface_info.smu_interface_type` (`vcn_v3_0_sw_init`):
    /// 2 on VCN 3.1.2, 1 on 3.1.1, unset otherwise.
    pub(crate) fn smu_interface_type(&self) -> Option<u32> {
        match self.vcn_version {
            (3, 1, 2) => Some(2),
            (3, 1, 1) => Some(1),
            _ => None,
        }
    }
    /// Whether the VCN has a JPEG engine to drive ([`has_jpeg`]).
    pub(crate) fn has_jpeg(&self) -> bool {
        has_jpeg(self.vcn_version)
    }
    /// `jpeg_v3_0_early_init` reads `CC_UVD_HARVESTING` except on VCN
    /// 3.1.1/3.1.2.
    pub(crate) fn jpeg_reads_harvesting(&self) -> bool {
        !matches!(self.vcn_version, (3, 1, 1) | (3, 1, 2))
    }
    /// BAR5 byte address of `r` in VCN instance `i`. Instances are validated
    /// at construction; an unresolved instance maps to an unused zero base.
    pub(crate) fn reg(&self, i: usize, r: Reg) -> u64 {
        self.vcn[i].map_or(0, |b| b[r.0 as usize]) + u64::from(r.1) * 4
    }
    pub(crate) fn nbio(&self, reg: u32) -> u64 {
        self.nbio + u64::from(reg) * 4
    }
}

pub(crate) trait Io {
    fn read(&mut self, address: u64) -> u32;
    fn write(&mut self, address: u64, value: u32);
    fn read_memory(&mut self, map: MmioRegion, offset: u64) -> u32;
    fn write_memory(&mut self, map: MmioRegion, offset: u64, value: u32);
    /// Zero `len` bytes (dword multiple) at `offset` (`memset_io`).
    fn zero_memory(&mut self, map: MmioRegion, offset: u64, len: u64) {
        for at in (offset..offset + len).step_by(4) {
            self.write_memory(map, at, 0);
        }
    }
    /// 32-bit store to BAR2 dword `index` (`WDOORBELL32`).
    fn doorbell(&mut self, index: u32, value: u32);
    /// Read-driven register models can use a bounded number of cooperative
    /// polls instead of a wall-clock deadline. Real MMIO always uses time.
    #[cfg(feature = "kernel-test")]
    fn wait_poll_limit(&self) -> Option<u32> {
        None
    }
}
#[derive(Debug)]
pub(crate) struct Mmio {
    regs: MmioRegion,
    doorbells: MmioRegion,
}
impl Io for Mmio {
    fn read(&mut self, address: u64) -> u32 {
        // SAFETY: Layout bounds every VCN/GC/NBIO/HDP bank inside BAR5 and
        // this exclusive owner only calls this inside live PCI authority.
        let value = unsafe { self.regs.read32(address) };
        if value == u32::MAX {
            use core::fmt::Write;
            let _ = writeln!(
                narf_console::Writer,
                "amdgpu: VCN MMIO {address:#x} returned all ones"
            );
        }
        value
    }
    fn write(&mut self, address: u64, value: u32) {
        // SAFETY: same bounded exclusive register mapping and authority.
        unsafe { self.regs.write32(address, value) };
    }
    fn read_memory(&mut self, map: MmioRegion, offset: u64) -> u32 {
        // SAFETY: offsets are bounded by the owner's permanent reservation.
        unsafe { map.read32(offset) }
    }
    fn write_memory(&mut self, map: MmioRegion, offset: u64, value: u32) {
        // SAFETY: same retained reservation and dword-aligned bounded offset.
        unsafe { map.write32(offset, value) };
    }
    fn doorbell(&mut self, index: u32, value: u32) {
        let offset = u64::from(index) * 4;
        if offset + 4 <= self.doorbells.len {
            barrier(Ordering::SeqCst);
            // SAFETY: bounded inside the permanent UC doorbell page.
            unsafe { self.doorbells.write32(offset, value) };
            barrier(Ordering::SeqCst);
        }
    }
}
struct Op<F>(F);
impl<F: FnOnce() -> T, T> CapOp<BusDeviceCap, Write> for Op<F> {
    type Output = T;
    fn execute(self, _: &Cap<BusDeviceCap, Write>) -> Result<T, CapError> {
        Ok((self.0)())
    }
}
fn checked(value: u32) -> Result<u32, Error> {
    if value == u32::MAX {
        Err(Error::DeviceGone)
    } else {
        Ok(value)
    }
}
fn update<I: Io>(io: &mut I, address: u64, mask: u32, value: u32) -> Result<(), Error> {
    let old = checked(io.read(address))?;
    io.write(address, (old & !mask) | (value & mask));
    Ok(())
}
/// Linux uses WREG32_P for VCPU_CNTL, preserving all unselected bits even
/// when the register reads all ones. That control word alone cannot prove
/// removal: verify NBIO's memory-size and aperture registers before accepting
/// it. GC registers themselves can return all ones while GFXOFF is active.
fn update_vcpu<I: Io>(
    io: &mut I,
    layout: Layout,
    instance: usize,
    mask: u32,
    value: u32,
) -> Result<(), Error> {
    let address = layout.reg(instance, VCPU_CNTL);
    let old = io.read(address);
    if old == u32::MAX {
        if checked(io.read(layout.nbio(NBIO_CONFIG_MEMSIZE)))? == 0 {
            return Err(Error::Invalid);
        }
        if checked(io.read(layout.nbio(NBIO_DOORBELL_APER_EN)))? & 1 == 0 {
            return Err(Error::Invalid);
        }
    }
    io.write(address, (old & !mask) | (value & mask));
    Ok(())
}
async fn delay(us: u64) {
    narf_time::SleepUntil::new(narf_time::Deadline::after_us(us).as_instant()).await;
}
/// `vcn_v3_0_enable_clock_gating`: DYN_CLOCK_MODE only with
/// `AMD_CG_SUPPORT_VCN_MGCG` ([`cgc_ctrl`]).
fn enable_clock_gating<I: Io>(io: &mut I, l: Layout, i: usize, mgcg: bool) -> Result<(), Error> {
    let r = |x: Reg| l.reg(i, x);
    let ctrl = checked(io.read(r(CGC_CTRL)))?;
    io.write(r(CGC_CTRL), ctrl | cgc_ctrl(mgcg));
    update(io, r(CGC_CTRL), CGC_CTRL_MODES, CGC_CTRL_MODES)?;
    update(
        io,
        r(SUVD_CGC_CTRL),
        SUVD_CGC_CTRL_MODES,
        SUVD_CGC_CTRL_MODES,
    )
}
/// CPU VRAM writes leave the HDP write cache before an engine fetches them.
fn flush<I: Io>(io: &mut I, l: Layout) {
    barrier(Ordering::SeqCst);
    // linux: n/a (MMIO_REG_HOLE_OFFSET write, amdgpu_hdp_generic_flush)
    io.write(0x7f000, 0);
    io.read(l.nbio(NBIO_CONFIG_MEMSIZE));
    barrier(Ordering::SeqCst);
}
/// HDP read-cache invalidate before the CPU samples engine writes.
fn invalidate<I: Io>(io: &mut I, l: Layout) {
    if let Some(invalidate) = l.hdp_invalidate() {
        io.write(invalidate, 1);
        io.read(invalidate);
    }
    barrier(Ordering::SeqCst);
}
/// Whether a VCN of discovered `version` has a JPEG engine.
/// `amdgpu_discovery_set_mm_ip_blocks` adds `jpeg_v3_0` beside `vcn_v3_0`
/// for UVD 3.0.0, 3.0.2, 3.0.16, 3.1.1 and 3.1.2, but not for Beige Goby's
/// (Navi24) 3.0.33. Discovery compares the revision without its
/// encode/decode capability bits [7:6], as here.
pub(crate) fn has_jpeg((major, minor, revision): (u8, u8, u8)) -> bool {
    matches!(
        (major, minor, revision & 0x3f),
        (3, 0, 0) | (3, 0, 2) | (3, 0, 16) | (3, 1, 1) | (3, 1, 2)
    )
}
/// Instance 0's discovered VCN version.
fn vcn_version(gpu: &AmdGpu) -> Result<(u8, u8, u8), Error> {
    gpu.ip_blocks
        .iter()
        .find(|b| b.hw_id == ip::HW_ID_VCN && b.instance == 0)
        .map(|b| (b.major, b.minor, b.revision))
        .ok_or(Error::Unsupported)
}
/// Claim `index`'s doorbells for VCN instance `i` (and JPEG, on instance 0):
/// `nbio_v2_3_vcn_doorbell_range` on NBIO 2.3's MMSCH range, or on NBIO 7.2
/// `nbio_v7_2_vcn_doorbell_range`'s single GDC0 range through the port pair,
/// under the index latch the display clock manager shares. Both claim eight.
fn vcn_doorbell_range<I: Io>(
    io: &mut I,
    l: Layout,
    nbio_v7_2: Option<crate::amdgpu_nbio_v7_2::Banks>,
    i: usize,
    index: u32,
) -> Result<(), Error> {
    let Some(banks) = nbio_v7_2 else {
        // nbio_v2_3_vcn_doorbell_range: OFFSET[11:2] = index, SIZE 8.
        return update(
            io,
            l.nbio(NBIO_MMSCH_DOORBELL_RANGE[i]),
            // linux-lit: 0x001f_0ffc=BIF_MMSCH0_DOORBELL_RANGE__OFFSET_MASK | BIF_MMSCH0_DOORBELL_RANGE__SIZE_MASK
            0x001f_0ffc,
            // linux-lit: 2=BIF_MMSCH0_DOORBELL_RANGE__OFFSET__SHIFT; 0xffc=BIF_MMSCH0_DOORBELL_RANGE__OFFSET_MASK; 16=BIF_MMSCH0_DOORBELL_RANGE__SIZE__SHIFT
            ((index << 2) & 0xffc) | (doorbell::RANGE << 16),
        )
        .map(|_| ());
    };
    if i != 0 {
        return Err(Error::Unsupported);
    }
    use crate::amdgpu_nbio_v7_2 as nbio;
    let address = banks
        .port_address(nbio::GDC0_VCN0_DOORBELL_RANGE)
        .ok_or(Error::Invalid)?;
    let (port_index, data) = banks.port_pair();
    crate::amdgpu_smn::with_latch(|| {
        io.write(port_index, address);
        io.read(port_index);
        let old = checked(io.read(data))?;
        io.write(port_index, address);
        io.read(port_index);
        io.write(data, nbio::vcn_doorbell_range(old, Some(index)));
        io.read(data);
        Ok(())
    })
}
/// `adev->usec_timeout` (100 ms) for register waits and ring tests.
pub(crate) const REG_TIMEOUT_MS: u64 = 100; // linux: n/a (adev->usec_timeout)
/// `AMDGPU_IB_TEST_TIMEOUT` (1 s), used for multimedia rings on bare metal.
// linux: n/a (AMDGPU_IB_TEST_TIMEOUT = msecs_to_jiffies(1000))
pub(crate) const FENCE_TIMEOUT_MS: u64 = 1000;

/// `vcn_v3_0_start` VCPU boot loop bounds: 10 resets, 100 samples of
/// UVD_STATUS 10 ms apart per attempt, 10 ms around each BLK_RST toggle.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Timing {
    pub retries: u32,
    pub polls: u32,
    pub poll_us: u64,
    pub reset_us: u64,
}
// linux: n/a (loop literals in vcn_v3_0.c:vcn_v3_0_start)
pub(crate) const LINUX_TIMING: Timing = Timing {
    retries: 10,
    polls: 100,
    poll_us: 10_000,
    reset_us: 10_000,
};

/// How `vcn_v3_0_start` brings an instance up.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StartMode {
    /// `AMD_PG_SUPPORT_VCN_DPG` with indirect SRAM, Linux's GC 10.3.2
    /// default: PSP programs the VCPU, LMI and cache-window registers from
    /// a register list, and VCN gates its own tiles dynamically.
    Dpg,
    /// The static path (VCN power gating off): every register written
    /// directly and the VCPU boot polled. PSP-protected registers make this
    /// fail on RX 6000 boards; kept for diagnosis.
    Static,
}
/// `amdgpu.rdna2_vcn_dpg`, set once from the boot options.
static DPG: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(true);
pub fn set_dpg(enabled: bool) {
    DPG.store(enabled, Ordering::Relaxed);
}
impl StartMode {
    /// `vcn_v3_0_start`'s choice under Linux's `pg_flags`.
    pub(crate) fn linux(pg_flags: u32) -> Self {
        if pg_flags & crate::amdgpu_navi22_gating::pg::VCN_DPG != 0 {
            Self::Dpg
        } else {
            Self::Static
        }
    }
}

/// The PGFSM power gating an owner applies around its engines' static
/// starts and stops (`vcn_v3_0_{disable,enable}_static_power_gating`,
/// `jpeg_v3_0_{disable,enable}_static_power_gating`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct StaticPg {
    /// `AMD_PG_SUPPORT_VCN`: the static start powers UVDM, UVDU and UVDLM on
    /// with UVD_PG_EN set, the other tiles off, and the static stop powers
    /// every tile off. Without it the start powers every tile on and the
    /// stop leaves them on.
    pub vcn: bool,
    /// The JPEG start powers UVDJ on.
    pub jpeg_on: bool,
    /// The JPEG stop powers UVDJ off.
    pub jpeg_off: bool,
}
impl StaticPg {
    /// Navi22's fixed policy, which every discrete owner takes: the static
    /// path with `AMD_PG_SUPPORT_VCN` clear, and `AMD_PG_SUPPORT_JPEG` as the
    /// Navi21-23 Linux flags carry it, so UVDJ is powered on at each JPEG
    /// start and off at each JPEG stop, the idle gate's included. (Navi24's
    /// flags lack it, and it has no JPEG owner.)
    pub(crate) const NAVI22: Self = Self {
        vcn: false,
        jpeg_on: true,
        jpeg_off: true,
    };
    /// Linux's `pg_flags`: `AMD_PG_SUPPORT_VCN`, and `AMD_PG_SUPPORT_JPEG`
    /// for both UVDJ steps.
    pub(crate) fn linux(pg_flags: u32) -> Self {
        use crate::amdgpu_navi22_gating::pg;
        let jpeg = pg_flags & pg::JPEG != 0;
        Self {
            vcn: pg_flags & pg::VCN != 0,
            jpeg_on: jpeg,
            jpeg_off: jpeg,
        }
    }
}

/// Linux's `AMD_CG_SUPPORT_VCN_MGCG` and `AMD_CG_SUPPORT_JPEG_MGCG`: whether
/// the starts and stops put the media clocks in dynamic mode
/// (`DYN_CLOCK_MODE` in UVD_CGC_CTRL and JPEG_CGC_CTRL). Linux's late init
/// skips VCN and JPEG (`amdgpu_device_set_cg_state`), so these steps are
/// all the media clock gating there is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Mgcg {
    pub vcn: bool,
    pub jpeg: bool,
}
impl Mgcg {
    /// The discrete owners' fixed policy: both set, as the Navi21, Navi22
    /// and Navi23 flags carry them. Navi24's lack JPEG_MGCG, and it has no
    /// JPEG owner ([`Layout::has_jpeg`]).
    pub(crate) const NAVI22: Self = Self {
        vcn: true,
        jpeg: true,
    };
    /// Linux's `cg_flags` (Raphael's, under `amdgpu.cg_mask`).
    pub(crate) fn linux(cg_flags: u64) -> Self {
        use crate::amdgpu_navi22_gating::cg;
        Self {
            vcn: cg_flags & cg::VCN_MGCG != 0,
            jpeg: cg_flags & cg::JPEG_MGCG != 0,
        }
    }
}
/// UVD_CGC_CTRL's DYN_CLOCK_MODE, CLK_GATE_DLY_TIMER and CLK_OFF_DELAY as
/// `vcn_v3_0_{disable,enable}_clock_gating` and `_clock_gating_dpg_mode`
/// set them: DYN_CLOCK_MODE only with `AMD_CG_SUPPORT_VCN_MGCG`.
const fn cgc_ctrl(mgcg: bool) -> u32 {
    if mgcg {
        CGC_CTRL_DYN
    } else {
        CGC_CTRL_DYN & !CGC_DYN_CLOCK_MODE
    }
}

/// `amdgpu_vcn_psp_update_sram`: PSP writes one instance's DPG register
/// list (offset/value pairs) into that instance's DPG SRAM.
pub(crate) trait SramLoader {
    async fn load_sram(&mut self, instance: usize, words: &[u32]) -> Result<(), Error>;
}
impl SramLoader for crate::amdgpu_psp_ring::Psp {
    async fn load_sram(&mut self, instance: usize, words: &[u32]) -> Result<(), Error> {
        use crate::amdgpu_psp_ring::Error as Psp;
        self.load_vcn_sram(instance, words)
            .await
            .map_err(|error| match error {
                Psp::Revoked => Error::Revoked,
                Psp::DeviceGone => Error::DeviceGone,
                other => Error::Sram(other),
            })
    }
}

/// `dpg_sram_bo`: 64 offset/value pairs (`64 * 2 * 4` bytes).
pub(crate) const DPG_SRAM_DW: usize = 128; // linux: n/a (64 * 2 * 4 bytes, amdgpu_vcn_sw_init)
                                           // linux: VCN_VID_SOC_ADDRESS_2_0; VCN1_VID_SOC_ADDRESS_3_0; VCN_AON_SOC_ADDRESS_2_0; VCN1_AON_SOC_ADDRESS_3_0
const DPG_SOC: [u32; 4] = [0x1fa00, 0x48200, 0x1f800, 0x48000];
// linux: VCN_VID_IP_ADDRESS_2_0; VCN_AON_IP_ADDRESS_2_0
const DPG_IP: [u32; 2] = [0, 0x30000];
/// `SOC15_DPG_MODE_OFFSET`: the VCN-internal dword offset of the register
/// at BAR byte address `address` (the discovery base plus the register).
pub(crate) fn dpg_offset(address: u64) -> u32 {
    let a = (address & 0xf_ffff) as u32;
    // Video ranges span 0x2600 bytes, always-on ranges 0x600; video wins.
    let ranges = [
        (DPG_SOC[0], 0x2600, DPG_IP[0]),
        (DPG_SOC[2], 0x600, DPG_IP[1]),
        (DPG_SOC[1], 0x2600, DPG_IP[0]),
        (DPG_SOC[3], 0x600, DPG_IP[1]),
    ];
    let internal = ranges
        .iter()
        .find(|&&(soc, len, _)| (soc..soc + len).contains(&a))
        .map_or(a, |&(soc, _, ip)| a - soc + ip);
    internal >> 2
}
/// The indirect DPG register list `WREG32_SOC15_DPG_MODE` accumulates.
struct DpgList {
    words: alloc::vec::Vec<u32>,
    layout: Layout,
    instance: usize,
}
impl DpgList {
    fn write(&mut self, reg: Reg, value: u32) {
        let offset = dpg_offset(self.layout.reg(self.instance, reg));
        self.words.extend_from_slice(&[offset, value]);
    }
}
/// `vcn_v3_0_start_dpg_mode`'s indirect writes (clock gating, VCPU, LMI,
/// MPC, `vcn_v3_0_mc_resume_dpg_mode` with PSP-loaded firmware, then the
/// VCPU release) for instance `i` whose VCPU BO starts at `base`.
pub(crate) fn dpg_list(
    layout: Layout,
    i: usize,
    base: u64,
    gb_addr_config: u32,
    mgcg: bool,
) -> alloc::vec::Vec<u32> {
    let mut l = DpgList {
        words: alloc::vec::Vec::with_capacity(DPG_SRAM_DW),
        layout,
        instance: i,
    };
    // vcn_v3_0_clock_gating_dpg_mode(sram_sel 0)
    l.write(CGC_CTRL, cgc_ctrl(mgcg));
    l.write(CGC_GATE, 0);
    l.write(SUVD_CGC_GATE, 1);
    l.write(SUVD_CGC_CTRL, 0);
    // enable VCPU clock (held in reset), disable master interrupt
    l.write(VCPU_CNTL, VCPU_CNTL_DPG | VCPU_BLK_RST);
    l.write(MASTINT_EN, 0);
    l.write(LMI_CTRL, LMI_CTRL_DPG);
    // linux-lit: 3=UVD_MPC_CNTL__REPLACEMENT_MODE__SHIFT
    l.write(MPC_CNTL, 2 << 3);
    l.write(MPC_SET_MUXA0, MPC_MUX0);
    l.write(MPC_SET_MUXB0, MPC_MUX0);
    l.write(MPC_SET_MUX, MPC_MUX);
    // mc_resume: PSP fills in the firmware and stack windows itself.
    for reg in [
        LMI_VCPU_CACHE_BAR_LOW,
        LMI_VCPU_CACHE_BAR_HIGH,
        VCPU_CACHE_OFFSET0,
        VCPU_CACHE_SIZE0,
        LMI_VCPU_CACHE1_BAR_LOW,
        LMI_VCPU_CACHE1_BAR_HIGH,
        VCPU_CACHE_OFFSET1,
    ] {
        l.write(reg, 0);
    }
    l.write(VCPU_CACHE_SIZE1, STACK_SIZE);
    let context = base + CONTEXT;
    l.write(LMI_VCPU_CACHE2_BAR_LOW, context as u32);
    l.write(LMI_VCPU_CACHE2_BAR_HIGH, (context >> 32) as u32);
    l.write(VCPU_CACHE_OFFSET2, 0);
    l.write(VCPU_CACHE_SIZE2, CONTEXT_SIZE);
    let shared_address = base + SHARED;
    l.write(LMI_VCPU_NC0_BAR_LOW, shared_address as u32);
    l.write(LMI_VCPU_NC0_BAR_HIGH, (shared_address >> 32) as u32);
    l.write(VCPU_NONCACHE_OFFSET0, 0);
    l.write(VCPU_NONCACHE_SIZE0, SHARED_SIZE);
    l.write(GFX10_ADDR_CONFIG, gb_addr_config);
    // linux: n/a (literals 0x10 and 0x3 in vcn_v3_0_start_dpg_mode)
    l.write(REG_XX_MASK, 0x10);
    l.write(RBC_XX_IB_REG_CHECK, 0x3);
    // enable LMI MC and UMC channels, unblock VCPU register access
    l.write(LMI_CTRL2, 0);
    l.write(RB_ARB_CTRL, 0);
    l.write(VCPU_CNTL, VCPU_CNTL_DPG);
    l.write(MASTINT_EN, MASTINT_VCPU_EN);
    // "add nop to workaround PSP size check"
    l.write(VCPU_CNTL, VCPU_CNTL_DPG);
    l.words
}

#[derive(Debug)]
pub(crate) struct Hw<I: Io> {
    pub io: I,
    pub authority: Cap<BusDeviceCap, Write>,
    pub layout: Layout,
}
impl<I: Io> Hw<I> {
    pub(crate) fn access<T>(
        &mut self,
        f: impl FnOnce(&mut I, Layout) -> Result<T, Error>,
    ) -> Result<T, Error> {
        let (io, layout) = (&mut self.io, self.layout);
        self.authority
            .invoke(Op(|| f(io, layout)))
            .map_err(|_| Error::Revoked)?
    }
    async fn poll<T>(
        &mut self,
        engine: fence::Engine,
        timeout_ms: u64,
        mut f: impl FnMut(&mut I, Layout) -> Result<Option<T>, Error>,
    ) -> Result<T, Error> {
        let deadline = narf_time::Deadline::after_ms(timeout_ms);
        #[cfg(feature = "kernel-test")]
        let poll_limit = self.io.wait_poll_limit();
        #[cfg(not(feature = "kernel-test"))]
        let poll_limit = None;
        fence::wait(engine, deadline, Error::Timeout, poll_limit, || {
            self.access(|io, l| f(io, l))
        })
        .await
    }
    /// `SOC15_WAIT_ON_RREG`: bounded wait for `(reg & mask) == value`.
    async fn wait_reg(
        &mut self,
        engine: fence::Engine,
        address: u64,
        value: u32,
        mask: u32,
    ) -> Result<(), Error> {
        self.poll(engine, REG_TIMEOUT_MS, |io, _| {
            Ok((checked(io.read(address))? & mask == value).then_some(()))
        })
        .await
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Kind {
    /// Decode RBC: PACKET0 pairs, NOP pairs, 16-dword commit alignment.
    Dec,
    /// Encode: one-dword commands, VCN_ENC_CMD_NO_OP, 64-dword alignment.
    Enc,
    /// JRBC: PACKETJ NOP pairs, 16-dword alignment.
    Jpeg,
}
/// One 4 KiB kernel ring. `wptr` is a dword index wrapped by `ptr_mask`
/// exactly like `amdgpu_ring_write`.
#[derive(Debug)]
pub(crate) struct Ring {
    pub base: u64,
    pub kind: Kind,
    pub doorbell: u32,
    /// Writeback dword mirroring the last committed wptr (`wptr_cpu_addr`).
    pub shadow: u64,
    /// DPG decode ring: the UVD_SCRATCH2 address and fw_shared `rb.wptr`
    /// offset that `vcn_v3_0_dec_ring_set_wptr` also writes, so firmware
    /// restores the wptr when it powers the instance back up.
    pub dpg_wptr: Option<(u64, u64)>,
    pub wptr: u32,
    pub seq: u32,
}
impl Ring {
    fn align(&self) -> u32 {
        if self.kind == Kind::Enc {
            64
        } else {
            16
        }
    }
    fn reset(&mut self) {
        self.wptr = 0;
    }
    /// Append one submission. The caller only submits to an idle ring, so
    /// the submission and its padding must fit without overtaking the engine.
    fn emit<I: Io>(&mut self, io: &mut I, map: MmioRegion, words: &[u32]) -> Result<(), Error> {
        if words.len() as u32 + self.align() > RING_DW {
            return Err(Error::Invalid);
        }
        for &word in words {
            io.write_memory(map, self.base + u64::from(self.wptr) * 4, word);
            self.wptr = (self.wptr + 1) % RING_DW;
        }
        Ok(())
    }
    /// `amdgpu_ring_commit`: pad with the ring's insert_nop, publish the
    /// shadow wptr, flush HDP and ring the 32-bit doorbell (`*_set_wptr`).
    fn commit<I: Io>(&mut self, io: &mut I, map: MmioRegion, l: Layout) {
        let align = self.align();
        let count = (align - (self.wptr % align)) % align;
        for i in 0..count {
            let word = match self.kind {
                Kind::Dec if i % 2 == 0 => cmd::packet0(cmd::INTERNAL_NOP),
                Kind::Jpeg if i % 2 == 0 => cmd::JPEG_NOP,
                Kind::Enc => cmd::ENC_NOP,
                // Second dword of a decode/JRBC NOP pair.
                _ => 0,
            };
            io.write_memory(map, self.base + u64::from(self.wptr) * 4, word);
            self.wptr = (self.wptr + 1) % RING_DW;
        }
        io.write_memory(map, self.shadow, self.wptr);
        if let Some((_, shared_wptr)) = self.dpg_wptr {
            io.write_memory(map, shared_wptr, self.wptr);
        }
        flush(io, l);
        if let Some((scratch2, _)) = self.dpg_wptr {
            io.write(scratch2, self.wptr);
        }
        io.doorbell(self.doorbell, self.wptr);
    }
    fn next_seq(&mut self) -> u32 {
        self.seq = self.seq.wrapping_add(1);
        self.seq
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum State {
    Prepared,
    /// Programming/booting this instance (cancellation leaves it here).
    Starting(u8),
    Running,
    Testing,
    Verified,
    Stopping,
    Stopped,
    Failed,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum JpegState {
    Absent,
    Prepared,
    Starting,
    Verified,
    Stopped,
    Failed,
}
/// Evidence from the VCN and JPEG owners.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Proof {
    /// Instances this owner programs (discovery minus harvest).
    pub instances: u8,
    /// VCPU boot attempt (1-based) that reported, per instance.
    pub booted: [u8; 2],
    pub dec_ring: [bool; 2],
    pub enc_ring: [[bool; 2]; 2],
    /// Last decode/encode IB-test fence sequence per instance.
    pub dec_ib: [u32; 2],
    pub enc_ib: [[u32; 2]; 2],
    pub jpeg_ring: bool,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Status {
    pub state: State,
    pub jpeg: JpegState,
    pub proof: Proof,
}

#[derive(Debug)]
pub(crate) struct Instance {
    pub memory: Reservation,
    pub dec: Ring,
    pub enc: [Ring; 2],
    pub engine: fence::Engine,
    /// The VCPU BO as `save_vcpu` copied it (`adev->vcn.inst[i].saved_bo`),
    /// until the next start puts it back.
    pub saved: Option<alloc::boxed::Box<[u32]>>,
    /// Whether the last start put a saved VCPU BO back, so the firmware's
    /// sessions from before carried over.
    pub restored: bool,
}
impl Instance {
    pub(crate) fn new(pool: &Pool, i: u32) -> Result<Self, Error> {
        let memory = pool
            .reserve(INSTANCE_BYTES)
            .map_err(|_| Error::Allocation)?;
        // The decode fence takes only 40 address bits (`upper & 0xff`).
        if memory
            .address()
            .checked_add(INSTANCE_BYTES)
            .is_none_or(|end| end > 1 << 40)
        {
            return Err(Error::Unsupported);
        }
        let ring = |base, kind, doorbell, shadow| Ring {
            base,
            kind,
            doorbell,
            shadow,
            dpg_wptr: None,
            wptr: 0,
            seq: 0,
        };
        Ok(Self {
            memory,
            dec: ring(DEC_RING, Kind::Dec, doorbell::dec(i), WPTR[0]),
            enc: [
                ring(ENC_RING[0], Kind::Enc, doorbell::enc(i, 0), WPTR[1]),
                ring(ENC_RING[1], Kind::Enc, doorbell::enc(i, 1), WPTR[2]),
            ],
            engine: [fence::Engine::Vcn0, fence::Engine::Vcn1][i as usize],
            saved: None,
            restored: false,
        })
    }
    fn address(&self, offset: u64) -> u64 {
        self.memory.address() + offset
    }
}
#[derive(Debug)]
pub(crate) struct Jpeg {
    pub memory: Reservation,
    pub ring: Ring,
}
impl Jpeg {
    pub(crate) fn new(pool: &Pool) -> Result<Self, Error> {
        Ok(Self {
            memory: pool.reserve(JPEG_BYTES).map_err(|_| Error::Allocation)?,
            ring: Ring {
                base: 0,
                kind: Kind::Jpeg,
                doorbell: doorbell::JPEG,
                shadow: RING_BYTES,
                dpg_wptr: None,
                wptr: 0,
                seq: 0,
            },
        })
    }
}

/// Instance registers of a ring-timeout snapshot, after the ring's own
/// read and write pointers: Linux's VCN 3.0 dump (`vcn_reg_list_3_0` for
/// `amdgpu_vcn_dump_ip_state`; encode rings 3 and 4 do not exist on VCN
/// 3.0), then the decode RBC pointers, DPG scratch, interrupt, VCPU, reset
/// and LMI state.
pub(crate) const TIMEOUT_REGS: [(&str, Reg); 33] = [
    ("STATUS", STATUS),
    ("POWER_STATUS", POWER_STATUS),
    ("CONTEXT_ID", CONTEXT_ID),
    ("CONTEXT_ID2", CONTEXT_ID2),
    ("GPCOM_VCPU_DATA0", GPCOM_VCPU_DATA0),
    ("GPCOM_VCPU_DATA1", GPCOM_VCPU_DATA1),
    ("GPCOM_VCPU_CMD", GPCOM_VCPU_CMD),
    ("RB_BASE_HI", RB_BASE_HI[0]),
    ("RB_BASE_LO", RB_BASE_LO[0]),
    ("RB_BASE_HI2", RB_BASE_HI[1]),
    ("RB_BASE_LO2", RB_BASE_LO[1]),
    ("RB_RPTR", RB_RPTR[0]),
    ("RB_WPTR", RB_WPTR[0]),
    ("RB_RPTR2", RB_RPTR[1]),
    ("RB_WPTR2", RB_WPTR[1]),
    ("RB_SIZE", RB_SIZE[0]),
    ("RB_SIZE2", RB_SIZE[1]),
    ("PGFSM_CONFIG", PGFSM_CONFIG),
    ("PGFSM_STATUS", PGFSM_STATUS),
    ("DPG_LMA_CTL", DPG_LMA_CTL),
    ("DPG_LMA_DATA", DPG_LMA_DATA),
    ("DPG_LMA_MASK", DPG_LMA_MASK),
    ("DPG_PAUSE", DPG_PAUSE),
    ("RBC_RB_RPTR", RBC_RB_RPTR),
    ("RBC_RB_WPTR", RBC_RB_WPTR),
    ("RB_ARB_CTRL", RB_ARB_CTRL),
    ("SCRATCH2", SCRATCH2),
    ("SCRATCH9", SCRATCH9),
    ("MASTINT_EN", MASTINT_EN),
    ("VCPU_CNTL", VCPU_CNTL),
    ("SOFT_RESET", SOFT_RESET),
    ("LMI_CTRL2", LMI_CTRL2),
    ("LMI_STATUS", LMI_STATUS),
];
/// One ring's timeout evidence (`Engine::ring_snapshot`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct RingSnapshot {
    pub rptr: u32,
    pub wptr: u32,
    /// The ring's fence writeback and shadow wptr.
    pub observed: u32,
    pub shadow: u32,
    /// `TIMEOUT_REGS`, in order.
    pub regs: [u32; TIMEOUT_REGS.len()],
    /// fw_shared dword 56 (`pad1`, `multi_queue` modes), `rb.rptr`, `rb.wptr`.
    pub shared: [u32; 3],
    /// The ring dwords at the hardware read pointer.
    pub at_rptr: [u32; 5],
}
impl Default for RingSnapshot {
    fn default() -> Self {
        Self {
            rptr: 0,
            wptr: 0,
            observed: 0,
            shadow: 0,
            regs: [0; TIMEOUT_REGS.len()],
            shared: [0; 3],
            at_rptr: [0; 5],
        }
    }
}

#[derive(Debug)]
pub(crate) struct Engine<I: Io> {
    pub runtime: idle::Runtime,
    enc_count: usize,
    pub hw: Hw<I>,
    pub vcn: [Option<Instance>; 2],
    pub jpeg: Option<Jpeg>,
    /// `adev->vcn.inst[i].fw->size`: the VCN container file length.
    pub firmware_bytes: u32,
    pub timing: Timing,
    pub mode: StartMode,
    /// The static power gating ([`StaticPg`]).
    pub pg: StaticPg,
    /// The media clock gating ([`Mgcg`]).
    pub cg: Mgcg,
    /// DPG instances paused for encode (`pause_state.fw_based`).
    pub paused: [bool; 2],
    pub state: State,
    pub jpeg_state: JpegState,
    pub proof: Proof,
    /// NBIO 7.2's banks (Raphael), for its single GDC0 VCN doorbell range.
    pub nbio_v7_2: Option<crate::amdgpu_nbio_v7_2::Banks>,
}
/// `vcn_v2_0_dec_ring_emit_fence`: context_id = seq, fence then trap.
pub(crate) fn dec_fence(address: u64, seq: u32) -> [u32; 14] {
    use cmd::*;
    [
        packet0(INTERNAL_CONTEXT_ID),
        seq,
        packet0(INTERNAL_DATA0),
        address as u32,
        packet0(INTERNAL_DATA1),
        // linux: n/a (literal in vcn_v2_0.c:vcn_v2_0_dec_ring_emit_fence)
        (address >> 32) as u32 & 0xff,
        packet0(INTERNAL_CMD),
        DEC_KMD | (DEC_FENCE << 1),
        packet0(INTERNAL_DATA0),
        0,
        packet0(INTERNAL_DATA1),
        0,
        packet0(INTERNAL_CMD),
        DEC_KMD | (DEC_TRAP << 1),
    ]
}
/// `vcn_v2_0_dec_ring_insert_start`.
pub(crate) fn dec_start() -> [u32; 4] {
    use cmd::*;
    [
        packet0(INTERNAL_DATA0),
        0,
        packet0(INTERNAL_CMD),
        DEC_KMD | (DEC_PACKET_START << 1),
    ]
}
/// `vcn_v2_0_dec_ring_emit_ib`, VMID0.
fn dec_ib(address: u64, dwords: u32) -> [u32; 8] {
    use cmd::*;
    [
        packet0(INTERNAL_IB_VMID),
        0,
        packet0(INTERNAL_IB_BAR_LOW),
        address as u32,
        packet0(INTERNAL_IB_BAR_HIGH),
        (address >> 32) as u32,
        packet0(INTERNAL_IB_SIZE),
        dwords,
    ]
}
/// `vcn_v2_0_dec_ring_insert_end`.
pub(crate) fn dec_end() -> [u32; 2] {
    [
        cmd::packet0(cmd::INTERNAL_CMD),
        cmd::DEC_KMD | (cmd::DEC_PACKET_END << 1),
    ]
}
/// `amdgpu_vcn_dec_send_msg`: the 16-dword IB that hands a message to the
/// decoder (DATA0/DATA1 = message address, CMD 0, NOP padding).
fn dec_msg_ib(msg: u64) -> [u32; 16] {
    use cmd::*;
    let mut ib = [0; 16];
    ib[..6].copy_from_slice(&[
        packet0(INTERNAL_DATA0),
        msg as u32,
        packet0(INTERNAL_DATA1),
        (msg >> 32) as u32,
        packet0(INTERNAL_CMD),
        0,
    ]);
    for pair in ib[6..].chunks_exact_mut(2) {
        pair[0] = packet0(INTERNAL_NOP);
    }
    ib
}
/// `amdgpu_vcn_dec_get_create_msg` / `_destroy_msg`, handle 1. The rest of
/// the 1024-dword message is zero.
pub(crate) fn dec_msg(create: bool) -> [u32; 14] {
    if create {
        // linux: n/a (msg literals in amdgpu_vcn.c:amdgpu_vcn_dec_get_create_msg, handle 1)
        [0x28, 0x38, 1, 0, 1, 0, 1, 0x28, 0x10, 0, 7, 0, 0x780, 0x440]
    } else {
        // linux: n/a (msg literals in amdgpu_vcn.c:amdgpu_vcn_dec_get_destroy_msg, handle 1)
        [0x28, 0x18, 0, 2, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0]
    }
}
/// `amdgpu_vcn_enc_get_create_msg` / `_destroy_msg` packages (no
/// unified-queue header on VCN 3.0): session info, task info, op. Linux
/// zeroes the rest of its 16-dword allocation but submits `ib->length_dw`,
/// these 13 dwords: the firmware walks every dword the IB names as packages.
pub(crate) fn enc_msg_ib(session: u64, create: bool) -> [u32; 13] {
    // linux: n/a (IB literals in amdgpu_vcn.c:amdgpu_vcn_enc_get_create_msg/_destroy_msg)
    [
        0x18,
        1,
        1,
        (session >> 32) as u32,
        session as u32,
        0,
        0x14,
        2,
        0x1c,
        0,
        0,
        8,
        if create { 0x0800_0001 } else { 0x0800_0002 },
    ]
}

impl<I: Io> Engine<I> {
    /// See `Media::rearm`.
    ///
    /// # Safety
    /// As `Media::rearm`.
    pub(crate) unsafe fn rearm(&mut self) {
        for instance in self.vcn.iter_mut().flatten() {
            for ring in core::iter::once(&mut instance.dec).chain(instance.enc.iter_mut()) {
                ring.wptr = 0;
                ring.seq = 0;
            }
        }
        if let Some(jpeg) = self.jpeg.as_mut() {
            jpeg.ring.wptr = 0;
            jpeg.ring.seq = 0;
        }
        self.runtime = idle::Runtime::new();
        self.paused = [false; 2];
        self.state = State::Prepared;
        self.jpeg_state = if self.jpeg.is_some() {
            JpegState::Prepared
        } else {
            JpegState::Absent
        };
        self.proof = Proof {
            instances: self.proof.instances,
            ..Proof::default()
        };
    }
    fn active(&self) -> impl Iterator<Item = usize> + '_ {
        (0..2).filter(|&i| self.vcn[i].is_some())
    }
    /// `amdgpu_fence_driver_hw_fini`'s wait, sampled once: whether every
    /// counted VCN ring and a verified JPEG ring signalled its last job.
    pub(crate) fn fences_signalled(&mut self) -> Result<bool, Error> {
        if !matches!(self.state, State::Running | State::Verified) {
            return Ok(true);
        }
        let counted: [[bool; 3]; 2] =
            core::array::from_fn(|i| core::array::from_fn(|slot| self.ring_counted(i, slot)));
        let jpeg = self
            .jpeg
            .as_ref()
            .filter(|_| self.jpeg_state == JpegState::Verified)
            .map(|j| (j.memory.mapping(), j.ring.seq));
        let (instances, enc_count) = (&self.vcn, self.enc_count);
        self.hw.access(|io, l| {
            invalidate(io, l);
            checked(io.read(l.liveness()))?;
            let mut all = true;
            for (i, inst) in instances.iter().enumerate() {
                let Some(inst) = inst else {
                    continue;
                };
                let map = inst.memory.mapping();
                let rings = core::iter::once(&inst.dec).chain(&inst.enc[..enc_count]);
                for (slot, ring) in rings.enumerate() {
                    if counted[i][slot] {
                        all &= fence::signaled(io.read_memory(map, FENCE[slot]), ring.seq);
                    }
                }
            }
            if let Some((map, seq)) = jpeg {
                all &= fence::signaled(io.read_memory(map, JPEG_FENCE), seq);
            }
            checked(io.read(l.liveness()))?;
            Ok(all)
        })
    }
    /// `vcn_v3_0_suspend`: `vcn_v3_0_hw_fini` (the `stop` of a running
    /// owner; one the idle work gated is already stopped), then
    /// `amdgpu_vcn_suspend` (`save_vcpu`). `Busy` for an owner that never
    /// started, or failed.
    pub(crate) async fn suspend(&mut self) -> Result<(), Error> {
        match self.state {
            State::Running | State::Verified => self.stop().await?,
            State::Stopped => {}
            _ => return Err(Error::Busy),
        }
        self.save_vcpu().await
    }
    /// `amdgpu_vcn_save_vcpu_bo_inst` for each instance: its VCPU BO (stack,
    /// context, fw_shared) copied to the heap, so the next start puts the
    /// firmware's sessions back. Requires a stopped owner.
    pub(crate) async fn save_vcpu(&mut self) -> Result<(), Error> {
        if self.state != State::Stopped {
            return Err(Error::Busy);
        }
        let instances: alloc::vec::Vec<usize> = self.active().collect();
        for i in instances {
            let map = self.vcn[i].as_ref().ok_or(Error::Invalid)?.memory.mapping();
            let mut image = alloc::vec::Vec::new();
            image
                .try_reserve_exact((VCPU_BYTES / 4) as usize)
                .map_err(|_| Error::Allocation)?;
            for start in (0..VCPU_BYTES).step_by(SAVE_CHUNK as usize) {
                let end = (start + SAVE_CHUNK).min(VCPU_BYTES);
                self.hw.access(|io, l| {
                    invalidate(io, l);
                    image.extend((start..end).step_by(4).map(|at| io.read_memory(map, at)));
                    // A read that fell off the bus reads as all ones too.
                    checked(io.read(l.liveness())).map(drop)
                })?;
                narf_scheduler::yield_now().await;
            }
            if let Some(instance) = self.vcn[i].as_mut() {
                instance.saved = Some(image.into_boxed_slice());
            }
        }
        Ok(())
    }
    /// Drop every saved VCPU BO: the next start begins with no sessions.
    pub(crate) fn forget_saved(&mut self) {
        for instance in self.vcn.iter_mut().flatten() {
            instance.saved = None;
        }
    }
    /// Whether the last start put every instance's saved VCPU BO back.
    pub(crate) fn sessions_restored(&self) -> bool {
        let mut instances = self.vcn.iter().flatten().peekable();
        instances.peek().is_some() && instances.all(|i| i.restored)
    }
    /// `vcn_v3_0_hw_init` (non-SR-IOV): per unharvested instance, the NBIO
    /// MMSCH doorbell range, then `amdgpu_ring_test_helper` on the decode
    /// ring (whose begin_use runs `vcn_v3_0_start`) and both encode rings.
    pub(crate) async fn start(
        &mut self,
        firmware: crate::amdgpu_psp_ring::MediaFirmware,
        power: Option<crate::amdgpu_smu_navi22::PowerStatus>,
        sram: &mut impl SramLoader,
    ) -> Result<(), Error> {
        if self.state != State::Prepared {
            return Err(Error::Busy);
        }
        let images = [firmware.vcn, firmware.vcn1];
        let missing = self.active().any(|i| images[i].is_none());
        // FEATURE_MM_DPM_PG_BIT (22): Linux would send PowerUpVcn here.
        // linux-lit: 22=FEATURE_MM_DPM_PG_BIT
        let gated = power.is_some_and(|p| p.enabled & (1 << 22) != 0);
        if self.vcn.iter().all(Option::is_none) || missing || gated {
            self.state = State::Failed;
            return Err(if gated {
                Error::PowerGated
            } else {
                Error::Invalid
            });
        }
        self.state = State::Starting(0);
        let result = self.start_inner(images, sram).await;
        self.state = if result.is_ok() {
            State::Running
        } else {
            State::Failed
        };
        result
    }
    async fn start_inner(
        &mut self,
        images: [Option<u64>; 2],
        sram: &mut impl SramLoader,
    ) -> Result<(), Error> {
        // gfx_v10_0_gpu_early_init: GC 10.3 reads GB_ADDR_CONFIG as-is.
        let gb_addr_config = self
            .hw
            .access(|io, l| checked(io.read(l.gc + u64::from(GB_ADDR_CONFIG) * 4)))?;
        self.runtime.initialized(images, gb_addr_config);
        for (i, image) in images.into_iter().enumerate() {
            let Some(firmware) = image else {
                continue;
            };
            if self.vcn[i].is_none() {
                continue;
            }
            self.state = State::Starting(i as u8);
            self.prepare_instance(i)?;
            match self.mode {
                StartMode::Dpg => self.start_instance_dpg(i, gb_addr_config, sram).await?,
                StartMode::Static => self.start_instance(i, firmware, gb_addr_config).await?,
            }
            if let Err(error) = self.test_dec_ring(i).await {
                if self.mode == StartMode::Dpg {
                    self.report_failure(i, "decode ring never ran", firmware);
                }
                return Err(error);
            }
            self.proof.dec_ring[i] = true;
            if self.mode == StartMode::Dpg && self.enc_count > 0 {
                // amdgpu_vcn_ring_begin_use on an encode ring. Runtime idle
                // work releases this pause after physical encode completion.
                self.pause_dpg(i).await?;
            }
            for j in 0..self.enc_count {
                self.test_enc_ring(i, j).await?;
                self.proof.enc_ring[i][j] = true;
            }
        }
        Ok(())
    }
    /// `amdgpu_vcn_resume`, then the doorbell range. A VCPU BO `save_vcpu`
    /// copied goes back whole, fw_shared's flags with it, so the firmware
    /// finds its sessions. Otherwise (PSP load) the BO is zeroed and
    /// fw_shared gets the flags `vcn_v3_0_sw_init` sets. The rings and
    /// buffers after the BO are zeroed either way.
    fn prepare_instance(&mut self, i: usize) -> Result<(), Error> {
        let instance = self.vcn[i].as_mut().ok_or(Error::Invalid)?;
        let map = instance.memory.mapping();
        let index = instance.dec.doorbell;
        let nbio_v7_2 = self.nbio_v7_2;
        // Taken whatever happens next: a failed start leaves the BO unknown.
        let saved = instance.saved.take();
        instance.restored = false;
        self.hw.access(|io, l| {
            // linux-lit: 1=RCC_DEV0_EPF0_RCC_DOORBELL_APER_EN__BIF_DOORBELL_APER_EN_MASK
            if checked(io.read(l.nbio(NBIO_DOORBELL_APER_EN)))? & 1 == 0 {
                // Doorbells stage did not open the NBIF aperture.
                return Err(Error::Invalid);
            }
            match saved.as_deref() {
                Some(image) => {
                    for (at, &word) in (0..VCPU_BYTES).step_by(4).zip(image) {
                        io.write_memory(map, at, word);
                    }
                    io.zero_memory(map, VCPU_BYTES, INSTANCE_BYTES - VCPU_BYTES);
                }
                None => {
                    io.zero_memory(map, 0, INSTANCE_BYTES);
                    io.write_memory(map, SHARED + shared::PRESENT_FLAG_0, shared::PRESENT);
                    if let Some(kind) = l.smu_interface_type() {
                        io.write_memory(map, SHARED + shared::SMU_INTERFACE_INFO, kind);
                    }
                }
            }
            flush(io, l);
            vcn_doorbell_range(io, l, nbio_v7_2, i, index)
        })?;
        instance.restored = saved.is_some();
        // Published before the VCPU can learn any of these addresses.
        instance.memory.publish();
        for ring in [&mut instance.dec]
            .into_iter()
            .chain(instance.enc.iter_mut())
        {
            ring.reset();
        }
        Ok(())
    }
    /// `vcn_v3_0_start`, static (non-DPG) path with VCN power gating off.
    async fn start_instance(
        &mut self,
        i: usize,
        firmware: u64,
        gb_addr_config: u32,
    ) -> Result<(), Error> {
        let instance = self.vcn[i].as_ref().ok_or(Error::Invalid)?;
        let (engine, base) = (instance.engine, instance.address(0));
        let shared_address = instance.address(SHARED);
        // linux: n/a (AMDGPU_GPU_PAGE_ALIGN(fw->size + 4), vcn_v3_0_mc_resume)
        let cache0 = (self.firmware_bytes + 4 + 4095) & !4095;
        let r = move |l: Layout, reg: Reg| l.reg(i, reg);
        // vcn_v3_0_disable_static_power_gating: with AMD_PG_SUPPORT_VCN the
        // core tiles alone, UVD_PG_EN set; without it every tile.
        let (config, powered, power) = if self.pg.vcn {
            (
                PGFSM_VCN_PG_ON,
                PGFSM_VCN_PG_ON_STATUS,
                POWER_UVDM_UVDU_ON | POWER_PG_EN,
            )
        } else {
            (PGFSM_ALL_ON, 0, 0)
        };
        let mgcg = self.cg.vcn;
        self.hw.access(|io, l| {
            // UVD_STATUS belongs to the gated domain. Like vcn_v3_0_start,
            // power the tiles first; GC and NBIO liveness were checked before
            // reaching here. A gated status read is not proof of device loss.
            io.write(r(l, PGFSM_CONFIG), config);
            Ok(())
        })?;
        let status = self.hw.layout.reg(i, PGFSM_STATUS);
        self.hw
            .wait_reg(engine, status, powered, PGFSM_STATUS_MASK)
            .await?;
        self.hw.access(|io, l| {
            update(io, r(l, POWER_STATUS), POWER_STATUS_CLEAR, power)?;
            // set VCN status busy
            update(io, r(l, STATUS), STATUS_UVD_BUSY, STATUS_UVD_BUSY)?;
            // vcn_v3_0_disable_clock_gating: DYN_CLOCK_MODE set with
            // AMD_CG_SUPPORT_VCN_MGCG, cleared without it.
            let ctrl = checked(io.read(r(l, CGC_CTRL)))?;
            io.write(
                r(l, CGC_CTRL),
                (ctrl & !CGC_DYN_CLOCK_MODE) | cgc_ctrl(mgcg),
            );
            update(io, r(l, CGC_GATE), CGC_GATE_ALL, 0)?;
            Ok(())
        })?;
        let gate = self.hw.layout.reg(i, CGC_GATE);
        self.hw.wait_reg(engine, gate, 0, u32::MAX).await?;
        self.hw.access(|io, l| {
            update(io, r(l, CGC_CTRL), CGC_CTRL_MODES, 0)?;
            update(
                io,
                r(l, SUVD_CGC_GATE),
                SUVD_CGC_GATE_ALL,
                SUVD_CGC_GATE_ALL,
            )?;
            update(
                io,
                r(l, SUVD_CGC_GATE2),
                SUVD_CGC_GATE2_ALL,
                SUVD_CGC_GATE2_ALL,
            )?;
            update(io, r(l, SUVD_CGC_CTRL), SUVD_CGC_CTRL_MODES, 0)?;
            // enable VCPU clock, disable master interrupt, LMI channels on
            update_vcpu(io, l, i, VCPU_CLK_EN, VCPU_CLK_EN)?;
            update(io, r(l, MASTINT_EN), MASTINT_VCPU_EN, 0)?;
            update(io, r(l, LMI_CTRL2), LMI_CTRL2_STALL_ARB_UMC, 0)?;
            update(io, r(l, SOFT_RESET), SOFT_RESET_LMI | SOFT_RESET_LMI_UMC, 0)?;
            let lmi = checked(io.read(r(l, LMI_CTRL)))?;
            io.write(r(l, LMI_CTRL), lmi | LMI_CTRL_SET);
            // linux-lit: 3=UVD_MPC_CNTL__REPLACEMENT_MODE__SHIFT
            update(io, r(l, MPC_CNTL), MPC_REPLACEMENT_MODE, 2 << 3)?;
            io.write(r(l, MPC_SET_MUXA0), MPC_MUX0);
            io.write(r(l, MPC_SET_MUXB0), MPC_MUX0);
            io.write(r(l, MPC_SET_MUX), MPC_MUX);
            // vcn_v3_0_mc_resume, AMDGPU_FW_LOAD_PSP: window 0 is the TMR copy
            for (low, high, value) in [
                (LMI_VCPU_CACHE_BAR_LOW, LMI_VCPU_CACHE_BAR_HIGH, firmware),
                (
                    LMI_VCPU_CACHE1_BAR_LOW,
                    LMI_VCPU_CACHE1_BAR_HIGH,
                    base + STACK,
                ),
                (
                    LMI_VCPU_CACHE2_BAR_LOW,
                    LMI_VCPU_CACHE2_BAR_HIGH,
                    base + CONTEXT,
                ),
                (LMI_VCPU_NC0_BAR_LOW, LMI_VCPU_NC0_BAR_HIGH, shared_address),
            ] {
                io.write(r(l, low), value as u32);
                io.write(r(l, high), (value >> 32) as u32);
                if low == LMI_VCPU_CACHE_BAR_LOW {
                    io.write(r(l, VCPU_CACHE_OFFSET0), 0);
                    io.write(r(l, VCPU_CACHE_SIZE0), cache0);
                }
            }
            io.write(r(l, VCPU_CACHE_OFFSET1), 0);
            io.write(r(l, VCPU_CACHE_SIZE1), STACK_SIZE);
            io.write(r(l, VCPU_CACHE_OFFSET2), 0);
            io.write(r(l, VCPU_CACHE_SIZE2), CONTEXT_SIZE);
            io.write(r(l, VCPU_NONCACHE_OFFSET0), 0);
            io.write(r(l, VCPU_NONCACHE_SIZE0), SHARED_SIZE);
            io.write(r(l, GFX10_ADDR_CONFIG), gb_addr_config);
            // unblock VCPU register access, release VCPU reset to boot
            update(io, r(l, RB_ARB_CTRL), RB_ARB_VCPU_DIS, 0)?;
            update_vcpu(io, l, i, VCPU_BLK_RST, 0)?;
            Ok(())
        })?;
        let attempt = match self.boot_vcpu(i).await {
            Ok(attempt) => attempt,
            Err(error) => {
                self.report_failure(i, "VCPU never booted", firmware);
                return Err(error);
            }
        };
        self.proof.booted[i] = attempt;
        self.program_rings(i)
    }
    /// One line of what an instance that never ran left behind: the
    /// power, PGFSM, DPG, reset, clock-gating, cache-window and decode
    /// ring registers, for comparison with a Linux register dump.
    fn report_failure(&mut self, i: usize, what: &str, firmware: u64) {
        use core::fmt::Write;
        let regs = [
            ("STATUS", STATUS),
            ("POWER_STATUS", POWER_STATUS),
            ("PGFSM_STATUS", PGFSM_STATUS),
            ("DPG_PAUSE", DPG_PAUSE),
            ("RBC_RPTR", RBC_RB_RPTR),
            ("RBC_WPTR", RBC_RB_WPTR),
            ("SCRATCH2", SCRATCH2),
            ("SCRATCH9", SCRATCH9),
            ("SOFT_RESET", SOFT_RESET),
            ("VCPU_CNTL", VCPU_CNTL),
            ("RB_ARB_CTRL", RB_ARB_CTRL),
            ("CGC_GATE", CGC_GATE),
            ("CGC_CTRL", CGC_CTRL),
            ("CACHE_BAR_LO", LMI_VCPU_CACHE_BAR_LOW),
            ("CACHE_BAR_HI", LMI_VCPU_CACHE_BAR_HIGH),
            ("CACHE_SIZE0", VCPU_CACHE_SIZE0),
            ("ADDR_CONFIG", GFX10_ADDR_CONFIG),
            ("HARVESTING", CC_UVD_HARVESTING),
        ];
        let mut values = [0u32; 18];
        let read = self.hw.access(|io, l| {
            for (value, (_, reg)) in values.iter_mut().zip(regs) {
                *value = io.read(l.reg(i, reg));
            }
            Ok(())
        });
        let mut w = narf_console::Writer;
        let _ = write!(
            w,
            "amdgpu: VCN{i} {what} ({:?}): firmware {firmware:#x} ({} bytes)",
            self.mode, self.firmware_bytes
        );
        if read.is_ok() {
            for ((name, _), value) in regs.iter().zip(values) {
                let _ = write!(w, " {name}={value:#x}");
            }
        }
        let _ = writeln!(w);
    }
    /// `vcn_v3_0_start_dpg_mode(indirect)`: dynamic power gating on, the
    /// register list through PSP, then the decode RBC with its fw_shared
    /// copy of the ring pointers. There is no boot poll; the decode ring
    /// test is the first evidence the VCPU runs. Encode rings are set up
    /// by the first pause (`vcn_v3_0_pause_dpg_mode`).
    async fn start_instance_dpg(
        &mut self,
        i: usize,
        gb_addr_config: u32,
        sram: &mut impl SramLoader,
    ) -> Result<(), Error> {
        let instance = self.vcn[i].as_ref().ok_or(Error::Invalid)?;
        let base = instance.address(0);
        let map = instance.memory.mapping();
        let dec = instance.address(DEC_RING);
        let r = move |l: Layout, reg: Reg| l.reg(i, reg);
        self.hw.access(|io, l| {
            // disable register anti-hang mechanism
            update(io, r(l, POWER_STATUS), POWER_STATUS_MASK, 1)?;
            // enable dynamic power gating mode
            let power = checked(io.read(r(l, POWER_STATUS)))?;
            io.write(r(l, POWER_STATUS), power | POWER_PG_MODE | POWER_PG_EN);
            Ok(())
        })?;
        let list = dpg_list(self.hw.layout, i, base, gb_addr_config, self.cg.vcn);
        if list.len() > DPG_SRAM_DW {
            return Err(Error::Invalid);
        }
        sram.load_sram(i, &list).await?;
        let wptr = self.hw.access(|io, l| {
            let modes = |io: &mut I, value: u32| {
                io.write_memory(map, SHARED + shared::QUEUE_MODES, value);
                flush(io, l);
            };
            // force RBC into idle state
            io.write(r(l, RBC_RB_CNTL), RBC_RB_CNTL_IDLE);
            // Stall DPG before WPTR/RPTR reset
            update(io, r(l, POWER_STATUS), POWER_STALL_DPG, POWER_STALL_DPG)?;
            modes(io, shared::RING_RESET << shared::DECODE_SHIFT);
            io.write(r(l, RBC_RB_WPTR_CNTL), 0);
            // linux: n/a (upper_32_bits(ring->gpu_addr) >> 2, vcn_v3_0_start_dpg_mode)
            io.write(r(l, RBC_RB_RPTR_ADDR), ((dec >> 32) as u32) >> 2);
            io.write(r(l, LMI_RBC_RB_BAR_LOW), dec as u32);
            io.write(r(l, LMI_RBC_RB_BAR_HIGH), (dec >> 32) as u32);
            io.write(r(l, RBC_RB_RPTR), 0);
            io.write(r(l, SCRATCH2), 0);
            let wptr = checked(io.read(r(l, RBC_RB_RPTR)))?;
            io.write(r(l, RBC_RB_WPTR), wptr);
            // Reset FW shared memory RBC WPTR/RPTR
            io.write_memory(map, SHARED + shared::RB_RPTR, 0);
            io.write_memory(map, SHARED + shared::RB_WPTR, wptr);
            modes(io, 0);
            // Unstall DPG
            update(io, r(l, POWER_STATUS), POWER_STALL_DPG, 0)?;
            checked(io.read(r(l, STATUS)))?;
            Ok(wptr)
        })?;
        if wptr >= RING_DW {
            return Err(Error::Invalid);
        }
        let instance = self.vcn[i].as_mut().ok_or(Error::Invalid)?;
        instance.dec.wptr = wptr;
        instance.dec.dpg_wptr = Some((self.hw.layout.reg(i, SCRATCH2), SHARED + shared::RB_WPTR));
        Ok(())
    }
    /// `vcn_v3_0_pause_dpg_mode(VCN_DPG_STATE__PAUSE)`: hold the instance
    /// powered, then program both encode rings (whose registers DPG does
    /// not retain) and restore the decode pointers from fw_shared.
    async fn pause_dpg(&mut self, i: usize) -> Result<(), Error> {
        if self.paused[i] {
            return Ok(());
        }
        let enc_count = self.enc_count;
        let instance = self.vcn[i].as_mut().ok_or(Error::Invalid)?;
        let (map, engine) = (instance.memory.mapping(), instance.engine);
        let enc = [instance.address(ENC_RING[0]), instance.address(ENC_RING[1])];
        let power = self.hw.layout.reg(i, POWER_STATUS);
        let pause = self.hw.layout.reg(i, DPG_PAUSE);
        self.hw
            .wait_reg(engine, power, 1, POWER_STATUS_MASK)
            .await?;
        self.hw.access(|io, _| {
            let value = checked(io.read(pause))? & !DPG_PAUSE_ACK;
            io.write(pause, value | DPG_PAUSE_REQ);
            Ok(())
        })?;
        self.hw
            .wait_reg(engine, pause, DPG_PAUSE_ACK, DPG_PAUSE_ACK)
            .await?;
        self.hw.access(|io, l| {
            let r = |reg: Reg| l.reg(i, reg);
            let modes = |io: &mut I, value: u32| {
                io.write_memory(map, SHARED + shared::QUEUE_MODES, value);
                flush(io, l);
            };
            // Stall DPG before WPTR/RPTR reset
            update(io, r(POWER_STATUS), POWER_STALL_DPG, POWER_STALL_DPG)?;
            for j in 0..enc_count {
                modes(io, shared::RING_RESET << shared::ENCODE_SHIFT[j]);
                io.write(r(RB_BASE_LO[j]), enc[j] as u32);
                io.write(r(RB_BASE_HI[j]), (enc[j] >> 32) as u32);
                io.write(r(RB_SIZE[j]), RING_DW);
                io.write(r(RB_RPTR[j]), 0);
                io.write(r(RB_WPTR[j]), 0);
                modes(io, 0);
            }
            // restore wptr/rptr with pointers saved in FW shared memory
            invalidate(io, l);
            let rptr = io.read_memory(map, SHARED + shared::RB_RPTR);
            let wptr = io.read_memory(map, SHARED + shared::RB_WPTR);
            io.write(r(RBC_RB_RPTR), rptr);
            io.write(r(RBC_RB_WPTR), wptr);
            // Unstall DPG
            update(io, r(POWER_STATUS), POWER_STALL_DPG, 0)
        })?;
        for ring in &mut instance.enc {
            ring.reset();
        }
        self.hw
            .wait_reg(engine, power, POWER_UVDM_UVDU_ON, POWER_STATUS_MASK)
            .await?;
        self.paused[i] = true;
        Ok(())
    }
    /// One `SOC15_WAIT_ON_RREG` of `vcn_v3_0_stop_dpg_mode`, whose result
    /// Linux ignores: a register that never reaches `value` is warned about
    /// and the stop goes on. Device loss and revoked authority still end it.
    async fn stop_wait(
        &mut self,
        engine: fence::Engine,
        i: usize,
        what: &str,
        address: u64,
        value: u32,
        mask: u32,
    ) -> Result<(), Error> {
        match self.hw.wait_reg(engine, address, value, mask).await {
            Err(Error::Timeout) => {
                use core::fmt::Write;
                let _ = writeln!(
                    narf_console::PriorityWriter::<4>,
                    "amdgpu: VCN{i} stop: {what} did not reach {value:#x} (mask {mask:#x})"
                );
                Ok(())
            }
            result => result,
        }
    }
    /// `vcn_v3_0_stop_dpg_mode`: unpause, wait for every ring to drain and
    /// the instance to report powered, then leave dynamic power gating. As in
    /// Linux the waits only warn, so `vcn_v3_0_stop` can still power VCN down.
    async fn stop_dpg(&mut self, i: usize) -> Result<(), Error> {
        let engine = self.vcn[i].as_ref().ok_or(Error::Invalid)?.engine;
        let l = self.hw.layout;
        let r = |reg: Reg| l.reg(i, reg);
        if self.paused[i] {
            // unpause dpg, no need to wait
            self.hw.access(|io, _| {
                let value = checked(io.read(r(DPG_PAUSE)))? & !DPG_PAUSE_ACK;
                io.write(r(DPG_PAUSE), value & !DPG_PAUSE_REQ);
                Ok(())
            })?;
            self.paused[i] = false;
        }
        let power = r(POWER_STATUS);
        self.stop_wait(engine, i, "power status", power, 1, POWER_STATUS_MASK)
            .await?;
        for (slot, rptr, wptr, mask) in [
            (1, RB_RPTR[0], RB_WPTR[0], u32::MAX),
            (2, RB_RPTR[1], RB_WPTR[1], u32::MAX),
            // linux: n/a (literal 0x7FFFFFFF in vcn_v3_0_stop_dpg_mode)
            (0, RBC_RB_RPTR, RBC_RB_WPTR, 0x7fff_ffff),
        ] {
            let want = self
                .hw
                .access(|io, _| Ok(checked(io.read(r(wptr)))? & mask))?;
            // A ring that failed its IB test may still hold the commands it
            // never ran.
            let what = if self.ring_counted(i, slot) {
                "ring read pointer"
            } else {
                "ring read pointer (failed its IB test)"
            };
            self.stop_wait(engine, i, what, r(rptr), want, u32::MAX)
                .await?;
        }
        self.stop_wait(engine, i, "power status", power, 1, POWER_STATUS_MASK)
            .await?;
        self.hw.access(|io, _| {
            // disable dynamic power gating mode
            update(io, power, POWER_PG_MODE, 0)?;
            checked(io.read(r(STATUS)))?;
            Ok(())
        })
    }
    /// The `for (j = 0; j < 10; ++j)` boot loop of `vcn_v3_0_start`.
    async fn boot_vcpu(&mut self, i: usize) -> Result<u8, Error> {
        let t = self.timing;
        for attempt in 1..=t.retries {
            for _ in 0..t.polls {
                let status = self.hw.access(|io, l| checked(io.read(l.reg(i, STATUS))))?;
                if status & VCPU_REPORT_BOOTED != 0 {
                    return Ok(attempt as u8);
                }
                delay(t.poll_us).await;
            }
            // "decode not responding, trying to reset the VCPU"
            self.hw
                .access(|io, l| update_vcpu(io, l, i, VCPU_BLK_RST, VCPU_BLK_RST))?;
            delay(t.reset_us).await;
            self.hw
                .access(|io, l| update_vcpu(io, l, i, VCPU_BLK_RST, 0))?;
            delay(t.reset_us).await;
        }
        Err(Error::BootFailed(i as u8))
    }
    /// Tail of `vcn_v3_0_start`: master interrupt, decode RBC and both
    /// encode rings, each bracketed by the fw_shared FW_QUEUE_RING_RESET.
    fn program_rings(&mut self, i: usize) -> Result<(), Error> {
        let enc_count = self.enc_count;
        let instance = self.vcn[i].as_mut().ok_or(Error::Invalid)?;
        let map = instance.memory.mapping();
        let dec = instance.address(DEC_RING);
        let enc = [instance.address(ENC_RING[0]), instance.address(ENC_RING[1])];
        let enc_wptr = [instance.enc[0].wptr, instance.enc[1].wptr];
        let wptr = self.hw.access(|io, l| {
            let r = |reg: Reg| l.reg(i, reg);
            update(io, r(MASTINT_EN), MASTINT_VCPU_EN, MASTINT_VCPU_EN)?;
            // clear the busy bit of VCN_STATUS (2 << VCPU_REPORT__SHIFT)
            update(io, r(STATUS), STATUS_UVD_BUSY, 0)?;
            io.write(r(LMI_RBC_RB_VMID), 0);
            io.write(r(RBC_RB_CNTL), RBC_RB_CNTL_IDLE);
            let modes = |io: &mut I, value: u32| {
                io.write_memory(map, SHARED + shared::QUEUE_MODES, value);
                flush(io, l);
            };
            modes(io, shared::RING_RESET << shared::DECODE_SHIFT);
            io.write(r(LMI_RBC_RB_BAR_LOW), dec as u32);
            io.write(r(LMI_RBC_RB_BAR_HIGH), (dec >> 32) as u32);
            io.write(r(RBC_RB_RPTR), 0);
            io.write(r(SCRATCH2), 0);
            let wptr = checked(io.read(r(RBC_RB_RPTR)))?;
            io.write(r(RBC_RB_WPTR), wptr);
            io.write_memory(map, SHARED + shared::RB_WPTR, wptr);
            modes(io, 0);
            for j in 0..enc_count {
                modes(io, shared::RING_RESET << shared::ENCODE_SHIFT[j]);
                // Both pointers at the ring's write pointer, as
                // vcn_v3_0_start does: a restart runs nothing twice.
                io.write(r(RB_RPTR[j]), enc_wptr[j]);
                io.write(r(RB_WPTR[j]), enc_wptr[j]);
                io.write(r(RB_BASE_LO[j]), enc[j] as u32);
                io.write(r(RB_BASE_HI[j]), (enc[j] >> 32) as u32);
                io.write(r(RB_SIZE[j]), RING_DW);
                modes(io, 0);
            }
            // Keeping one read-back to ensure all register writes are done.
            checked(io.read(r(STATUS)))?;
            Ok(wptr)
        })?;
        if wptr >= RING_DW {
            return Err(Error::Invalid);
        }
        instance.dec.wptr = wptr;
        Ok(())
    }
    /// `vcn_v2_0_dec_ring_test_ring` through UVD_SCRATCH9.
    async fn test_dec_ring(&mut self, i: usize) -> Result<(), Error> {
        let instance = self.vcn[i].as_mut().ok_or(Error::Invalid)?;
        let (map, engine) = (instance.memory.mapping(), instance.engine);
        let ring = &mut instance.dec;
        self.hw.access(|io, l| {
            // linux: n/a (literal in amdgpu_vcn_dec_ring_test_ring)
            io.write(l.reg(i, SCRATCH9), 0xcafe_dead);
            ring.emit(
                io,
                map,
                &[
                    cmd::packet0(cmd::INTERNAL_CMD),
                    cmd::DEC_KMD | (cmd::DEC_PACKET_START << 1),
                    cmd::packet0(cmd::INTERNAL_SCRATCH9),
                    0xdead_beef,
                ],
            )?;
            ring.commit(io, map, l);
            Ok(())
        })?;
        self.hw
            .poll(engine, REG_TIMEOUT_MS, |io, l| {
                Ok((checked(io.read(l.reg(i, SCRATCH9)))? == 0xdead_beef).then_some(()))
            })
            .await
    }
    /// `amdgpu_vcn_enc_ring_test_ring`: VCN_ENC_CMD_END must move the rptr.
    async fn test_enc_ring(&mut self, i: usize, j: usize) -> Result<(), Error> {
        let instance = self.vcn[i].as_mut().ok_or(Error::Invalid)?;
        let (map, engine) = (instance.memory.mapping(), instance.engine);
        let ring = &mut instance.enc[j];
        let rptr = self.hw.access(|io, l| {
            let rptr = checked(io.read(l.reg(i, RB_RPTR[j])))?;
            ring.emit(io, map, &[cmd::ENC_END])?;
            ring.commit(io, map, l);
            Ok(rptr)
        })?;
        self.hw
            .poll(engine, REG_TIMEOUT_MS, |io, l| {
                Ok((checked(io.read(l.reg(i, RB_RPTR[j])))? != rptr).then_some(()))
            })
            .await
    }
    /// `amdgpu_ib_ring_tests` for every VCN ring: the decoder create/destroy
    /// message pair and the encoder session initialize/close pair. As in
    /// Linux each ring is tested on its own: one that fails is not ready
    /// (`ring->sched.ready = false`; its IB proof stays 0, so it takes no
    /// client work and no idle accounting) and the rings that passed serve.
    /// The engine is Verified when any ring passed; the first failure is
    /// returned. Device loss or revoked authority ends the tests.
    pub(crate) async fn test_ib(&mut self) -> Result<(), Error> {
        if self.state != State::Running {
            return Err(Error::Busy);
        }
        self.state = State::Testing;
        let mut first = Ok(());
        let mut passed = false;
        let instances: alloc::vec::Vec<usize> = self.active().collect();
        'rings: for i in instances {
            for slot in 0..=self.enc_count {
                let result = if slot == 0 {
                    self.test_dec_ib(i).await
                } else {
                    self.test_enc_ib(i, slot - 1).await
                };
                match result {
                    Ok(()) => passed = true,
                    Err(error @ (Error::DeviceGone | Error::Revoked)) => {
                        first = first.and(Err(error));
                        passed = false;
                        break 'rings;
                    }
                    Err(error) => first = first.and(Err(error)),
                }
            }
        }
        self.state = if passed {
            State::Verified
        } else {
            State::Failed
        };
        first
    }
    /// Whether idle accounting counts ring `slot` (0 decode, 1 + j encode)
    /// of instance `i`. Once the IB tests ran, a ring that failed its test is
    /// not ready: it takes no work, so its never-signalled test fence does
    /// not keep the engine awake.
    pub(crate) fn ring_counted(&self, i: usize, slot: usize) -> bool {
        if self.state != State::Verified {
            return true;
        }
        match slot {
            0 => self.proof.dec_ib[i] != 0,
            j => self.proof.enc_ib[i][(j - 1) & 1] != 0,
        }
    }
    async fn wait_fence(&mut self, i: usize, slot: usize, seq: u32) -> Result<(), Error> {
        let instance = self.vcn[i].as_ref().ok_or(Error::Invalid)?;
        let (map, engine) = (instance.memory.mapping(), instance.engine);
        let result = self
            .hw
            .poll(engine, FENCE_TIMEOUT_MS, |io, l| {
                invalidate(io, l);
                let value = io.read_memory(map, FENCE[slot]);
                if value == u32::MAX {
                    // All-ones VRAM: a removed device also fails register reads.
                    checked(io.read(l.reg(i, STATUS)))?;
                }
                Ok(fence::signaled(value, seq).then_some(()))
            })
            .await;
        if result == Err(Error::Timeout) {
            self.report_ib_timeout(i, slot, seq);
        }
        result
    }
    /// One bounded snapshot after an IB-test deadline, never in the poll
    /// path. A consumed ring with an unchanged fence needs a different
    /// investigation from a ring whose commands were never fetched.
    fn report_ib_timeout(&mut self, i: usize, slot: usize, seq: u32) {
        self.report_ring_timeout(i, slot, seq, "IB fence timeout");
    }
    /// Timeout evidence of ring `slot` (0 decode, 1 + j encode) of instance
    /// `i`: its pointers, fence and shadow wptr, `TIMEOUT_REGS`, the
    /// fw_shared queue modes and decode pointers, and the ring dwords at the
    /// hardware read pointer (the command the engine sits on).
    pub(crate) fn ring_snapshot(&mut self, i: usize, slot: usize) -> Result<RingSnapshot, Error> {
        let instance = self.vcn[i].as_ref().ok_or(Error::Invalid)?;
        let (ring, rptr, wptr) = if slot == 0 {
            (&instance.dec, RBC_RB_RPTR, RBC_RB_WPTR)
        } else {
            let j = (slot - 1) & 1;
            (&instance.enc[j], RB_RPTR[j], RB_WPTR[j])
        };
        let (map, shadow, base) = (instance.memory.mapping(), ring.shadow, ring.base);
        let mut s = RingSnapshot::default();
        self.hw.access(|io, l| {
            s.rptr = io.read(l.reg(i, rptr));
            s.wptr = io.read(l.reg(i, wptr));
            for (value, (_, reg)) in s.regs.iter_mut().zip(TIMEOUT_REGS) {
                *value = io.read(l.reg(i, reg));
            }
            invalidate(io, l);
            s.observed = io.read_memory(map, FENCE[slot]);
            s.shadow = io.read_memory(map, shadow);
            for (word, at) in
                s.shared
                    .iter_mut()
                    .zip([shared::QUEUE_MODES, shared::RB_RPTR, shared::RB_WPTR])
            {
                *word = io.read_memory(map, SHARED + at);
            }
            // The decode RBC pointer may carry flag bits (the DPG stop masks
            // 0x7fffffff); the ring index wraps at its size either way.
            let mut at = s.rptr % RING_DW;
            for word in &mut s.at_rptr {
                *word = io.read_memory(map, base + u64::from(at) * 4);
                at = (at + 1) % RING_DW;
            }
            Ok(())
        })?;
        Ok(s)
    }
    /// The snapshot of ring `slot` (0 decode, 1 + j encode) of instance `i`
    /// whose fence `seq` did not land, labelled `what`.
    fn report_ring_timeout(&mut self, i: usize, slot: usize, seq: u32, what: &str) {
        use core::fmt::Write;
        let snapshot = self.ring_snapshot(i, slot);
        let Some(instance) = self.vcn[i].as_ref() else {
            return;
        };
        let ring = if slot == 0 {
            &instance.dec
        } else {
            &instance.enc[(slot - 1) & 1]
        };
        let mut w = narf_console::Writer;
        let _ = write!(
            w,
            "amdgpu: VCN{i} {what} ({:?}): slot={slot} ring={:?} base={:#x} doorbell={:#x} submitted_wptr={:#x} fence={:#x} expected={seq:#x}",
            self.mode,
            ring.kind,
            instance.address(ring.base),
            ring.doorbell,
            ring.wptr,
            instance.address(FENCE[slot]),
        );
        match snapshot {
            Ok(s) => {
                let _ = write!(
                    w,
                    " observed={:#x} shadow_wptr={:#x} RPTR={:#x} WPTR={:#x}",
                    s.observed, s.shadow, s.rptr, s.wptr
                );
                for ((name, _), value) in TIMEOUT_REGS.iter().zip(s.regs) {
                    let _ = write!(w, " {name}={value:#x}");
                }
                let [modes, rptr, wptr] = s.shared;
                let _ = write!(
                    w,
                    " fw_shared_modes={modes:#x} fw_shared_rb={rptr:#x}/{wptr:#x} at_rptr={:x?}",
                    s.at_rptr
                );
            }
            Err(error) => {
                let _ = write!(w, " snapshot_refused={error:?}");
            }
        }
        let _ = writeln!(w);
    }
    /// `amdgpu_vcn_dec_ring_test_ib`: create then destroy session 1, each a
    /// direct submission (`amdgpu_ib_schedule`: insert_start, IB, fence,
    /// insert_end); wait for the destroy fence.
    async fn test_dec_ib(&mut self, i: usize) -> Result<(), Error> {
        let instance = self.vcn[i].as_mut().ok_or(Error::Invalid)?;
        let map = instance.memory.mapping();
        let fence_address = instance.address(FENCE[0]);
        let mut last = 0;
        for (k, create) in [(0, true), (1, false)] {
            let msg = instance.address(MSG[k]);
            let ib = instance.address(IBS[k]);
            let ring = &mut instance.dec;
            let seq = ring.next_seq();
            last = seq;
            self.hw.access(|io, l| {
                checked(io.read(l.reg(i, STATUS)))?;
                let words = dec_msg(create);
                for at in 0..1024u64 {
                    let word = words.get(at as usize).copied().unwrap_or(0);
                    io.write_memory(map, MSG[k] + at * 4, word);
                }
                for (at, &word) in dec_msg_ib(msg).iter().enumerate() {
                    io.write_memory(map, IBS[k] + at as u64 * 4, word);
                }
                ring.emit(io, map, &dec_start())?;
                ring.emit(io, map, &dec_ib(ib, 16))?;
                ring.emit(io, map, &dec_fence(fence_address, seq))?;
                ring.emit(io, map, &dec_end())?;
                ring.commit(io, map, l);
                Ok(())
            })?;
        }
        self.wait_fence(i, 0, last).await?;
        self.proof.dec_ib[i] = last;
        Ok(())
    }
    /// `amdgpu_vcn_enc_ring_test_ib`: initialize then close session 1 on
    /// ring j (`vcn_v2_0_enc_ring_emit_ib/_fence`, insert_end). Each
    /// VCN_ENC_CMD_IB names the IB's package dwords (`ib->length_dw`).
    async fn test_enc_ib(&mut self, i: usize, j: usize) -> Result<(), Error> {
        let instance = self.vcn[i].as_mut().ok_or(Error::Invalid)?;
        let map = instance.memory.mapping();
        let fence_address = instance.address(FENCE[1 + j]);
        let session = instance.address(SESSION);
        let mut last = 0;
        for (k, create) in [(2, true), (3, false)] {
            let ib = instance.address(IBS[k]);
            let ring = &mut instance.enc[j];
            let seq = ring.next_seq();
            last = seq;
            self.hw.access(|io, l| {
                checked(io.read(l.reg(i, STATUS)))?;
                let words = enc_msg_ib(session, create);
                for (at, &word) in words.iter().enumerate() {
                    io.write_memory(map, IBS[k] + at as u64 * 4, word);
                }
                let dwords = words.len() as u32;
                ring.emit(
                    io,
                    map,
                    &[cmd::ENC_IB, 0, ib as u32, (ib >> 32) as u32, dwords],
                )?;
                ring.emit(
                    io,
                    map,
                    &[
                        cmd::ENC_FENCE,
                        fence_address as u32,
                        (fence_address >> 32) as u32,
                        seq,
                        cmd::ENC_TRAP,
                    ],
                )?;
                ring.emit(io, map, &[cmd::ENC_END])?;
                ring.commit(io, map, l);
                Ok(())
            })?;
        }
        self.wait_fence(i, 1 + j, last).await?;
        self.proof.enc_ib[i][j] = last;
        Ok(())
    }
    /// `vcn_v3_0_stop` for every started instance (`_stop_dpg_mode` in
    /// DPG mode), and `jpeg_v3_0_stop` when JPEG runs. This is the hardware
    /// stop; the retained ColdBoot owner sends SMU PowerDownVcn afterwards
    /// when MM_DPM_PG is enabled. Nothing is restarted here.
    pub(crate) async fn stop(&mut self) -> Result<(), Error> {
        if !matches!(self.state, State::Running | State::Verified) {
            return Err(Error::Busy);
        }
        // A cancelled idle/resume may have left a PMFW or PSP command in
        // flight. Full shutdown cannot replay hardware writes in that state.
        if !matches!(self.runtime.phase, idle::Phase::Awake | idle::Phase::Asleep)
            || (self.jpeg_state == JpegState::Verified
                && !matches!(
                    self.runtime.jpeg.phase,
                    idle::Phase::Awake | idle::Phase::Asleep
                ))
        {
            return Err(Error::DeviceGone);
        }
        self.state = State::Stopping;
        let result = self.stop_inner().await;
        self.state = if result.is_ok() {
            State::Stopped
        } else {
            State::Failed
        };
        result
    }
    async fn stop_inner(&mut self) -> Result<(), Error> {
        if self.jpeg_state == JpegState::Verified {
            // jpeg_v3_0_hw_fini: a JPEG the idle work gated is already
            // stopped.
            if self.runtime.jpeg.phase == idle::Phase::Awake {
                self.jpeg_stop_hw().await?;
            }
            self.jpeg_state = JpegState::Stopped;
        }
        self.stop_instances().await
    }
    /// `jpeg_v3_0_stop` up to `amdgpu_dpm_enable_jpeg(false)`, which the
    /// caller sends: JMI soft reset, `jpeg_v3_0_enable_clock_gating`, then
    /// `jpeg_v3_0_enable_static_power_gating` (anti-hang on, and UVDJ off
    /// with `AMD_PG_SUPPORT_JPEG`).
    pub(crate) async fn jpeg_stop_hw(&mut self) -> Result<(), Error> {
        let off = self.pg.jpeg_off;
        self.hw.access(|io, l| {
            let r = |reg: Reg| l.reg(0, reg);
            update(io, r(JMI_CNTL), JMI_SOFT_RESET, JMI_SOFT_RESET)?;
            update(io, r(JPEG_CGC_GATE), JPEG_CGC_GATE_ALL, JPEG_CGC_GATE_ALL)?;
            update(io, r(JPEG_POWER_STATUS), JPEG_POWER_STATUS_MASK, 1)?;
            if off {
                io.write(r(PGFSM_CONFIG), PGFSM_UVDJ_OFF);
            }
            Ok(())
        })?;
        if off {
            let status = self.hw.layout.reg(0, PGFSM_STATUS);
            self.hw
                .wait_reg(
                    fence::Engine::Jpeg,
                    status,
                    PGFSM_UVDJ_OFF,
                    PGFSM_UVDJ_STATUS,
                )
                .await?;
        }
        Ok(())
    }
    async fn stop_instances(&mut self) -> Result<(), Error> {
        if self.runtime.phase == idle::Phase::Asleep {
            return Ok(());
        }
        let instances: alloc::vec::Vec<usize> = self.active().collect();
        for i in instances {
            if self.mode == StartMode::Dpg {
                self.stop_dpg(i).await?;
                continue;
            }
            self.stop_static(i).await?;
        }
        Ok(())
    }
    /// `vcn_v3_0_stop` without DPG for instance `i`: wait for idle and a
    /// clean LMI, stall UMC, block the VCPU and hold it in reset, soft-reset
    /// the LMI, clear the status, enable clock gating and, with
    /// `AMD_PG_SUPPORT_VCN`, power every tile off.
    pub(crate) async fn stop_static(&mut self, i: usize) -> Result<(), Error> {
        let (vcn_pg, mgcg) = (self.pg.vcn, self.cg.vcn);
        let engine = self.vcn[i].as_ref().ok_or(Error::Invalid)?.engine;
        let reg = |l: Layout, r: Reg| l.reg(i, r);
        let (status, lmi) = (reg(self.hw.layout, STATUS), reg(self.hw.layout, LMI_STATUS));
        // linux: n/a (literal 0x7, vcn_v3_0_stop)
        self.hw.wait_reg(engine, status, STATUS_IDLE, 0x7).await?;
        self.hw
            .wait_reg(engine, lmi, LMI_STATUS_CLEAN, LMI_STATUS_CLEAN)
            .await?;
        self.hw.access(|io, l| {
            update(
                io,
                reg(l, LMI_CTRL2),
                LMI_CTRL2_STALL_ARB_UMC,
                LMI_CTRL2_STALL_ARB_UMC,
            )
        })?;
        self.hw
            .wait_reg(engine, lmi, LMI_STATUS_UMC_CLEAN, LMI_STATUS_UMC_CLEAN)
            .await?;
        self.hw.access(|io, l| {
            let r = |x: Reg| reg(l, x);
            update(io, r(RB_ARB_CTRL), RB_ARB_VCPU_DIS, RB_ARB_VCPU_DIS)?;
            update_vcpu(io, l, i, VCPU_BLK_RST, VCPU_BLK_RST)?;
            update_vcpu(io, l, i, VCPU_CLK_EN, 0)?;
            update(io, r(SOFT_RESET), SOFT_RESET_LMI_UMC, SOFT_RESET_LMI_UMC)?;
            update(io, r(SOFT_RESET), SOFT_RESET_LMI, SOFT_RESET_LMI)?;
            io.write(r(STATUS), 0);
            enable_clock_gating(io, l, i, mgcg)?;
            if !vcn_pg {
                checked(io.read(r(STATUS)))?;
                return Ok(());
            }
            // vcn_v3_0_enable_static_power_gating, AMD_PG_SUPPORT_VCN:
            // the tiles-off indicator, then every tile off.
            update(io, r(POWER_STATUS), POWER_STATUS_MASK, POWER_TILES_OFF)?;
            io.write(r(PGFSM_CONFIG), PGFSM_ALL_OFF);
            Ok(())
        })?;
        if vcn_pg {
            let pgfsm = reg(self.hw.layout, PGFSM_STATUS);
            self.hw
                .wait_reg(engine, pgfsm, PGFSM_ALL_OFF, PGFSM_STATUS_MASK)
                .await?;
            // The read-back that orders the writes. UVD_STATUS is in the
            // gated domain now, so its value proves nothing.
            self.hw.access(|io, l| {
                io.read(reg(l, STATUS));
                Ok(())
            })?;
        }
        Ok(())
    }
    /// `jpeg_v3_0_early_init` harvest check, `jpeg_v3_0_hw_init` (doorbell
    /// range) and `amdgpu_jpeg_dec_ring_test_ring`, whose begin_use runs
    /// `jpeg_v3_0_start` with JPEG power gating disabled.
    pub(crate) async fn start_jpeg(&mut self) -> Result<(), Error> {
        if self.jpeg_state != JpegState::Prepared {
            return Err(Error::Busy);
        }
        self.jpeg_state = JpegState::Starting;
        let result = self.start_jpeg_inner().await;
        self.jpeg_state = match result {
            Ok(true) => JpegState::Verified,
            Ok(false) => JpegState::Absent,
            Err(_) => JpegState::Failed,
        };
        result.map(|_| ())
    }
    async fn start_jpeg_inner(&mut self) -> Result<bool, Error> {
        let jpeg = self.jpeg.as_mut().ok_or(Error::Invalid)?;
        let map = jpeg.memory.mapping();
        let r = |l: Layout, reg: Reg| l.reg(0, reg);
        let nbio_v7_2 = self.nbio_v7_2;
        let present = self.hw.access(|io, l| {
            if l.jpeg_reads_harvesting() {
                let harvest = checked(io.read(r(l, CC_UVD_HARVESTING)))?;
                if harvest & CC_UVD_DISABLE != 0 {
                    return Ok(false);
                }
            }
            // linux-lit: 1=RCC_DEV0_EPF0_RCC_DOORBELL_APER_EN__BIF_DOORBELL_APER_EN_MASK
            if checked(io.read(l.nbio(NBIO_DOORBELL_APER_EN)))? & 1 == 0 {
                return Err(Error::Invalid);
            }
            io.zero_memory(map, 0, JPEG_BYTES);
            flush(io, l);
            // jpeg_v3_0_hw_init: the VCN0 range starts at the VCN0 ring base.
            vcn_doorbell_range(io, l, nbio_v7_2, 0, doorbell::VCN_BASE)?;
            Ok(true)
        })?;
        if !present {
            return Ok(false);
        }
        jpeg.memory.publish();
        // gfx_v10_0_gpu_early_init's GB_ADDR_CONFIG sample, at boot with GC
        // powered, when no VCN start took it (`start_inner`).
        if !self.runtime.gb_addr_config_cached() {
            let gb = self
                .hw
                .access(|io, l| checked(io.read(l.gc + u64::from(GB_ADDR_CONFIG) * 4)))?;
            self.runtime.cache_gb_addr_config(gb);
        }
        // The ring test's begin_use: jpeg_v3_0_start (the SMU stage already
        // sent PowerUpJpeg).
        self.jpeg_start_hw().await?;
        let jpeg = self.jpeg.as_mut().ok_or(Error::Invalid)?;
        let ring = &mut jpeg.ring;
        self.hw.access(|io, l| {
            // amdgpu_jpeg_dec_ring_test_ring
            // linux: n/a (literal in amdgpu_jpeg_dec_ring_test_ring)
            io.write(r(l, JPEG_PITCH), 0xcafe_dead);
            checked(io.read(r(l, JPEG_PITCH)))?;
            ring.emit(
                io,
                map,
                &[cmd::packet0(cmd::JPEG_INTERNAL_PITCH), 0xabad_cafe],
            )?;
            ring.commit(io, map, l);
            Ok(())
        })?;
        self.hw
            .poll(fence::Engine::Jpeg, REG_TIMEOUT_MS, |io, l| {
                Ok((checked(io.read(r(l, JPEG_PITCH)))? == 0xabad_cafe).then_some(()))
            })
            .await?;
        self.proof.jpeg_ring = true;
        Ok(true)
    }
    /// `jpeg_v3_0_start` after `amdgpu_dpm_enable_jpeg(true)`, which the
    /// caller sends: `jpeg_v3_0_disable_static_power_gating` (UVDJ on with
    /// `AMD_PG_SUPPORT_JPEG`, anti-hang off, static PG mode),
    /// `jpeg_v3_0_disable_clock_gating`, the tiling, JMI and interrupt
    /// enables and the ring registers. The ring restarts at zero; its fence
    /// sequence and memory are kept. The tiling is the boot sample of
    /// GB_ADDR_CONFIG (`adev->gfx.config.gb_addr_config`): a runtime
    /// `begin_use` runs while GFX may be in GFXOFF, where GC registers are
    /// not readable and must not be touched.
    pub(crate) async fn jpeg_start_hw(&mut self) -> Result<(), Error> {
        let (power_on, mgcg) = (self.pg.jpeg_on, self.cg.jpeg);
        let gb = self.runtime.gb_addr_config()?;
        let r = |l: Layout, reg: Reg| l.reg(0, reg);
        if power_on {
            self.hw.access(|io, l| {
                io.write(r(l, PGFSM_CONFIG), PGFSM_UVDJ_ON);
                Ok(())
            })?;
            let status = self.hw.layout.reg(0, PGFSM_STATUS);
            self.hw
                .wait_reg(fence::Engine::Jpeg, status, 0, PGFSM_UVDJ_STATUS)
                .await?;
        }
        let jpeg = self.jpeg.as_mut().ok_or(Error::Invalid)?;
        let address = jpeg.memory.address();
        let ring = &mut jpeg.ring;
        ring.reset();
        self.hw.access(|io, l| {
            // anti-hang off, static PG mode
            update(io, r(l, JPEG_POWER_STATUS), JPEG_POWER_STATUS_MASK, 0)?;
            update(io, r(l, JPEG_POWER_STATUS), JPEG_PG_MODE, 0)?;
            // jpeg_v3_0_disable_clock_gating: DYN_CLOCK_MODE set with
            // AMD_CG_SUPPORT_JPEG_MGCG. Without it Linux clears
            // `~JPEG_CGC_CTRL__DYN_CLOCK_MODE__SHIFT`, which is `~0`, so
            // DYN_CLOCK_MODE stays as read; this follows it.
            let ctrl = checked(io.read(r(l, JPEG_CGC_CTRL)))?;
            let set = if mgcg {
                JPEG_CGC_CTRL_DYN
            } else {
                JPEG_CGC_CTRL_DYN & !JPEG_CGC_DYN_CLOCK_MODE
            };
            io.write(r(l, JPEG_CGC_CTRL), ctrl | set);
            update(io, r(l, JPEG_CGC_GATE), JPEG_CGC_GATE_ALL, 0)?;
            update(io, r(l, JPEG_CGC_CTRL), JPEG_CGC_CTRL_MODES, 0)?;
            io.write(r(l, JPEG_DEC_GFX10_ADDR_CONFIG), gb);
            io.write(r(l, JPEG_ENC_GFX10_ADDR_CONFIG), gb);
            update(io, r(l, JMI_CNTL), JMI_SOFT_RESET, 0)?;
            update(
                io,
                r(l, JPEG_SYS_INT_EN),
                JPEG_SYS_INT_DJRBC,
                JPEG_SYS_INT_DJRBC,
            )?;
            io.write(r(l, LMI_JRBC_RB_VMID), 0);
            // linux-lit: 3=UVD_JRBC_RB_CNTL__RB_NO_FETCH_MASK | UVD_JRBC_RB_CNTL__RB_RPTR_WR_EN_MASK
            io.write(r(l, JRBC_RB_CNTL), 3);
            io.write(r(l, LMI_JRBC_RB_BAR_LOW), address as u32);
            io.write(r(l, LMI_JRBC_RB_BAR_HIGH), (address >> 32) as u32);
            io.write(r(l, JRBC_RB_RPTR), 0);
            io.write(r(l, JRBC_RB_WPTR), 0);
            io.write(r(l, JRBC_RB_CNTL), 2); // linux-lit: 2=UVD_JRBC_RB_CNTL__RB_RPTR_WR_EN_MASK
            io.write(r(l, JRBC_RB_SIZE), RING_DW);
            let wptr = checked(io.read(r(l, JRBC_RB_WPTR)))?;
            if wptr >= RING_DW {
                return Err(Error::Invalid);
            }
            ring.wptr = wptr;
            Ok(())
        })
    }
}

/// Kernel queue a VCN/JPEG trap completed (`vcn_v3_0_process_interrupt`,
/// `jpeg_v3_0_process_interrupt`). One fence slot per VCN instance.
pub fn fence_engine(iv: &crate::amdgpu_ih_navi22::Iv) -> Option<fence::Engine> {
    use crate::amdgpu_ih_navi22::{source, Source};
    let from = Source {
        client: iv.client,
        src: iv.src,
    };
    if from == source::JPEG_DEC {
        return Some(fence::Engine::Jpeg);
    }
    if from == source::VCN0_DEC || source::VCN0_ENC.contains(&from) {
        return Some(fence::Engine::Vcn0);
    }
    (from == source::VCN1_DEC || source::VCN1_ENC.contains(&from)).then_some(fence::Engine::Vcn1)
}
/// IH sources the started engines raise. VCN traps need no arming:
/// `vcn_v3_0_set_interrupt_state` is empty and UVD_MASTINT_EN is set by start.
pub fn interrupt_sources(status: Status) -> alloc::vec::Vec<crate::amdgpu_ih_navi22::Source> {
    use crate::amdgpu_ih_navi22::source;
    let mut sources = alloc::vec::Vec::new();
    for (i, (dec, enc)) in [
        (source::VCN0_DEC, source::VCN0_ENC),
        (source::VCN1_DEC, source::VCN1_ENC),
    ]
    .into_iter()
    .enumerate()
    {
        if status.proof.dec_ring[i] {
            sources.push(dec);
            sources.extend_from_slice(&enc);
        }
    }
    if status.jpeg == JpegState::Verified {
        sources.push(source::JPEG_DEC);
    }
    sources
}
/// Forward VCN/JPEG traps to fence waiters with one IH waiter, like the
/// kernel-queue router. Waits keep polling; interrupts only shorten them.
pub fn route_interrupts(
    ih: &crate::amdgpu_ih_navi22::Handle,
    status: Status,
) -> Result<(), crate::amdgpu_ih_navi22::Error> {
    use crate::amdgpu_ih_navi22::Delivery;
    let mut subscriptions = ih.subscriptions();
    let mut added = false;
    for from in interrupt_sources(status) {
        match subscriptions.add(from) {
            Ok(()) => added = true,
            // Routed by an earlier start on this same IH: an s0ix resume keeps
            // the hub and its subscriptions, and that forwarder still delivers.
            Err(crate::amdgpu_ih_navi22::Error::Busy) => {}
            Err(error) => return Err(error),
        }
    }
    if !added {
        return Ok(());
    }
    let router = async move {
        loop {
            match subscriptions.wait().await {
                Ok(iv) => {
                    if let Some(engine) = fence_engine(&iv) {
                        crate::amdgpu_navi22_cs::fence_interrupt(engine);
                        fence::notify(engine);
                    }
                }
                Err(_) => {
                    fence::notify_all();
                    return;
                }
            }
        }
    };
    // amdgpu_fence_process runs from the IH vector's hard IRQ here too
    // (vcn_v3_0_process_interrupt, jpeg_v2_0_process_interrupt): the router
    // follows that vector, as the kernel-queue router does.
    match ih.delivery() {
        Delivery::Msi { vector } | Delivery::MsiX { vector } => {
            // Built-in domain scoping (#4011 S4): DRIVER_2 ("graphics").
            narf_interrupts::irq_thread::spawn_irq_thread_in_domain(
                vector,
                router,
                narf_lib::id::DomainId::DRIVER_2,
            );
        }
        Delivery::Pending | Delivery::Polling => {
            narf_scheduler::spawn_in_domain(router, narf_lib::id::DomainId::DRIVER_2);
        }
    }
    Ok(())
}

/// Owner of the Navi22 VCN 3.0 instances and JPEG 3.0 kernel rings.
#[derive(Debug)]
pub struct Media {
    engine: Engine<Mmio>,
    /// Client submission (None: MMHUB unresolved, media stays kernel-only).
    client: Option<Client>,
}
impl Media {
    pub(crate) fn vcn_power_gated(&self) -> bool {
        self.engine.runtime.gated()
    }
    /// The unharvested VCN instances this owner programs.
    pub fn active_instances(&self) -> [bool; 2] {
        [self.engine.vcn[0].is_some(), self.engine.vcn[1].is_some()]
    }
    /// Reserve per-instance VCPU/ring/IB storage without device I/O.
    /// `instances` is the unharvested VCN mask whose firmware PSP loads;
    /// JPEG exists when instance 0 does (`num_jpeg_inst = 1`) and the VCN
    /// has one ([`Layout::has_jpeg`]: not on Navi24).
    ///
    /// # Safety
    /// Caller exclusively owns this physical Navi22 GPU's VCN/JPEG blocks,
    /// the NBIF MMSCH doorbell ranges, HDP, the BAR2 doorbell page and the
    /// permanent VRAM pool. No other VCN owner may exist. The firmware TMR
    /// that PSP fills must stay alive for as long as this owner.
    pub unsafe fn new(
        gpu: &AmdGpu,
        authority: Cap<BusDeviceCap, Write>,
        pool: &Pool,
        doorbells: crate::amdgpu_cp_navi22::Doorbells,
        instances: u8,
        firmware_bytes: usize,
    ) -> Result<Self, Error> {
        let layout = Layout::resolve(gpu, instances)?;
        let mode = if DPG.load(Ordering::Relaxed) {
            StartMode::Dpg
        } else {
            StartMode::Static
        };
        Self::with_layout(
            gpu,
            authority,
            pool,
            doorbells,
            instances,
            firmware_bytes,
            layout,
            None,
            (mode, StaticPg::NAVI22, Mgcg::NAVI22),
        )
    }
    /// Reserve Raphael's one VCN 3.1.2 instance and its JPEG: the same
    /// `vcn_v3_0`/`jpeg_v3_0` start, with NBIO 7.2's doorbell range, no HDP
    /// read cache, `smu_interface_type` 2 and no JPEG harvest read. PMFW must
    /// have powered VCN and JPEG up (`PowerUpVcn`/`PowerUpJpeg`) before
    /// `start`. `pg_flags` (Linux's, under `amdgpu.pg_mask`) choose the
    /// start ([`StartMode::linux`]) and the static power gating
    /// ([`StaticPg::linux`]); `cg_flags` (under `amdgpu.cg_mask`) the
    /// media clock gating ([`Mgcg::linux`]).
    ///
    /// # Safety
    /// As `new`, for Raphael.
    pub unsafe fn new_raphael(
        gpu: &AmdGpu,
        authority: Cap<BusDeviceCap, Write>,
        pool: &Pool,
        doorbells: crate::amdgpu_cp_navi22::Doorbells,
        firmware_bytes: usize,
        pg_flags: u32,
        cg_flags: u64,
    ) -> Result<Self, Error> {
        let (layout, nbio) = Layout::resolve_raphael(gpu, 1)?;
        Self::with_layout(
            gpu,
            authority,
            pool,
            doorbells,
            1,
            firmware_bytes,
            layout,
            Some(nbio),
            (
                StartMode::linux(pg_flags),
                StaticPg::linux(pg_flags),
                Mgcg::linux(cg_flags),
            ),
        )
    }
    /// Reserve Rembrandt's one VCN 3.1.1 instance and its JPEG: the same
    /// `vcn_v3_0`/`jpeg_v3_0` start, with NBIO 7.2's doorbell range, no HDP
    /// read cache, `smu_interface_type` 1 and no JPEG harvest read. PMFW must
    /// have powered VCN and JPEG up (`PowerUpVcn`/`PowerUpJpeg`) before
    /// `start`. `pg_flags` (Linux's, under `amdgpu.pg_mask`) choose the
    /// start ([`StartMode::linux`]) and the static power gating
    /// ([`StaticPg::linux`]); `cg_flags` (under `amdgpu.cg_mask`) the
    /// media clock gating ([`Mgcg::linux`]).
    ///
    /// # Safety
    /// As `new`, for Rembrandt.
    pub unsafe fn new_rembrandt(
        gpu: &AmdGpu,
        authority: Cap<BusDeviceCap, Write>,
        pool: &Pool,
        doorbells: crate::amdgpu_cp_navi22::Doorbells,
        firmware_bytes: usize,
        pg_flags: u32,
        cg_flags: u64,
    ) -> Result<Self, Error> {
        let (layout, nbio) = Layout::resolve_rembrandt(gpu, 1)?;
        Self::with_layout(
            gpu,
            authority,
            pool,
            doorbells,
            1,
            firmware_bytes,
            layout,
            Some(nbio),
            (
                StartMode::linux(pg_flags),
                StaticPg::linux(pg_flags),
                Mgcg::linux(cg_flags),
            ),
        )
    }
    #[allow(clippy::too_many_arguments)]
    fn with_layout(
        gpu: &AmdGpu,
        authority: Cap<BusDeviceCap, Write>,
        pool: &Pool,
        doorbells: crate::amdgpu_cp_navi22::Doorbells,
        instances: u8,
        firmware_bytes: usize,
        layout: Layout,
        nbio_v7_2: Option<crate::amdgpu_nbio_v7_2::Banks>,
        (mode, pg, cg): (StartMode, StaticPg, Mgcg),
    ) -> Result<Self, Error> {
        let firmware_bytes = u32::try_from(firmware_bytes).map_err(|_| Error::Invalid)?;
        if firmware_bytes == 0 || firmware_bytes > 4 << 20 {
            return Err(Error::Invalid);
        }
        let mut vcn = [None, None];
        for (i, slot) in vcn.iter_mut().enumerate() {
            if instances & (1 << i) != 0 {
                *slot = Some(Instance::new(pool, i as u32)?);
            }
        }
        // JPEG exists with instance 0, where the VCN has one.
        let jpeg = if instances & 1 != 0 && layout.has_jpeg() {
            Some(Jpeg::new(pool)?)
        } else {
            None
        };
        let client = Client::new(gpu, pool, instances, jpeg.is_some());
        Ok(Self {
            client,
            engine: Engine {
                runtime: idle::Runtime::new(),
                enc_count: if crate::amdgpu_rdna2::for_pci_id(gpu.chip.vid, gpu.chip.did)
                    .is_some_and(|p| p.asic == "navi24")
                {
                    0
                } else {
                    2
                },
                hw: Hw {
                    io: Mmio {
                        regs: gpu.regs,
                        doorbells: doorbells.region(),
                    },
                    authority,
                    layout,
                },
                vcn,
                jpeg_state: if jpeg.is_some() {
                    JpegState::Prepared
                } else {
                    JpegState::Absent
                },
                jpeg,
                firmware_bytes,
                timing: LINUX_TIMING,
                mode,
                pg,
                cg,
                paused: [false; 2],
                state: State::Prepared,
                proof: Proof {
                    instances,
                    ..Proof::default()
                },
                nbio_v7_2,
            },
        })
    }
    /// Power, clock, boot and ring-test every owned VCN instance once.
    /// In DPG mode `psp` (which loaded the images) programs each
    /// instance's protected registers from its DPG register list.
    ///
    /// # Safety
    /// PSP loaded the VCN images reported in `firmware` into the retained
    /// TMR, both hubs' VMID0 are ready, NBIF doorbells are enabled, and
    /// `new`'s contract still holds. `power` is the SMU's enabled features.
    /// Failure or cancellation leaves the owner unusable until device reset.
    pub async unsafe fn start(
        &mut self,
        firmware: crate::amdgpu_psp_ring::MediaFirmware,
        power: Option<crate::amdgpu_smu_navi22::PowerStatus>,
        psp: &mut crate::amdgpu_psp_ring::Psp,
    ) -> Result<(), Error> {
        self.engine.start(firmware, power, psp).await
    }
    pub fn mode(&self) -> StartMode {
        self.engine.mode
    }
    /// Start JPEG and ring-test it once (instance 0 register space).
    ///
    /// # Safety
    /// Same contract as `start`; JPEG shares instance 0's power controller.
    pub async unsafe fn start_jpeg(&mut self) -> Result<(), Error> {
        self.engine.start_jpeg().await
    }
    /// Decode and encode IB tests with fences on every started ring.
    pub async fn test_ib(&mut self) -> Result<(), Error> {
        self.engine.test_ib().await
    }
    /// Quiesce and halt every started engine (no restart support).
    ///
    /// # Safety
    /// No other client may have work outstanding on these engines.
    pub async unsafe fn stop(&mut self) -> Result<(), Error> {
        self.engine.stop().await
    }
    pub fn status(&self) -> Status {
        Status {
            state: self.engine.state,
            jpeg: self.engine.jpeg_state,
            proof: self.engine.proof,
        }
    }
    /// Return to Prepared on the same instance, JPEG and client buffers, for
    /// vcn_v3_0_hw_init after a reset: every ring empty with no sequence, the
    /// idle runtime fresh, no instance paused. `start` clears the memory.
    ///
    /// # Safety
    /// The GPU was reset since this owner last ran, so nothing can still
    /// reach its memory, and no future of its steps is alive.
    pub(crate) unsafe fn rearm(&mut self) {
        // SAFETY: forwarded.
        unsafe { self.engine.rearm() }
    }
    /// See `Engine::fences_signalled`.
    pub(crate) fn fences_signalled(&mut self) -> Result<bool, Error> {
        self.engine.fences_signalled()
    }
    /// See `Engine::suspend`.
    pub(crate) async fn suspend(&mut self) -> Result<(), Error> {
        self.engine.suspend().await
    }
    /// See `Engine::forget_saved`.
    pub(crate) fn forget_saved(&mut self) {
        self.engine.forget_saved()
    }
    /// See `Engine::sessions_restored`.
    pub(crate) fn sessions_restored(&self) -> bool {
        self.engine.sessions_restored()
    }
}

// ── Client submission (append-only) ─────────────────────────────────────
//
// User jobs on instance 0's decode ring, both encode rings and the JPEG
// ring, framed by `amdgpu_navi22_submit::encode_media` under the client's
// VMID on MMHUB. They continue each kernel ring's fence sequence (the IB
// tests' last value) and complete through the same IH VCN/JPEG traps
// (`route_interrupts`). Instance 1 takes no client work: Linux's
// `vcn_v3_0_limit_sched` would move every non-H.264/HEVC/VP9 decode to
// instance 0 anyway, and on this card VCN1 is harvested.
use crate::amdgpu_navi22_submit::{self as submit, Ib, MediaRing, VmRef};

/// One kernel copy slot of a JPEG job's IBs (`amdgpu_jpeg_dec_parse_cs`
/// validates a copy executed at VMID 0); one slot per outstanding job.
pub(crate) const JPEG_IB_SLOT: u64 = 64 << 10; // linux: n/a (NARF bound on one JPEG job's IB bytes)
/// The JPEG ring's fence dword, after its wptr shadow.
pub(crate) const JPEG_FENCE: u64 = RING_BYTES + 64; // linux: n/a (NARF layout)

/// Client-submission state of the media owner.
#[derive(Debug)]
pub(crate) struct Client {
    /// The MMHUB registers of the ring-side VM flush.
    pub hub: submit::MediaHub,
    /// OSSSYS segment-0 dword base, for the MMHUB IH VMID LUT.
    pub oss: u32,
    /// Unharvested VCN instances (MMHUB invalidation-engine order).
    pub instances: u8,
    /// JPEG IB copies: `HW_SUBMISSIONS` slots of `JPEG_IB_SLOT` bytes.
    pub jpeg_ibs: Option<Reservation>,
}
impl Client {
    fn new(gpu: &AmdGpu, pool: &Pool, instances: u8, jpeg: bool) -> Option<Self> {
        let raphael = crate::amdgpu_rdna2::apu_for_pci_id(gpu.chip.vid, gpu.chip.did)
            == Some(&crate::amdgpu_rdna2::RAPHAEL);
        let hub = if raphael {
            // amdgpu_discovery.c gives MMHUB 2.3.0/2.4.x mmhub_v2_3: its
            // registers on base index 1, strides of 8.
            let base = crate::amdgpu_psp_ring::bank(
                gpu,
                ip::HW_ID_MMHUB,
                &[(2, 3, 0), (2, 4, 0), (2, 4, 1)],
                1,
                submit::MM23_LAST,
            )
            .ok()?;
            submit::MediaHub::mmhub_v2_3(u32::try_from(base / 4).ok()?)
        } else {
            // linux: n/a (MMHUB 2.1.0 discovery version)
            let base = crate::amdgpu_psp_ring::bank(
                gpu,
                ip::HW_ID_MMHUB,
                crate::amdgpu_rdna2::GMC_MMHUB_VERSIONS,
                0,
                submit::MM_PTB_HI,
            )
            .ok()?;
            submit::MediaHub::mmhub_v2_0(u32::try_from(base / 4).ok()?)
        };
        // navi10_ih's osssys_5_0_0 registers, which APUs' 5.2.x keep.
        let oss_versions = if raphael {
            crate::amdgpu_rdna2::NAVI10_IH_OSSSYS_VERSIONS
        } else {
            // linux: n/a (OSSSYS 5.0.3 discovery version)
            crate::amdgpu_rdna2::IH_OSSSYS_VERSIONS
        };
        let oss = crate::amdgpu_psp_ring::bank(
            gpu,
            ip::HW_ID_OSSSYS,
            oss_versions,
            0,
            submit::IH_VMID_LUT_LAST,
        )
        .ok()?;
        let jpeg_ibs = if jpeg {
            pool.reserve(JPEG_IB_SLOT * u64::from(submit::HW_SUBMISSIONS))
                .ok()
                .map(|mut r| {
                    // Fetched by JPEG once a job uses it; never recycled.
                    r.publish();
                    r
                })
        } else {
            None
        };
        Some(Self {
            hub,
            oss: u32::try_from(oss / 4).ok()?,
            instances,
            jpeg_ibs,
        })
    }
}

/// Lock-free reader of the client media rings' fences (dec, enc0, enc1,
/// JPEG), sampled after an HDP read-cache invalidate like `FenceReader`.
#[derive(Clone, Copy, Debug)]
pub struct MediaFenceReader {
    regs: MmioRegion,
    hdp_invalidate: Option<u64>,
    /// `Layout::liveness`.
    liveness: u64,
    slots: [Option<(MmioRegion, u64)>; 4],
    authority: Cap<BusDeviceCap, Write>,
}
impl MediaFenceReader {
    /// The last sequence `ring` wrote; None when it takes no client work.
    pub fn completed(&self, ring: MediaRing) -> Result<Option<u32>, Error> {
        let Some((slot, offset)) = self.slots[ring.index()] else {
            return Ok(None);
        };
        let (regs, hdp, liveness) = (self.regs, self.hdp_invalidate, self.liveness);
        self.authority
            .invoke(Op(|| {
                // SAFETY: the HDP and liveness registers lie in the BAR5 banks
                // Layout bounded; the slot is a published, permanent ring
                // reservation whose fence dword is in bounds.
                unsafe {
                    if let Some(hdp) = hdp {
                        regs.write32(hdp, 1);
                    }
                    checked(regs.read32(liveness))?;
                    barrier(Ordering::SeqCst);
                    Ok(Some(slot.read32(offset)))
                }
            }))
            .map_err(|_| Error::Revoked)?
    }
}

impl<I: Io> Engine<I> {
    /// Whether `ring` passed its kernel ring and IB tests.
    pub(crate) fn client_ready(&self, ring: MediaRing) -> bool {
        match ring {
            MediaRing::Jpeg => self.jpeg_state == JpegState::Verified,
            MediaRing::Dec => {
                self.state == State::Verified && self.proof.dec_ring[0] && self.proof.dec_ib[0] != 0
            }
            MediaRing::Enc(j) => {
                let j = usize::from(j & 1);
                self.state == State::Verified
                    && self.proof.enc_ring[0][j]
                    && self.proof.enc_ib[0][j] != 0
            }
        }
    }
    /// The ring, its reservation's mapping and MC address, and the ring's
    /// fence offset in it.
    fn client_ring(&mut self, ring: MediaRing) -> Result<(&mut Ring, MmioRegion, u64, u64), Error> {
        if !self.client_ready(ring) {
            return Err(Error::Busy);
        }
        client_ring(&mut self.vcn[0], &mut self.jpeg, ring)
    }
    /// (last completed, throttle) sequences of client ring `ring`.
    pub(crate) fn client_fences(&mut self, ring: MediaRing) -> Result<(u32, u32), Error> {
        let (r, map, _, fence_at) = self.client_ring(ring)?;
        let throttle = r.seq.wrapping_sub(submit::HW_SUBMISSIONS - 1);
        let completed = self.hw.access(|io, l| {
            invalidate(io, l);
            checked(io.read(l.liveness()))?;
            Ok(io.read_memory(map, fence_at))
        })?;
        Ok((completed, throttle))
    }
    /// Job-timeout samples (`amdgpu_navi22_tdr`, Linux's per-ring
    /// drm_sched `video_timeout`) of the client rings in `rings` (bit
    /// `MediaRing::index()`) that passed their ring and IB tests: each ring's
    /// last sequence and its fence writeback, read after one HDP invalidate.
    /// An all-ones invalidate read-back is device loss.
    pub(crate) fn client_progress(
        &mut self,
        rings: u8,
    ) -> Result<alloc::vec::Vec<crate::amdgpu_navi22_tdr::Progress>, Error> {
        let mut slots = alloc::vec::Vec::new();
        for ring in MediaRing::ALL {
            if rings & 1 << ring.index() == 0 || !self.client_ready(ring) {
                continue;
            }
            let (r, map, _, fence_at) = client_ring(&mut self.vcn[0], &mut self.jpeg, ring)?;
            let engine = if ring == MediaRing::Jpeg {
                fence::Engine::Jpeg
            } else {
                fence::Engine::Vcn0
            };
            slots.push((ring, engine, r.seq, map, fence_at));
        }
        let mut samples = alloc::vec::Vec::new();
        samples
            .try_reserve_exact(slots.len())
            .map_err(|_| Error::Allocation)?;
        self.hw.access(|io, l| {
            invalidate(io, l);
            checked(io.read(l.liveness()))?;
            for &(ring, engine, emitted, map, fence_at) in &slots {
                samples.push(crate::amdgpu_navi22_tdr::Progress {
                    engine,
                    media: Some(ring),
                    emitted,
                    signaled: io.read_memory(map, fence_at),
                });
            }
            Ok(())
        })?;
        Ok(samples)
    }
    /// Timeout-only evidence for a client job on `ring` whose fence `seq`
    /// never landed (`amdgpu_navi22_tdr`): the IB-timeout register line for
    /// a VCN0 ring, the JRBC pointers and JPEG power state for JPEG.
    pub(crate) fn report_client_timeout(&mut self, ring: MediaRing, seq: u32) {
        use core::fmt::Write;
        match ring {
            MediaRing::Dec => self.report_ring_timeout(0, 0, seq, "client job timeout"),
            MediaRing::Enc(j) => {
                self.report_ring_timeout(0, 1 + usize::from(j & 1), seq, "client job timeout")
            }
            MediaRing::Jpeg => {
                let Some(jpeg) = self.jpeg.as_ref() else {
                    return;
                };
                let (map, wptr) = (jpeg.memory.mapping(), jpeg.ring.wptr);
                let regs = [
                    ("RPTR", JRBC_RB_RPTR),
                    ("WPTR", JRBC_RB_WPTR),
                    ("RB_CNTL", JRBC_RB_CNTL),
                    ("JPEG_POWER_STATUS", JPEG_POWER_STATUS),
                    ("PGFSM_STATUS", PGFSM_STATUS),
                ];
                let mut values = [0u32; 5];
                let mut observed = 0;
                let read = self.hw.access(|io, l| {
                    for (value, (_, reg)) in values.iter_mut().zip(regs) {
                        *value = io.read(l.reg(0, reg));
                    }
                    invalidate(io, l);
                    observed = io.read_memory(map, JPEG_FENCE);
                    Ok(())
                });
                let mut w = narf_console::Writer;
                let _ = write!(
                    w,
                    "amdgpu: JPEG client job timeout: submitted_wptr={wptr:#x} expected={seq:#x}"
                );
                match read {
                    Ok(()) => {
                        let _ = write!(w, " observed={observed:#x}");
                        for ((name, _), value) in regs.iter().zip(values) {
                            let _ = write!(w, " {name}={value:#x}");
                        }
                    }
                    Err(error) => {
                        let _ = write!(w, " snapshot_refused={error:?}");
                    }
                }
                let _ = writeln!(w);
            }
        }
    }
    /// Queue one client job on `ring` (see `amdgpu_navi22_submit`'s media
    /// section). JPEG IBs arrive as validated copies (`copies`, one per IB),
    /// written to a kernel slot and fetched at VMID 0; VCN IBs run from the
    /// client's VA. `vm` is the job's MMHUB grant (`media_grant`). `Busy`:
    /// two jobs outstanding — wait for the throttle sequence of
    /// [`Engine::client_fences`] and retry.
    pub(crate) fn submit_client(
        &mut self,
        client: &Client,
        ring: MediaRing,
        vm: VmRef,
        ibs: &[Ib],
        copies: &[alloc::vec::Vec<u32>],
    ) -> Result<u32, Error> {
        // `begin_use` ungated the engine the ring runs on.
        let awake = if ring == MediaRing::Jpeg {
            self.runtime.jpeg.phase
        } else {
            self.runtime.phase
        };
        if awake != idle::Phase::Awake {
            return Err(Error::Busy);
        }
        submit::validate_media(vm, ibs).map_err(|_| Error::Invalid)?;
        let jpeg_slot = if ring == MediaRing::Jpeg {
            let pool = client.jpeg_ibs.as_ref().ok_or(Error::Unsupported)?;
            let bytes: u64 = copies.iter().map(|c| c.len() as u64 * 4).sum();
            if copies.len() != ibs.len()
                || copies
                    .iter()
                    .zip(ibs)
                    .any(|(c, ib)| c.len() != ib.dwords as usize)
                || bytes > JPEG_IB_SLOT
            {
                return Err(Error::Invalid);
            }
            Some((pool.mapping(), pool.address()))
        } else {
            if !copies.is_empty() {
                return Err(Error::Invalid);
            }
            None
        };
        let (completed, throttle) = self.client_fences(ring)?;
        if !fence::signaled(completed, throttle) {
            return Err(Error::Busy);
        }
        let engine = ring.inv_engine_for(client.instances, self.enc_count as u8);
        let (r, map, base, fence_at) = client_ring(&mut self.vcn[0], &mut self.jpeg, ring)?;
        let (fence_address, ring_base) = (base + fence_at, base + r.base);
        let seq = r.next_seq();
        // JPEG copies go to slot `seq % HW_SUBMISSIONS`, free once the job
        // two behind (the throttle fence) completed.
        let mut kernel_ibs = alloc::vec::Vec::new();
        let mut placed = alloc::vec::Vec::new();
        if let Some((pool_map, pool_mc)) = jpeg_slot {
            let mut at = u64::from(seq % submit::HW_SUBMISSIONS) * JPEG_IB_SLOT;
            for copy in copies {
                kernel_ibs.push(Ib {
                    va: pool_mc + at,
                    dwords: copy.len() as u32,
                    flags: 0,
                });
                placed.push((pool_map, at, copy));
                at += copy.len() as u64 * 4;
            }
        }
        let frame = submit::MediaFrame {
            ring,
            hub: client.hub,
            // HDP 5.0's bank, which Layout bounds inside the sub-4 GiB
            // register BAR. A native x86 APU skips
            // amdgpu_device_{flush,invalidate}_hdp.
            hdp: self.hw.layout.hdp.map(|hdp| (hdp.get() / 4) as u32),
            engine,
            flush: vm.flush.then_some(vm),
            pasid_map: (vm.flush && vm.map_pasid).then_some((
                client.oss + submit::IH_VMID_0_LUT_MM + u32::from(vm.vmid),
                vm.pasid,
            )),
            vmid: vm.vmid,
            ibs: if jpeg_slot.is_some() {
                &kernel_ibs
            } else {
                ibs
            },
            fence: fence_address,
            seq,
            ring_base,
        };
        let words = submit::encode_media(&frame);
        let fits = words.len() as u32 + r.align() <= RING_DW / submit::HW_SUBMISSIONS;
        let result = if fits {
            self.hw.access(|io, l| {
                for (pool_map, at, copy) in &placed {
                    for (k, &word) in copy.iter().enumerate() {
                        io.write_memory(*pool_map, at + k as u64 * 4, word);
                    }
                }
                r.emit(io, map, &words)?;
                // Pads, publishes the shadow wptr, flushes HDP (which also
                // carries the JPEG copies out), rings the doorbell.
                r.commit(io, map, l);
                Ok(())
            })
        } else {
            Err(Error::Invalid)
        };
        if result.is_err() {
            // Nothing reached the engine: return the sequence.
            r.seq = seq.wrapping_sub(1);
        }
        result?;
        // drm_sched arms the ring's job timeout at job start.
        crate::amdgpu_navi22_tdr::job_emitted();
        Ok(seq)
    }
}

/// [`Engine::client_ring`] over the split-borrowed owners.
fn client_ring<'a>(
    vcn0: &'a mut Option<Instance>,
    jpeg: &'a mut Option<Jpeg>,
    ring: MediaRing,
) -> Result<(&'a mut Ring, MmioRegion, u64, u64), Error> {
    Ok(match ring {
        MediaRing::Jpeg => {
            let jpeg = jpeg.as_mut().ok_or(Error::Invalid)?;
            let (map, base) = (jpeg.memory.mapping(), jpeg.memory.address());
            (&mut jpeg.ring, map, base, JPEG_FENCE)
        }
        MediaRing::Dec => {
            let i = vcn0.as_mut().ok_or(Error::Invalid)?;
            let (map, base) = (i.memory.mapping(), i.memory.address());
            (&mut i.dec, map, base, FENCE[0])
        }
        MediaRing::Enc(j) => {
            let i = vcn0.as_mut().ok_or(Error::Invalid)?;
            let (map, base) = (i.memory.mapping(), i.memory.address());
            let j = usize::from(j & 1);
            (&mut i.enc[j], map, base, FENCE[1 + j])
        }
    })
}

impl Media {
    pub(crate) async fn begin_use(
        &mut self,
        control: &mut impl idle::Control,
        ring: MediaRing,
        now: u64,
    ) -> Result<(), Error> {
        self.engine.begin_use(control, ring, now).await
    }
    pub(crate) async fn idle(
        &mut self,
        control: &mut impl idle::Control,
        now: u64,
    ) -> Result<bool, Error> {
        self.engine.idle(control, now).await
    }
    /// See `Engine::idle_recheck`.
    pub(crate) fn idle_recheck(&self, now: u64) -> Option<u64> {
        self.engine.idle_recheck(now)
    }
    /// Bit `MediaRing::index()` per ring that accepts client jobs.
    pub fn client_rings(&self) -> u8 {
        let Some(client) = self.client.as_ref() else {
            return 0;
        };
        MediaRing::ALL
            .iter()
            .filter(|&&r| self.engine.client_ready(r))
            .filter(|&&r| r != MediaRing::Jpeg || client.jpeg_ibs.is_some())
            .fold(0, |m, r| m | 1 << r.index())
    }
    /// Lock-free fence reader over the client rings.
    pub fn fence_reader(&self) -> MediaFenceReader {
        let rings = self.client_rings();
        let mut slots = [None; 4];
        if let Some(i) = self.engine.vcn[0].as_ref() {
            for (k, at) in FENCE.iter().enumerate() {
                if rings & (1 << k) != 0 {
                    slots[k] = Some((i.memory.mapping(), *at));
                }
            }
        }
        if let Some(j) = self.engine.jpeg.as_ref() {
            if rings & (1 << MediaRing::Jpeg.index()) != 0 {
                slots[3] = Some((j.memory.mapping(), JPEG_FENCE));
            }
        }
        MediaFenceReader {
            regs: self.engine.hw.io.regs,
            hdp_invalidate: self.engine.hw.layout.hdp_invalidate(),
            liveness: self.engine.hw.layout.liveness(),
            slots,
            authority: self.engine.hw.authority,
        }
    }
    /// Queue a client job (`Engine::submit_client`).
    pub fn submit(
        &mut self,
        ring: MediaRing,
        vm: VmRef,
        ibs: &[Ib],
        copies: &[alloc::vec::Vec<u32>],
    ) -> Result<u32, Error> {
        if self.client_rings() & (1 << ring.index()) == 0 {
            return Err(Error::Busy);
        }
        let client = self.client.as_ref().ok_or(Error::Unsupported)?;
        self.engine.submit_client(client, ring, vm, ibs, copies)
    }
    /// (last completed, throttle) sequences of client ring `ring`.
    pub fn client_fences(&mut self, ring: MediaRing) -> Result<(u32, u32), Error> {
        self.engine.client_fences(ring)
    }
    /// Job-timeout samples of the rings clients submit to
    /// (`Engine::client_progress`).
    pub(crate) fn client_progress(
        &mut self,
    ) -> Result<alloc::vec::Vec<crate::amdgpu_navi22_tdr::Progress>, Error> {
        let rings = self.client_rings();
        self.engine.client_progress(rings)
    }
    /// See `Engine::report_client_timeout`.
    pub(crate) fn report_client_timeout(&mut self, ring: MediaRing, seq: u32) {
        self.engine.report_client_timeout(ring, seq);
    }
    /// The per-queue reset of VCN instance `i` (`Engine::reset_instance`).
    pub(crate) async fn reset_engine(
        &mut self,
        control: &mut impl idle::Control,
        i: usize,
        cancel: impl FnOnce(&[idle::Cancelled]),
    ) -> Result<(), Error> {
        self.engine.reset_instance(control, i, cancel).await
    }
}

#[cfg(feature = "kernel-test")]
#[path = "amdgpu_vcn_navi22_tests.rs"]
pub(crate) mod tests;

#[path = "amdgpu_vcn_navi22_idle.rs"]
pub(crate) mod idle;
