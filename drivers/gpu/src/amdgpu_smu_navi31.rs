// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Navi31-class SMU13 runtime owner: the retained MP1 mailbox, the
//! driver-DRAM table transfers, board limits, metrics, PPT limit, DPM
//! levels/soft-range pins and the workload mask, following the Navi22
//! (SMU11) and Navi48 (SMU14) owner patterns.
//!
//! Wire format is Linux `smu_v13_0_0_ppt.c` / `smu_v13_0_7_ppt.c`,
//! `smu13_driver_if_v13_0_0.h`, `smu_v13_0_0_ppsmc.h` and
//! `mp_13_0_0_offset.h`: MP1 base index 0, message C2PMSG_66,
//! argument C2PMSG_82, response C2PMSG_90. Linux routes MP1 13.0.0
//! (Navi31) and 13.0.10 (Navi32) to the same
//! `smu_v13_0_0_set_ppt_funcs`, so both dies share this profile
//! (driver-IF 0x3d, one message/feature/table map). MP1 13.0.7
//! (Navi33) has its own PPT functions (`smu_v13_0_7_ppt.c`) and
//! driver-IF header (`smu13_driver_if_v13_0_7.h`, driver-IF 0x35):
//! grounded from the Linux tree (see `amdgpu_smu_navi31_telemetry`),
//! its PPSMC ids, feature bits, metrics offsets and PPTable layout
//! match this owner's map at every point it uses — the PPSMC maps
//! (`smu_v13_0_7_ppsmc.h` vs `smu_v13_0_0_ppsmc.h`) differ only in
//! three 13.0.0-only ids this owner never sends (`Mode2Reset` 0x4f,
//! `GetDebugData` 0x37, `DALNotPresent` 0x4e), and
//! `SetWorkloadMask` is 0x24 in both — so Navi33 is a variant of
//! this owner, gated on reporting 0x35. Production activation is
//! still Navi31 only (the one die whose ColdBoot executes);
//! Navi32/33 are fixture-validated through the same engine and
//! activate when their boot path lands.
//!
//! Boot policy is Linux's allowed mask (`smu_v13_0_0_init_allowed_features`
//! every bit; `smu_v13_0_7_init_allowed_features`' list on Navi33) minus
//! [`WITHHELD`]: the bits Linux pairs with driver cooperation NARF does not
//! have yet (DCN 3.2 watermarks and deep-sleep DCFCLK, PCIe link parameters,
//! a VCN owner, a GFXOFF reference count). PMFW keeps the intersection with
//! the board's FeaturesToRun. The combo PPTable is
//! read from PMFW (Linux `smu_v13_0_0_get_pptable_from_pmfw`) and
//! validated, but not re-uploaded: Linux's re-upload carries the
//! VBIOS `smc_dpm_info` BoardTable appended over PMFW's copy, and
//! NARF has no parser for that table yet, so PMFW's own table stands
//! instead of overwriting it with itself. Under SCPM, PSP owns the
//! PPTable transfer and the allowed-mask messages are skipped, as in
//! Linux `smu_smc_hw_setup`.
use crate::amdgpu_smu_navi31_telemetry::{
    self as telemetry, COMBO_BYTES, COMBO_TABLE, METRICS_BYTES, METRICS_TABLE,
};
pub use crate::amdgpu_smu_navi31_telemetry::{Limits, Metrics};
use crate::{
    amdgpu::AmdGpu,
    amdgpu_discovery as discovery,
    amdgpu_rdna3::Rdna3Chip,
    amdgpu_vram::{Pool, Reservation},
};
use alloc::vec::Vec;
use narf_bus::{BusDeviceCap, MmioRegion};
use narf_capabilities::{Cap, CapError, CapOp, Write};
use narf_lib::mutex::{SharedMutex, SharedMutexGuard};

// linux-ctx: hdr=mp seg=0
// linux: regMP1_SMN_C2PMSG_66
const MESSAGE: u32 = 0x282;
// linux: regMP1_SMN_C2PMSG_82
const ARGUMENT: u32 = 0x292;
// linux: regMP1_SMN_C2PMSG_90
const RESPONSE: u32 = 0x29a;
// linux-ctx: reset
// PPSMC message ids, smu_v13_0_0_ppsmc.h.
const GET_VERSION: u32 = 0x02; // linux: PPSMC_MSG_GetSmuVersion
const GET_INTERFACE: u32 = 0x03; // linux: PPSMC_MSG_GetDriverIfVersion
const ALLOWED_LOW: u32 = 0x04; // linux: PPSMC_MSG_SetAllowedFeaturesMaskLow
const ALLOWED_HIGH: u32 = 0x05; // linux: PPSMC_MSG_SetAllowedFeaturesMaskHigh
const ENABLE_FEATURES: u32 = 0x06; // linux: PPSMC_MSG_EnableAllSmuFeatures
const RUNNING_LOW: u32 = 0x0c; // linux: PPSMC_MSG_GetRunningSmuFeaturesLow
const RUNNING_HIGH: u32 = 0x0d; // linux: PPSMC_MSG_GetRunningSmuFeaturesHigh
const SET_DRIVER_HIGH: u32 = 0x0e; // linux: PPSMC_MSG_SetDriverDramAddrHigh
const SET_DRIVER_LOW: u32 = 0x0f; // linux: PPSMC_MSG_SetDriverDramAddrLow
const TRANSFER_TO_DRIVER: u32 = 0x12; // linux: PPSMC_MSG_TransferTableSmu2Dram
const SET_SOFT_MIN: u32 = 0x19; // linux: PPSMC_MSG_SetSoftMinByFreq
const SET_SOFT_MAX: u32 = 0x1a; // linux: PPSMC_MSG_SetSoftMaxByFreq
const DPM_FREQ_BY_INDEX: u32 = 0x1f; // linux: PPSMC_MSG_GetDpmFreqByIndex
const SET_WORKLOAD_MASK: u32 = 0x24; // linux: PPSMC_MSG_SetWorkloadMask
const SET_PPT_LIMIT: u32 = 0x32; // linux: PPSMC_MSG_SetPptLimit
const GET_PPT_LIMIT: u32 = 0x33; // linux: PPSMC_MSG_GetPptLimit
const REENABLE_ACDC: u32 = 0x34; // linux: PPSMC_MSG_ReenableAcDcInterrupt
const RUN_DC_BTC: u32 = 0x36; // linux: PPSMC_MSG_RunDcBtc
/// `SMU13_0_0_DRIVER_IF_VERSION`, smu13_driver_if_v13_0_0.h. Linux
/// assigns it for both 13.0.0 and 13.0.10
/// (`smu_v13_0_0_set_ppt_funcs`).
pub const DRIVER_INTERFACE: u32 = telemetry::DRIVER_IF_VERSION;
/// Feature bits, smu13_driver_if_v13_0_0.h `FEATURE_*_BIT`.
const FEATURE_FW_DATA_READ: u64 = 1 << 0;
const FEATURE_DPM_GFXCLK: u64 = 1 << 1;
const FEATURE_DPM_GFX_POWER_OPTIMIZER: u64 = 1 << 2;
const FEATURE_DPM_UCLK: u64 = 1 << 3;
const FEATURE_DPM_FCLK: u64 = 1 << 4;
const FEATURE_DPM_SOCCLK: u64 = 1 << 5;
const FEATURE_DPM_MP0CLK: u64 = 1 << 6;
const FEATURE_DPM_LINK: u64 = 1 << 7;
const FEATURE_DPM_DCN: u64 = 1 << 8;
const FEATURE_VMEMP_SCALING: u64 = 1 << 9;
const FEATURE_VDDIO_MEM_SCALING: u64 = 1 << 10;
const FEATURE_DS_GFXCLK: u64 = 1 << 11;
const FEATURE_DS_SOCCLK: u64 = 1 << 12;
const FEATURE_DS_FCLK: u64 = 1 << 13;
const FEATURE_DS_LCLK: u64 = 1 << 14;
const FEATURE_DS_DCFCLK: u64 = 1 << 15;
const FEATURE_DS_UCLK: u64 = 1 << 16;
const FEATURE_GFX_ULV: u64 = 1 << 17;
const FEATURE_FW_DSTATE: u64 = 1 << 18;
const FEATURE_GFXOFF: u64 = 1 << 19;
const FEATURE_BACO: u64 = 1 << 20;
const FEATURE_SOC_MPCLK_DS: u64 = 1 << 22;
const FEATURE_BACO_MPCLK_DS: u64 = 1 << 23;
const FEATURE_THROTTLERS: u64 = 1 << 24;
const FEATURE_VR0HOT: u64 = 1 << 28;
const FEATURE_FW_CTF: u64 = 1 << 29;
const FEATURE_FAN_CONTROL: u64 = 1 << 30;
const FEATURE_GFXCLK_SPREAD_SPECTRUM: u64 = 1 << 34;
const FEATURE_GFX_IMU: u64 = 1 << 37;
const FEATURE_GFX_PCC_DFLL: u64 = 1 << 39;
const FEATURE_SOC_CG: u64 = 1 << 40;
const FEATURE_DF_CSTATE: u64 = 1 << 41;
const FEATURE_DS_VCN: u64 = 1 << 45;
const FEATURE_MEM_TEMP_READ: u64 = 1 << 47;
const FEATURE_ATHUB_MMHUB_PG: u64 = 1 << 48;
/// Features boot must end with running: GFX DPM and the throttlers
/// (PPT maps to FEATURE_THROTTLERS, `smu_v13_0_0_feature_mask_map`).
const REQUIRED: u64 = FEATURE_DPM_GFXCLK | FEATURE_THROTTLERS;
/// `smu_v13_0_0_init_allowed_features` and
/// `smu_v13_0_7_init_allowed_features` refuse GFXOFF on older PMFW
/// (`smc_fw_version < 0x004e3a00`; 13.0.7 has no such check).
// linux-lit: 0x004e3a00=smu_v13_0_0_init_allowed_features GFXOFF PMFW floor
const GFXOFF_MIN_PMFW: u32 = 0x004e_3a00;
/// The bits Linux allows at SMU hw_init that NARF withholds until the
/// cooperation Linux pairs them with exists:
/// - DS_FCLK, DS_DCFCLK, DS_UCLK and DF_CSTATE: fabric, DCFCLK and memory
///   deep sleep under scanout. Linux's DC sends the watermark range table
///   (`dcn32_notify_wm_ranges`), programs the hubbub watermark sets A-D for
///   the active mode (`hubbub32_program_watermarks` from
///   `dcn32_calculate_wm_and_dlg`) and floors the deep-sleep DCFCLK
///   (`dcn32_update_clocks`). NARF has no DCN 3.2 owner: the GOP's pipes
///   keep scanning out on the GOP's watermarks, and no range table maps
///   them to clock states.
/// - DPM_LINK and DS_LCLK: Linux bounds the PPTable's link levels by the
///   platform's first (`smu_v13_0_update_pcie_parameters`,
///   OverridePcieParameters); NARF has no SMU 13.0.0 implementation.
/// - MM_DPM and DS_VCN: the VCN/JPEG clocks, whose owner (the Vcn stage)
///   fails closed.
/// - GFXOFF: Linux pairs it with the AllowGfxOff/DisallowGfxOff reference
///   count (`amdgpu_gfx_off_ctrl`); GC 11.0.0 has none in NARF, and the GC11
///   clock-gating owner needs GC powered.
const WITHHELD: u64 = FEATURE_DS_FCLK
    | FEATURE_DS_DCFCLK
    | FEATURE_DS_UCLK
    | FEATURE_DF_CSTATE
    | FEATURE_DPM_LINK
    | FEATURE_DS_LCLK
    | FEATURE_MM_DPM
    | FEATURE_DS_VCN
    | FEATURE_GFXOFF;
/// `smu_v13_0_7_init_allowed_features` (Navi33) under Linux's default
/// `amdgpu_pp_feature_mask`: an explicit list, unlike 13.0.0's every bit.
const LINUX_13_0_7: u64 = FEATURE_FW_DATA_READ
    | FEATURE_DPM_GFXCLK
    | FEATURE_GFX_IMU
    | FEATURE_DPM_GFX_POWER_OPTIMIZER
    | FEATURE_GFXOFF
    | FEATURE_DPM_UCLK
    | FEATURE_DPM_FCLK
    | FEATURE_VMEMP_SCALING
    | FEATURE_VDDIO_MEM_SCALING
    | FEATURE_DPM_SOCCLK
    | FEATURE_DPM_LINK
    | FEATURE_DS_GFXCLK
    | FEATURE_GFX_ULV
    | FEATURE_DS_LCLK
    | FEATURE_DPM_MP0CLK
    | FEATURE_MM_DPM
    | FEATURE_DS_VCN
    | FEATURE_DS_FCLK
    | FEATURE_DF_CSTATE
    | FEATURE_THROTTLERS
    | FEATURE_VR0HOT
    | FEATURE_FW_CTF
    | FEATURE_FAN_CONTROL
    | FEATURE_DS_SOCCLK
    | FEATURE_GFXCLK_SPREAD_SPECTRUM
    | FEATURE_MEM_TEMP_READ
    | FEATURE_FW_DSTATE
    | FEATURE_SOC_MPCLK_DS
    | FEATURE_BACO_MPCLK_DS
    | FEATURE_GFX_PCC_DFLL
    | FEATURE_SOC_CG
    | FEATURE_BACO
    | FEATURE_DPM_DCN;
/// `FEATURE_MM_DPM_BIT`: VCLK and DCLK DPM (`smu_v13_0_0_feature_mask_map`
/// maps both SMU_FEATURE_DPM_VCLK_BIT and _DCLK_BIT to it).
const FEATURE_MM_DPM: u64 = 1 << 21;
/// PPCLK_e indices, smu13_driver_if_v13_0_0.h.
pub(crate) const PPCLK_GFXCLK: u32 = 0;
const PPCLK_SOCCLK: u32 = 1;
pub(crate) const PPCLK_UCLK: u32 = 2;
const PPCLK_FCLK: u32 = 3;
const PPCLK_DCLK_0: u32 = 4;
const PPCLK_VCLK_0: u32 = 5;
const PPCLK_DCFCLK: u32 = 11;
/// `smu_v13_0_0_set_default_dpm_table`'s tables in its order (soc, gfx,
/// uclk, fclk, vclk, dclk, dcef), each with the DPM feature that makes
/// Linux enumerate it through `smu_v13_0_set_single_dpm_table`.
const DPM_TABLES: [(u32, u64); 7] = [
    (PPCLK_SOCCLK, FEATURE_DPM_SOCCLK),
    (PPCLK_GFXCLK, FEATURE_DPM_GFXCLK),
    (PPCLK_UCLK, FEATURE_DPM_UCLK),
    (PPCLK_FCLK, FEATURE_DPM_FCLK),
    (PPCLK_VCLK_0, FEATURE_MM_DPM),
    (PPCLK_DCLK_0, FEATURE_MM_DPM),
    (PPCLK_DCFCLK, FEATURE_DPM_DCN),
];
/// The clocks `smu_v13_0_set_performance_level`
/// (drivers/gpu/drm/amd/pm/swsmu/smu13/smu_v13_0.c:1540) moves, in its
/// order (GFXCLK, UCLK, SOCCLK, VCLK, DCLK, FCLK), each with the DPM
/// feature `smu_cmn_clk_dpm_is_enabled` checks for it
/// (`smu_v13_0_0_feature_mask_map` maps VCLK and DCLK to MM_DPM). Linux
/// also moves VCN instance 1's VCLK1/DCLK1 with the same bounds; NARF
/// withholds MM_DPM on this owner (see [`WITHHELD`]), so neither instance's
/// media clocks run DPM and the per-instance walk waits for the VCN owner
/// that admits MM_DPM.
const LEVEL_CLOCKS: [(u32, u64); 6] = [
    (PPCLK_GFXCLK, FEATURE_DPM_GFXCLK),
    (PPCLK_UCLK, FEATURE_DPM_UCLK),
    (PPCLK_SOCCLK, FEATURE_DPM_SOCCLK),
    (PPCLK_VCLK_0, FEATURE_MM_DPM),
    (PPCLK_DCLK_0, FEATURE_MM_DPM),
    (PPCLK_FCLK, FEATURE_DPM_FCLK),
];
/// `smu_cmn`: `default_timeout = adev->usec_timeout * 20` polls of
/// udelay(1), i.e. at least 2 s per message.
// linux: n/a (NARF bound for smu_cmn's usec_timeout * 20 polls)
const MESSAGE_TIMEOUT_MS: u64 = 2000;
/// `smu_cmn_get_metrics_table`: a metrics transfer is reused until it
/// is more than this old (`time_after(jiffies, metrics_time +
/// msecs_to_jiffies(1))`).
// linux: n/a (msecs_to_jiffies(1) in smu_cmn.c:smu_cmn_get_metrics_table)
const METRICS_CACHE_NS: u64 = 1_000_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    Unsupported,
    Invalid,
    Allocation,
    Revoked,
    Busy,
    Timeout,
    /// A timed-out sensor query still owns the mailbox and transfer buffer.
    TelemetryPending,
    DeviceGone,
    Rejected(u32),
    UnexpectedResponse(u32),
    InterfaceMismatch(u32),
    Features {
        allowed: u64,
        enabled: u64,
    },
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum State {
    Prepared,
    Querying,
    Ready,
    ReadingBoard,
    BoardReady,
    ConfiguringPower,
    PowerReady,
    /// A runtime telemetry/DPM command is in flight; cancellation keeps it.
    Runtime,
    /// Only a late firmware acknowledgement can release a timed-out sensor query.
    AwaitingTelemetry,
    Failed,
}
use crate::amdgpu_dpm_level::ForcedLevel;
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Versions {
    pub firmware: u32,
    pub interface: u32,
}
/// One clock's `struct smu_dpm_table`: its levels in MHz, ascending, and
/// whether PMFW reports it fine-grained (`SMU_DPM_TABLE_FINE_GRAINED`: only
/// the first and last levels are real, the clock runs anywhere between).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct DpmTable {
    pub levels: Vec<u32>,
    pub fine_grained: bool,
}
/// Observed SMU policy and board frequency limits, not a clock override.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PowerStatus {
    pub allowed: u64,
    pub enabled: u64,
    /// The GFXCLK DPM table's first level (`SMU_DPM_TABLE_MIN`).
    pub gfx_min_mhz: u16,
    /// The GFXCLK DPM table's top level (`SMU_DPM_TABLE_MAX`), capped at the
    /// board's GameClockAc as the table is.
    pub gfx_max_mhz: u16,
    /// The UCLK DPM table's first and top levels, when UCLK DPM runs.
    pub uclk_mhz: Option<(u16, u16)>,
    /// SCPM enabled (PSP runtime DB): PSP owns the PPTable transfer
    /// and the allowed-feature mask messages are not permitted.
    pub scpm: bool,
}
/// Which SMU13 profile this owner speaks. Navi31 (13.0.0) and
/// Navi32 (13.0.10) share Linux's `smu_v13_0_0` PPT functions and
/// driver-IF 0x3d; Navi33 (13.0.7) speaks `smu_v13_0_7_ppt` at
/// driver-IF 0x35 with the same decoded layout and PPSMC message
/// ids (see module docs).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Variant {
    Navi31,
    Navi32,
    Navi33,
}
impl Variant {
    pub fn of(chip: Rdna3Chip) -> Option<Self> {
        match chip {
            Rdna3Chip::Navi31 => Some(Self::Navi31),
            Rdna3Chip::Navi32 => Some(Self::Navi32),
            Rdna3Chip::Navi33 => Some(Self::Navi33),
        }
    }
    pub const fn mp_version(self) -> (u8, u8, u8) {
        match self {
            Self::Navi31 => (13, 0, 0),
            Self::Navi32 => (13, 0, 10),
            Self::Navi33 => (13, 0, 7),
        }
    }
    /// The `GetDriverIfVersion` answer this variant must report.
    pub const fn driver_interface(self) -> u32 {
        match self {
            Self::Navi31 | Self::Navi32 => telemetry::DRIVER_IF_VERSION,
            Self::Navi33 => telemetry::DRIVER_IF_VERSION_13_0_7,
        }
    }
    /// `soc21_common_early_init`'s `pg_flags` for this die's GC version
    /// (Navi31 11.0.0, Navi32 11.0.3, Navi33 11.0.2), before `amdgpu.pg_mask`.
    pub const fn soc21_pg_flags(self) -> u32 {
        use crate::amdgpu_gc11_gating::pg;
        match self {
            Self::Navi31 => crate::amdgpu_gc11_gating::NAVI31_PG,
            Self::Navi32 => pg::VCN | pg::VCN_DPG | pg::JPEG,
            Self::Navi33 => pg::VCN | pg::VCN_DPG | pg::JPEG | pg::ATHUB | pg::MMHUB,
        }
    }
    /// The allowed mask Linux's `init_allowed_features` builds under the
    /// default `amdgpu_pp_feature_mask`: every bit on 13.0.0/13.0.10, the
    /// 13.0.7 list on Navi33; GFXOFF only from PMFW 0x004e3a00 on 13.0.0;
    /// ATHUB_MMHUB_PG only with both hub PG flags in `pg_flags`.
    pub const fn linux_allowed(self, firmware: u32, pg_flags: u32) -> u64 {
        use crate::amdgpu_gc11_gating::pg;
        let mut mask = match self {
            Self::Navi31 | Self::Navi32 => {
                if firmware < GFXOFF_MIN_PMFW {
                    !FEATURE_GFXOFF
                } else {
                    u64::MAX
                }
            }
            Self::Navi33 => LINUX_13_0_7,
        };
        let hubs = pg::ATHUB | pg::MMHUB;
        if pg_flags & hubs == hubs {
            mask |= FEATURE_ATHUB_MMHUB_PG;
        } else {
            mask &= !FEATURE_ATHUB_MMHUB_PG;
        }
        mask
    }
}
struct Op<F>(F);
impl<F: FnOnce() -> T, T> CapOp<BusDeviceCap, Write> for Op<F> {
    type Output = T;
    fn execute(self, _: &Cap<BusDeviceCap, Write>) -> Result<T, CapError> {
        Ok((self.0)())
    }
}
trait Io {
    fn read(&mut self, register: u32) -> u32;
    fn write(&mut self, register: u32, value: u32);
    /// Read-driven register models can use a bounded number of cooperative
    /// polls instead of a wall-clock deadline. Real MMIO always uses time.
    #[cfg(feature = "kernel-test")]
    fn wait_poll_limit(&self) -> Option<u32> {
        None
    }
    /// SCPM status from the PSP runtime DB (0: disabled), as
    /// `psp_sw_init` reads it. True means PSP transfers the PPTable
    /// and the allowed-mask messages are not permitted.
    fn check_scpm(&mut self) -> Result<bool, Error>;
    /// CPU write into the retained transfer buffer; `flush` must run
    /// before the SMU reads it.
    fn write_buffer(&mut self, offset: usize, bytes: &[u8]);
    /// CPU read of the SMU-written buffer, after the HDP read-cache
    /// invalidate where this HDP generation has one.
    fn read_buffer(&mut self, offset: usize, bytes: &mut [u8]);
    /// HDP flush (`amdgpu_asic_flush_hdp`) after CPU buffer writes.
    fn flush(&mut self) -> Result<(), Error>;
    /// Monotonic nanoseconds: the `jiffies` the metrics cache is aged by.
    fn now_ns(&self) -> u64;
}
#[derive(Debug)]
struct Mmio {
    regs: MmioRegion,
    base: u64,
    /// NBIO base-2 bank holding REMAP_HDP_MEM_FLUSH_CNTL, from the
    /// PSP layout the ColdBoot constructor validated.
    nbio: u64,
    /// HDP_READ_CACHE_INVALIDATE, when this HDP generation has one
    /// (the PSP layout's rule; HDP 5.2.1 has none).
    invalidate: Option<u64>,
    vram: MmioRegion,
    vram_size: u64,
    buffer: MmioRegion,
}
impl Io for Mmio {
    fn now_ns(&self) -> u64 {
        narf_time::monotonic_ns()
    }
    fn read(&mut self, register: u32) -> u32 {
        // SAFETY: exact MP1 window bounded through RESPONSE at
        // construction (every caller uses a constant register);
        // permanent map.
        unsafe { self.regs.read32(self.base + u64::from(register) * 4) }
    }
    fn write(&mut self, register: u32, value: u32) {
        // SAFETY: same bounds, with exclusive ownership of this mailbox.
        unsafe {
            self.regs
                .write32(self.base + u64::from(register) * 4, value)
        };
    }
    fn check_scpm(&mut self) -> Result<bool, Error> {
        // linux: n/a (1 << 20 = PSP_RUNTIME_DB_OFFSET below mc_vram_size, amdgpu_psp.c:psp_get_runtime_db_entry)
        let base = self.vram_size.checked_sub(1 << 20).ok_or(Error::Invalid)?;
        // SAFETY: exclusive GPU/index-latch ownership inherited from the
        // SMU constructor; this runs inside Cap::invoke.
        let mut reader =
            unsafe { crate::amdgpu_vram_access::MmioReader::new(&self.vram, &self.regs) };
        // psp_sw_init: the PSP runtime DB PPTABLE_ERR_STATUS entry
        // (type 6). A nonzero status is `adev->scpm_enabled`.
        let scpm = crate::amdgpu_gddr6::runtime_entry::<4>(
            |offset, out| {
                crate::amdgpu_vram_access::read(
                    &mut reader,
                    self.vram_size,
                    base + offset as u64,
                    out,
                )
                .map_err(|_| crate::amdgpu_gddr6::Error::Invalid)
            },
            6,
        )
        .map_err(|_| Error::Invalid)?
        .map_or(0, u32::from_le_bytes);
        if scpm != 0 {
            use core::fmt::Write;
            let _ = writeln!(
                narf_console::Writer,
                "amdgpu: navi31 SCPM enabled (status {scpm:#x}): PSP owns the PPTable"
            );
        }
        Ok(scpm != 0)
    }
    fn write_buffer(&mut self, offset: usize, bytes: &[u8]) {
        for (i, word) in bytes.chunks_exact(4).enumerate() {
            // SAFETY: internal chunk ranges fit the retained combo-size
            // reservation.
            unsafe {
                self.buffer.write32(
                    (offset + i * 4) as u64,
                    u32::from_le_bytes(word.try_into().unwrap()),
                )
            };
        }
    }
    fn read_buffer(&mut self, offset: usize, bytes: &mut [u8]) {
        if let Some(at) = self.invalidate {
            // SAFETY: HDP_READ_CACHE_INVALIDATE, bounded by the PSP layout.
            unsafe {
                self.regs.write32(at, 1);
                self.regs.read32(at);
            }
            core::sync::atomic::fence(core::sync::atomic::Ordering::SeqCst);
        }
        for (i, word) in bytes.chunks_exact_mut(4).enumerate() {
            // SAFETY: completed transfer into the bounded retained buffer.
            word.copy_from_slice(
                &unsafe { self.buffer.read32((offset + i * 4) as u64) }.to_le_bytes(),
            );
        }
    }
    fn flush(&mut self) -> Result<(), Error> {
        // PSP ring startup already installed this exact HDP flush
        // remapping. Refuse a changed mapping instead of racing
        // another HDP owner.
        // SAFETY: nbio bank and remap hole were bounded at construction.
        // linux-lit: 0x12d=mmREMAP_HDP_MEM_FLUSH_CNTL
        // linux: n/a (0x7f000 = MMIO_REG_HOLE_OFFSET, nbio_v2_3.c, 4 KiB pages)
        if unsafe { self.regs.read32(self.nbio + 0x12d * 4) } != 0x7f000 {
            return Err(Error::Invalid);
        }
        core::sync::atomic::fence(core::sync::atomic::Ordering::SeqCst);
        // SAFETY: verified remap; MEMSIZE read drains the posted flush write.
        unsafe {
            // linux: n/a (MMIO_REG_HOLE_OFFSET + KFD_MMIO_REMAP_HDP_MEM_FLUSH_CNTL, amdgpu_hdp_generic_flush)
            self.regs.write32(0x7f000, 0);
            self.regs.read32(self.nbio + 0xc3 * 4); // linux-lit: 0xc3=mmRCC_DEV0_EPF0_RCC_CONFIG_MEMSIZE
        }
        core::sync::atomic::fence(core::sync::atomic::Ordering::SeqCst);
        Ok(())
    }
}
fn u16_at(b: &[u8], at: usize) -> u16 {
    u16::from_le_bytes(b[at..at + 2].try_into().unwrap())
}
fn u32_at(b: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(b[at..at + 4].try_into().unwrap())
}
/// `PPTable_t.SkuTable.DriverReportedClocks.GameClockAc` in the combo table:
/// PPTable_t at 832, the field at its byte 2782 (smu13_driver_if_v13_0_0.h,
/// 28 bytes before MsgLimits at 3640).
// linux: n/a (832 + offsetof(PPTable_t, SkuTable.DriverReportedClocks.GameClockAc))
const GAME_CLOCK_AC: usize = 3614;
/// Validate the PMFW combo PPTable and extract what boot needs:
/// FeaturesToRun, platform caps and the thermal controller type.
/// Offsets are `smu_13_0_0_powerplay_table` (smu_v13_0_0_pptable.h,
/// packed): atom header 4, table_revision at 4, table_size at 6
/// (the offset to `smc_pptable`), format_id at 16, platform_caps at
/// 18, thermal_controller_type at 22; the overdrive table (620
/// bytes) plus one pad byte puts PPTable_t at 832, whose SkuTable
/// Version (4) precedes FeaturesToRun at 836.
fn board_info(combo: &[u8]) -> Result<(u64, u32, u8), Error> {
    if combo.len() != COMBO_BYTES
        || combo[0] != 15 // header.format_revision, SMU_13_0_0_TABLE_FORMAT_REVISION
        || combo[1] != 0 // header.content_revision
        || combo[4] != 2 // table_revision
        || u16_at(combo, 6) != 832 // table_size: offset to smc_pptable
        || u16_at(combo, 16) != 0x80
    // format_id
    {
        return Err(Error::Unsupported);
    }
    let features = u64::from(u32_at(combo, 836)) | (u64::from(u32_at(combo, 840)) << 32);
    if features & REQUIRED != REQUIRED {
        return Err(Error::Features {
            allowed: !WITHHELD,
            enabled: features,
        });
    }
    Ok((features, u32_at(combo, 18), combo[22]))
}
#[derive(Debug)]
struct Engine<I: Io> {
    variant: Variant,
    io: I,
    authority: Cap<BusDeviceCap, Write>,
    memory: Reservation,
    state: State,
    // A terminal runtime failure belongs to this owner until it is replaced.
    runtime_error: Option<Error>,
    versions: Option<Versions>,
    board: Vec<u8>,
    features: u64,
    platform_caps: u32,
    thermal_controller: u8,
    limits: Option<Limits>,
    power: Option<PowerStatus>,
    /// `adev->pg_flags`: this die's soc21 flags under `amdgpu.pg_mask`.
    pg_flags: u32,
    /// `smu_13_0_dpm_context.dpm_tables`, built once at boot power
    /// configuration (`smu_v13_0_0_set_default_dpm_table`) for each clock
    /// whose DPM runs; every `pp_dpm_*` read and pin uses these.
    dpm: Vec<(u32, DpmTable)>,
    /// PROTECTION features running when boot power configuration completed.
    protection: u64,
    /// `smu_dpm_context.dpm_level`: the last level applied.
    level: ForcedLevel,
    /// `smu_table->metrics_table` and `metrics_time`: the last
    /// TABLE_SMU_METRICS transfer and when it completed.
    metrics: Option<(u64, [u8; METRICS_BYTES])>,
}
/// PPSMC result codes, as decoded by Linux's smu_msg_v1_decode_response.
fn mailbox_complete(response: u32) -> Result<bool, Error> {
    match response {
        0 => Ok(false),
        1 => Ok(true),                                 // linux-lit: 1=PPSMC_Result_OK
        0xfc..=0xff => Err(Error::Rejected(response)), // PPSMC_Result_CmdRejectedBusy..Failed
        u32::MAX => Err(Error::DeviceGone),
        other => Err(Error::UnexpectedResponse(other)),
    }
}
impl<I: Io> Engine<I> {
    fn access<T>(&mut self, f: impl FnOnce(&mut I) -> T) -> Result<T, Error> {
        let io = &mut self.io;
        self.authority
            .invoke(Op(|| f(io)))
            .map_err(|_| Error::Revoked)
    }
    async fn command(&mut self, message: u32, parameter: u32) -> Result<u32, Error> {
        self.access(|io| {
            if io.read(RESPONSE) == u32::MAX {
                return Err(Error::DeviceGone);
            }
            // A freshly loaded SMU may leave response=0. Linux's first
            // message skips pre-poll; after that we own and complete
            // every command.
            io.write(RESPONSE, 0);
            io.write(ARGUMENT, parameter);
            io.write(MESSAGE, message);
            Ok(())
        })??;
        let deadline = narf_time::Deadline::after_ms(MESSAGE_TIMEOUT_MS);
        #[cfg(feature = "kernel-test")]
        let mut polls = self.io.wait_poll_limit();
        loop {
            let response = self.access(|io| io.read(RESPONSE))?;
            if mailbox_complete(response)? {
                return self.access(|io| io.read(ARGUMENT));
            }
            #[cfg(feature = "kernel-test")]
            if let Some(left) = &mut polls {
                if *left == 0 {
                    return Err(Error::Timeout);
                }
                *left -= 1;
                narf_scheduler::yield_now().await;
                continue;
            }
            if deadline.expired() {
                use core::fmt::Write;
                let _ = writeln!(
                    narf_console::Writer,
                    "amdgpu: navi31 SMU13 mailbox timeout: message={message:#x} parameter={parameter:#x} response={response:#x}"
                );
                return Err(Error::Timeout);
            }
            narf_time::SleepUntil::new(narf_time::Deadline::after_ms(1).as_instant()).await;
        }
    }
    /// Version handshake. The driver-IF must match the layout this
    /// owner decodes (combo, metrics, feature bits): a mismatch
    /// fails closed instead of decoding a foreign table shape.
    async fn verify(&mut self) -> Result<Versions, Error> {
        if self.state != State::Prepared {
            return Err(Error::Busy);
        }
        self.state = State::Querying;
        let result = async {
            let interface = self.command(GET_INTERFACE, 0).await?;
            if interface == u32::MAX {
                return Err(Error::DeviceGone);
            }
            if interface != self.variant.driver_interface() {
                return Err(Error::InterfaceMismatch(interface));
            }
            let firmware = self.command(GET_VERSION, 0).await?;
            if firmware == 0 || firmware == u32::MAX {
                return Err(Error::Invalid);
            }
            Ok(Versions {
                firmware,
                interface,
            })
        }
        .await;
        self.state = if result.is_ok() {
            State::Ready
        } else {
            State::Failed
        };
        self.versions = result.ok();
        result
    }
    /// SetDriverDramAddr + one table transfer through the retained
    /// buffer, as `smu_cmn_update_table` does per transfer.
    async fn transfer(&mut self, message: u32, table: u32) -> Result<(), Error> {
        let address = self.memory.address();
        self.memory.publish();
        let result = async {
            self.command(SET_DRIVER_HIGH, (address >> 32) as u32)
                .await?;
            self.command(SET_DRIVER_LOW, address as u32).await?;
            self.command(message, table).await.map(|_| ())
        }
        .await;
        if result.is_ok() {
            // SAFETY: transfer acknowledgement retires the only DMA
            // using this reservation. We still own it; the next
            // transfer publishes it again.
            unsafe { self.memory.stopped() };
        }
        result
    }
    /// `smu_v13_0_0_get_pptable_from_pmfw`: TABLE_COMBO_PPTABLE from
    /// PMFW, validated, with board limits decoded. The table is not
    /// re-uploaded (see module docs).
    async fn read_board(&mut self) -> Result<(), Error> {
        if self.state != State::Ready {
            return Err(Error::Busy);
        }
        self.state = State::ReadingBoard;
        let result = async {
            for offset in (0..COMBO_BYTES).step_by(4096) {
                self.access(|io| io.write_buffer(offset, &[0; 4096]))?;
                narf_scheduler::yield_now().await;
            }
            self.access(|io| io.flush())??;
            self.transfer(TRANSFER_TO_DRIVER, COMBO_TABLE).await?;
            let io = &mut self.io;
            for (i, bytes) in self.board.chunks_mut(4096).enumerate() {
                self.authority
                    .invoke(Op(|| io.read_buffer(i * 4096, bytes)))
                    .map_err(|_| Error::Revoked)?;
                narf_scheduler::yield_now().await;
            }
            let (features, platform_caps, thermal_controller) = board_info(&self.board)?;
            self.features = features;
            self.platform_caps = platform_caps;
            self.thermal_controller = thermal_controller;
            self.limits = Some(Limits::from_board(&self.board, features).ok_or(Error::Invalid)?);
            Ok(())
        }
        .await;
        self.state = if result.is_ok() {
            State::BoardReady
        } else {
            State::Failed
        };
        result
    }
    async fn running(&mut self) -> Result<u64, Error> {
        let low = u64::from(self.command(RUNNING_LOW, 0).await?);
        Ok(low | (u64::from(self.command(RUNNING_HIGH, 0).await?) << 32))
    }
    /// Run board calibration and enable the restricted boot policy:
    /// RunDcBtc, the allowed mask (skipped under SCPM), EnableAll,
    /// then Linux-AUTO soft ranges for the clocks whose DPM runs.
    async fn configure_power(&mut self) -> Result<PowerStatus, Error> {
        if self.state != State::BoardReady {
            return Err(Error::Busy);
        }
        self.state = State::ConfiguringPower;
        let result = async {
            let scpm = self.access(|io| io.check_scpm())??;
            let firmware = self.versions.ok_or(Error::Invalid)?.firmware;
            let allowed =
                self.features & self.variant.linux_allowed(firmware, self.pg_flags) & !WITHHELD;
            self.command(RUN_DC_BTC, 0).await?;
            // With SCPM the allowed-mask messages are "not needed and
            // permitted" (smu_smc_hw_setup); the enabled set is still
            // validated below.
            if !scpm {
                self.command(ALLOWED_HIGH, (allowed >> 32) as u32).await?;
                self.command(ALLOWED_LOW, allowed as u32).await?;
            }
            self.command(ENABLE_FEATURES, 0).await?;
            let enabled = self.running().await?;
            if enabled & REQUIRED != REQUIRED || (!scpm && enabled & !allowed != 0) {
                return Err(Error::Features { allowed, enabled });
            }
            {
                use core::fmt::Write;
                let _ = writeln!(
                    narf_console::Writer,
                    "amdgpu: navi31 smu features enabled={enabled:#018x} allowed={allowed:#018x}"
                );
            }
            // smu_v13_0_0_set_default_dpm_table. A clock whose DPM does not
            // run gets Linux's one boot-value level there; NARF has no
            // VBIOS boot clock table for SMU 13.0.0, so it gets no table.
            let mut tables = Vec::new();
            tables
                .try_reserve_exact(DPM_TABLES.len())
                .map_err(|_| Error::Allocation)?;
            for (clock, feature) in DPM_TABLES {
                if enabled & feature == 0 {
                    continue;
                }
                let mut table = self.single_dpm_table(clock).await?;
                if clock == PPCLK_GFXCLK {
                    // The table's top level is capped at
                    // SkuTable.DriverReportedClocks.GameClockAc, so every
                    // reader (pp_dpm_sclk, `high`, pins) sees the cap.
                    let top = table.levels.last_mut().ok_or(Error::Invalid)?;
                    *top = crate::amdgpu_dpm_level::reported_gfx_max_mhz(
                        *top,
                        u16_at(&self.board, GAME_CLOCK_AC),
                    );
                }
                tables.push((clock, table));
            }
            let bounds = |clock: u32| {
                tables
                    .iter()
                    .find(|(c, _)| *c == clock)
                    .and_then(|(_, t)| Some((*t.levels.first()?, *t.levels.last()?)))
            };
            let (min, max) = bounds(PPCLK_GFXCLK).ok_or(Error::Invalid)?;
            let uclk = bounds(PPCLK_UCLK).map(|(min, max)| (min as u16, max as u16));
            // Linux-AUTO soft ranges (smu_v13_0_set_soft_freq_limited_range
            // with automatic=true, as smu_late_init replays them):
            // soft-max 0xffff then soft-min 0, only for clocks whose
            // DPM feature runs, as Linux skips disabled clocks.
            for (clk, runs) in [
                (PPCLK_GFXCLK, true),
                (PPCLK_SOCCLK, enabled & FEATURE_DPM_SOCCLK != 0),
                (PPCLK_UCLK, enabled & FEATURE_DPM_UCLK != 0),
            ] {
                if runs {
                    self.command(SET_SOFT_MAX, clk << 16 | 0xffff).await?;
                    self.command(SET_SOFT_MIN, clk << 16).await?;
                }
            }
            Ok((
                PowerStatus {
                    allowed,
                    enabled,
                    gfx_min_mhz: min as u16,
                    gfx_max_mhz: max as u16,
                    uclk_mhz: uclk,
                    scpm,
                },
                tables,
            ))
        }
        .await;
        self.state = if result.is_ok() {
            State::PowerReady
        } else {
            State::Failed
        };
        result.map(|(power, tables)| {
            self.power = Some(power);
            self.dpm = tables;
            self.protection = telemetry::protection_baseline(power.enabled);
            power
        })
    }
    /// A late reply completes the old read. Discard its payload before
    /// allowing any caller to zero the DMA buffer or submit another
    /// command.
    fn check_runtime_mailbox(&mut self) -> Result<(), Error> {
        if let Some(error) = self.runtime_error {
            return Err(error);
        }
        if self.state == State::AwaitingTelemetry {
            match self
                .access(|io| io.read(RESPONSE))
                .and_then(mailbox_complete)
            {
                Ok(false) => return Err(Error::TelemetryPending),
                Ok(true) | Err(Error::Rejected(_)) => {
                    self.state = State::PowerReady;
                }
                Err(error) => {
                    self.runtime_error = Some(error);
                    self.state = State::Failed;
                    return Err(error);
                }
            }
        }
        Ok(())
    }
    fn begin_runtime(&mut self) -> Result<(), Error> {
        self.check_runtime_mailbox()?;
        if self.state != State::PowerReady {
            return Err(Error::Busy);
        }
        self.state = State::Runtime;
        Ok(())
    }
    /// A clean PMFW rejection leaves the mailbox idle and the owner
    /// reusable, as in Linux. A timeout in a state-changing operation
    /// is terminal.
    fn end_runtime<T>(&mut self, result: &Result<T, Error>) {
        self.state = match result {
            Ok(_) | Err(Error::Rejected(_)) => State::PowerReady,
            Err(error) => {
                self.runtime_error = Some(*error);
                State::Failed
            }
        };
    }
    /// A sensor query that timed out leaves its command in the
    /// mailbox: only the late acknowledgement releases it
    /// (`check_runtime_mailbox`).
    fn end_sensor<T>(&mut self, result: Result<T, Error>) -> Result<T, Error> {
        if matches!(result, Err(Error::Timeout)) {
            self.state = State::AwaitingTelemetry;
            return Err(Error::TelemetryPending);
        }
        self.end_runtime(&result);
        result
    }
    fn protected(&self, enabled: u64) -> bool {
        telemetry::protected(enabled, self.protection)
    }
    /// Linux `smu_cmn_get_metrics_table`: SMU -> DRAM of
    /// TABLE_SMU_METRICS into the retained driver table, unless the
    /// last transfer is within the cache window. Every hwmon, sysfs
    /// and sensor read of a metrics field comes through here.
    async fn read_metrics(&mut self) -> Result<Metrics, Error> {
        if self.limits.is_none() {
            return Err(Error::Invalid);
        }
        // A cached table is admitted like a transfer: a failed, busy
        // or powered-down owner answers with its error, not old data.
        self.begin_runtime()?;
        if let Some((at, bytes)) = &self.metrics {
            if self.io.now_ns().saturating_sub(*at) <= METRICS_CACHE_NS {
                let metrics = Metrics::decode(bytes).ok_or(Error::Invalid);
                self.state = State::PowerReady;
                return metrics;
            }
        }
        let result = async {
            // Zeroed staging: an acknowledged but unwritten table
            // reads as zeros, never as the board table that shared
            // this buffer.
            self.access(|io| io.write_buffer(0, &[0; METRICS_BYTES]))?;
            self.access(|io| io.flush())??;
            self.transfer(TRANSFER_TO_DRIVER, METRICS_TABLE).await?;
            let mut bytes = [0; METRICS_BYTES];
            self.access(|io| io.read_buffer(0, &mut bytes))?;
            Ok(bytes)
        }
        .await;
        let bytes = self.end_sensor(result)?;
        self.metrics = Some((self.io.now_ns(), bytes));
        Metrics::decode(&bytes).ok_or(Error::Invalid)
    }
    /// `smu_v13_0_get_ppt_limit` for PPT0 on AC (power source 0 in
    /// the high half), which needs the PPT feature (THROTTLERS)
    /// running. Linux reads it once into `smu->current_power_limit`
    /// at late init; hwmon `power1_cap` then reads that copy.
    async fn read_ppt_limit(&mut self) -> Result<u32, Error> {
        let power = self.power.ok_or(Error::Invalid)?;
        if power.enabled & REQUIRED != REQUIRED {
            return Err(Error::Unsupported);
        }
        self.begin_runtime()?;
        let result = self.command(GET_PPT_LIMIT, 0).await;
        self.end_sensor(result)
    }
    /// `smu_v13_0_set_ppt_limit`: PPT0 SetPptLimit in watts. The
    /// caller validates the watts against the board range first.
    async fn set_ppt_limit(&mut self, watts: u32) -> Result<(), Error> {
        if watts == 0 || watts > 0xffff {
            return Err(Error::Invalid);
        }
        let power = self.power.ok_or(Error::Invalid)?;
        if power.enabled & REQUIRED != REQUIRED {
            return Err(Error::Unsupported);
        }
        self.begin_runtime()?;
        let result = self.command(SET_PPT_LIMIT, watts).await.map(|_| ());
        self.end_runtime(&result);
        result
    }
    /// `smu_v13_0_set_single_dpm_table`'s enumeration, via
    /// GetDpmFreqByIndex: index 0xff returns the level count with bit 31
    /// set for a fine-grained clock (Linux asks twice, for the count and
    /// for `smu_v13_0_get_fine_grained_status`; one answer carries both),
    /// then each index returns that level in MHz.
    async fn single_dpm_table(&mut self, clock: u32) -> Result<DpmTable, Error> {
        let raw = self.command(DPM_FREQ_BY_INDEX, clock << 16 | 0xff).await?;
        let fine_grained = raw & 0x8000_0000 != 0;
        let count = crate::amdgpu_info_stats::last_dpm_index(raw)
            .map(|last| last + 1)
            .ok_or(Error::Invalid)?;
        let mut levels = Vec::new();
        levels
            .try_reserve_exact(count as usize)
            .map_err(|_| Error::Allocation)?;
        for index in 0..count {
            let raw = self.command(DPM_FREQ_BY_INDEX, clock << 16 | index).await?;
            levels.push(crate::amdgpu_info_stats::dpm_mhz(raw).ok_or(Error::Invalid)?);
        }
        Ok(DpmTable {
            levels,
            fine_grained,
        })
    }
    /// The boot-built DPM table for `clock` (`dpm_context->dpm_tables`), as
    /// `smu_v13_0_0_emit_clk_levels` and `smu_v13_0_0_force_clk_levels`
    /// read it: no PMFW message. `Unsupported` for a clock whose DPM does
    /// not run (Linux shows its VBIOS boot clock, which NARF does not read).
    fn dpm_levels(&self, clock: u32) -> Result<DpmTable, Error> {
        if let Some(error) = self.runtime_error {
            return Err(error);
        }
        if self.power.is_none() {
            return Err(Error::Busy);
        }
        self.dpm
            .iter()
            .find(|(c, _)| *c == clock)
            .map(|(_, table)| table.clone())
            .ok_or(Error::Unsupported)
    }
    /// `smu_v13_0_set_soft_freq_limited_range` for one PPCLK domain:
    /// SoftMax then SoftMin, with `SMU_V13_SOFT_FREQ_ROUND` (max + 1,
    /// capped) on the maximum. A `pp_dpm_*` pin passes the same
    /// frequency for both bounds.
    async fn set_soft_range(
        &mut self,
        clock: u32,
        min_mhz: u32,
        max_mhz: u32,
    ) -> Result<(), Error> {
        // Refuse an empty or inverted range before any message is
        // sent and before entering the runtime state: a bad caller
        // argument is not a PMFW failure, and must not wedge the
        // owner into Failed (as set_ppt_limit validates its watts
        // before begin_runtime).
        if min_mhz == 0 || min_mhz > max_mhz || max_mhz > u32::from(u16::MAX) {
            return Err(Error::Invalid);
        }
        self.begin_runtime()?;
        let result = async {
            let soft_max = (max_mhz + 1).min(0xffff);
            self.command(SET_SOFT_MAX, clock << 16 | soft_max).await?;
            self.command(SET_SOFT_MIN, clock << 16 | min_mhz).await?;
            Ok(())
        }
        .await;
        self.end_runtime(&result);
        result
    }
    /// `power_dpm_force_performance_level`: `smu_v13_0_set_performance_level`
    /// (drivers/gpu/drm/amd/pm/swsmu/smu13/smu_v13_0.c:1540) for `auto`,
    /// `low`, `high` and `manual`, over `smu_v13_0_set_soft_freq_limited_range`
    /// (smu_v13_0.c:1495). For each of [`LEVEL_CLOCKS`] whose DPM runs (one
    /// running-mask read stands for Linux's per-clock
    /// `smu_cmn_clk_dpm_is_enabled`), SoftMax then SoftMin from
    /// [`crate::amdgpu_dpm_level::soft_limit_range`]: `high` the boot table's
    /// top level (GFXCLK's capped at GameClockAc), `low` its first, `auto`
    /// PMFW's automatic bounds. An unchanged level sends nothing
    /// (`amdgpu_dpm_force_performance_level`, amdgpu_dpm.c:1103). The first
    /// refused message stops the walk and the recorded level stays, as Linux
    /// returns before updating `dpm_level`; the clocks already moved keep
    /// their new range there too. `manual` sends nothing and every clock
    /// keeps the bounds it has; it only freezes the workload hint
    /// ([`Self::set_workload_mask`]) and admits `pp_dpm_*` pins.
    async fn set_performance_level(&mut self, level: ForcedLevel) -> Result<(), Error> {
        crate::amdgpu_dpm_level::soft_limit_level(level).map_err(|_| Error::Unsupported)?;
        if self.power.is_none() {
            return Err(Error::Invalid);
        }
        if level == self.level {
            return Ok(());
        }
        self.begin_runtime()?;
        let result = async {
            if level == ForcedLevel::Manual {
                return Ok(());
            }
            let running = self.running().await?;
            for (clock, feature) in LEVEL_CLOCKS {
                if running & feature == 0 {
                    continue;
                }
                let bounds = self
                    .dpm
                    .iter()
                    .find(|(c, _)| *c == clock)
                    .and_then(|(_, t)| Some((*t.levels.first()?, *t.levels.last()?)));
                let Some((soft_max, soft_min)) =
                    crate::amdgpu_dpm_level::soft_limit_range(level, bounds)
                else {
                    continue;
                };
                self.command(SET_SOFT_MAX, clock << 16 | soft_max).await?;
                self.command(SET_SOFT_MIN, clock << 16 | soft_min).await?;
            }
            Ok(())
        }
        .await;
        if result.is_ok() {
            self.level = level;
        }
        self.end_runtime(&result);
        result
    }
    /// PPSMC_MSG_SetWorkloadMask (0x24): the FULLSCREEN_3D hint
    /// Linux sends on first GFX use
    /// (`amdgpu_gfx_profile_ring_begin_use`) and clears after a
    /// second idle. A clean PMFW rejection leaves the owner reusable;
    /// a timeout is terminal. The GFX11 submitter calls it on first
    /// GFX use and from its idle watch. Under `manual` the hint is ignored
    /// and nothing is sent, as `smu_switch_power_profile`
    /// (drivers/gpu/drm/amd/pm/swsmu/amdgpu_smu.c:2489) neither counts nor
    /// bumps the profile under `MANUAL`/`PERF_DETERMINISM`.
    async fn set_workload_mask(&mut self, mask: u32) -> Result<(), Error> {
        if crate::amdgpu_dpm_level::freezes_workload(self.level) {
            return Ok(());
        }
        self.begin_runtime()?;
        let result = self.command(SET_WORKLOAD_MASK, mask).await.map(|_| ());
        self.end_runtime(&result);
        result
    }
    /// The PMFW running feature mask (`smu_cmn_get_enabled_mask`),
    /// checked against the boot protection baseline.
    async fn running_features(&mut self) -> Result<u64, Error> {
        self.begin_runtime()?;
        let result = async {
            let enabled = self.running().await?;
            if !self.protected(enabled) {
                return Err(Error::Features {
                    allowed: self.power.map_or(0, |p| p.allowed),
                    enabled,
                });
            }
            Ok(enabled)
        }
        .await;
        self.end_runtime(&result);
        result
    }
    /// `smu_v13_0_ack_ac_dc_interrupt`: re-arm AC/DC notification.
    async fn reenable_acdc(&mut self) -> Result<(), Error> {
        self.begin_runtime()?;
        let result = self.command(REENABLE_ACDC, 0).await.map(|_| ());
        self.end_runtime(&result);
        result
    }
}
#[derive(Debug)]
pub struct Smu {
    engine: Engine<Mmio>,
}
/// The SMU13 mailbox, serialized by this lock alone.
///
/// Linux holds `smu->message_lock` across a mailbox transaction and
/// the metrics-table cache behind its own lock; the platform owner
/// is never involved. A sensor read takes only this lock, so it can
/// delay another SMU user for one transaction but never submission
/// or presentation. The SMU is installed here by the ColdBoot SMU
/// stage once power is configured (the boot then fails closed at
/// the first parked stage, so installation cannot wait for full
/// boot success), and taken out again at recovery or teardown, so
/// an empty slot means "no live SMU", never a stale one.
static SMU: SharedMutex<Option<Smu>> = SharedMutex::new(None);
/// Acquire the SMU13 mailbox for one transaction. Never held across
/// a platform-owner acquisition: sensor reads take only this lock,
/// and boot paths take it under the platform owner, in that order,
/// so the two orders can never invert.
pub(crate) async fn lock() -> SharedMutexGuard<'static, Option<Smu>> {
    SMU.lock().await
}
/// Install the SMU of a configured boot. Called once per boot, from
/// the ColdBoot SMU stage.
pub(crate) async fn install(smu: Smu) {
    *SMU.lock().await = Some(smu);
}
/// Take the installed SMU out, dropping it: recovery and teardown.
/// A sensor read in flight finishes first; a later one finds no SMU.
pub async fn take() -> Option<Smu> {
    SMU.lock().await.take()
}
impl Smu {
    /// # Safety
    /// Caller owns this physical RDNA3 die's MP1/index/HDP/reset/PM
    /// controls and trained, exclusively free VRAM pool. PSP has
    /// loaded this die's SMU (13.0.0/13.0.10/13.0.7) for this cold
    /// boot with no mailbox command outstanding. This is not an
    /// attach/resume or firmware-reload path. Exclude legacy SMU
    /// helpers, and retain this owner after any failure or
    /// cancelled operation. Navi32/33 construct here; their
    /// ColdBoot sequence does not execute yet, so production
    /// activation remains Navi31 until that lane lands.
    pub unsafe fn after_upload(
        gpu: &AmdGpu,
        authority: Cap<BusDeviceCap, Write>,
        pool: &Pool,
    ) -> Result<Self, Error> {
        let chip = Rdna3Chip::of(gpu).ok_or(Error::Unsupported)?;
        let variant = Variant::of(chip).ok_or(Error::Unsupported)?;
        crate::amdgpu_psp_ring::bank(gpu, discovery::HW_ID_GC, &[chip.gc_version()], 0, 0)
            .map_err(|_| Error::Unsupported)?;
        let base = crate::amdgpu_psp_ring::bank(
            gpu,
            discovery::HW_ID_MP1,
            &[variant.mp_version()],
            0,
            RESPONSE,
        )
        .map_err(|_| Error::Unsupported)?;
        let layout = crate::amdgpu_psp_ring::rdna3_layout(gpu).map_err(|_| Error::Unsupported)?;
        layout.validate_pool(gpu, &authority, pool).map_err(|e| {
            if e == crate::amdgpu_psp_ring::Error::Revoked {
                Error::Revoked
            } else {
                Error::Invalid
            }
        })?;
        let mut board = Vec::new();
        board
            .try_reserve_exact(COMBO_BYTES)
            .map_err(|_| Error::Allocation)?;
        board.resize(COMBO_BYTES, 0);
        let memory = pool
            .reserve(COMBO_BYTES as u64)
            .map_err(|_| Error::Allocation)?;
        let buffer = memory.mapping();
        Ok(Self {
            engine: Engine {
                variant,
                io: Mmio {
                    regs: gpu.regs,
                    base,
                    nbio: layout.nbio,
                    invalidate: layout.invalidate_reg,
                    vram: gpu.fb_bar,
                    vram_size: gpu.vram.size,
                    buffer,
                },
                authority,
                memory,
                state: State::Prepared,
                runtime_error: None,
                versions: None,
                board,
                features: 0,
                platform_caps: 0,
                thermal_controller: 0,
                limits: None,
                power: None,
                pg_flags: variant.soc21_pg_flags()
                    & crate::amdgpu_rdna2::options::BootOptions::parse(narf_boot::args().raw())
                        .pg_mask,
                dpm: Vec::new(),
                protection: 0,
                level: ForcedLevel::Auto,
                metrics: None,
            },
        })
    }
    pub fn variant(&self) -> Variant {
        self.engine.variant
    }
    pub fn state(&self) -> State {
        self.engine.state
    }
    pub fn versions(&self) -> Option<Versions> {
        self.engine.versions
    }
    pub fn power_status(&self) -> Option<PowerStatus> {
        self.engine.power
    }
    pub fn limits(&self) -> Option<Limits> {
        self.engine.limits
    }
    /// The level last applied (`smu_dpm_context.dpm_level`).
    pub fn performance_level(&self) -> ForcedLevel {
        self.engine.level
    }
    /// Board platform caps and thermal controller type from the
    /// combo table (`smu_v13_0_0_check_powerplay_table`): BACO/MACO
    /// and hardware-DC caps, and whether a thermal controller exists.
    pub fn platform_caps(&self) -> u32 {
        self.engine.platform_caps
    }
    pub fn thermal_controller(&self) -> u8 {
        self.engine.thermal_controller
    }
    /// Query the interface and running firmware version once.
    /// Cancellation retains Querying and prevents replay. Success
    /// does not enable DPM.
    pub async fn verify(&mut self) -> Result<Versions, Error> {
        self.engine.verify().await
    }
    /// Read and validate the PMFW combo PPTable once, after verify.
    pub async fn read_board(&mut self) -> Result<(), Error> {
        self.engine.read_board().await
    }
    /// Run DC BTC and enable the restricted boot policy once.
    /// Retains the owner/buffer on error or cancellation.
    pub async fn configure_power(&mut self) -> Result<PowerStatus, Error> {
        self.engine.configure_power().await
    }
    /// The PMFW metrics table, on demand: nothing calls this on a
    /// timer. At most one table transfer per cache window; requires
    /// configured power.
    pub async fn read_metrics(&mut self) -> Result<Metrics, Error> {
        self.engine.read_metrics().await
    }
    /// PMFW's AC PPT0 limit in watts.
    pub async fn read_ppt_limit(&mut self) -> Result<u32, Error> {
        self.engine.read_ppt_limit().await
    }
    /// Set the AC PPT0 socket power limit (watts). The caller
    /// validates it against `Limits::{ppt_min_w, ppt_max_w}`; every
    /// protection keeps running and a clean PMFW rejection leaves
    /// the owner usable.
    pub async fn set_ppt_limit(&mut self, watts: u32) -> Result<(), Error> {
        self.engine.set_ppt_limit(watts).await
    }
    /// The DPM level table for `clock`, as boot power configuration built
    /// it (GFXCLK's top level capped at GameClockAc). The table behind a
    /// `pp_dpm_*` file.
    pub(crate) fn dpm_levels(&self, clock: u32) -> Result<DpmTable, Error> {
        self.engine.dpm_levels(clock)
    }
    /// Pin one PPCLK domain's soft min/max; see
    /// [`Engine::set_soft_range`].
    pub async fn set_soft_range(
        &mut self,
        clock: u32,
        min_mhz: u32,
        max_mhz: u32,
    ) -> Result<(), Error> {
        self.engine.set_soft_range(clock, min_mhz, max_mhz).await
    }
    /// Apply a `power_dpm_force_performance_level` level; see
    /// [`Engine::set_performance_level`]. Display hard minimums and every
    /// protection are untouched; a clean rejection leaves the owner usable.
    pub async fn set_performance_level(&mut self, level: ForcedLevel) -> Result<(), Error> {
        self.engine.set_performance_level(level).await
    }
    /// FULLSCREEN_3D workload hint (SetWorkloadMask, 0x24 on
    /// SMU13): `amdgpu_workload_profile::GFX_ACTIVE_MASK` on first
    /// GFX use, `GFX_IDLE_MASK` on idle. Rejection leaves the owner
    /// reusable.
    pub(crate) async fn set_workload_mask(&mut self, mask: u32) -> Result<(), Error> {
        self.engine.set_workload_mask(mask).await
    }
    /// The PMFW running feature mask, for `pp_features`.
    pub async fn running_features(&mut self) -> Result<u64, Error> {
        self.engine.running_features().await
    }
    /// Re-arm AC/DC notification after an AC/DC SMU interrupt.
    pub async fn reenable_acdc_interrupt(&mut self) -> Result<(), Error> {
        self.engine.reenable_acdc().await
    }
}
#[cfg(feature = "kernel-test")]
#[path = "amdgpu_smu_navi31_tests.rs"]
mod tests;
