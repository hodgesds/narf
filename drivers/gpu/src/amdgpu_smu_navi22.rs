// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Discrete RDNA2 SMC preparation and a cold-start SMU11 version handshake. Linux
//! `smu_v11_0.c`, `sienna_cichlid_ppt.c`, `smu_v11_0_7_ppsmc.h` and
//! `mp_11_0_offset.h`: MP1 index 0, message=66, argument=82, response=90.
//! Board tables use a retained VRAM transfer buffer. Cold-boot power setup
//! enables a restricted GFX DPM and autonomous protection policy. After it,
//! the same buffer carries PMFW metrics on demand, cached as
//! `smu_cmn_get_metrics_table` caches them (nothing here refreshes on a
//! timer), and the owner arms the SMU11 THM/MP1 alert sources
//! (`smu_v11_0_set_irq_state`).
use crate::amdgpu_nbio_v2_3::{RCC_BIF_STRAP0, STRAP_PX_CAPABLE};
use crate::amdgpu_smu_navi22_telemetry::{self as telemetry, METRICS_BYTES, METRICS_TABLE};
pub use crate::amdgpu_smu_navi22_telemetry::{Layout, Limits, Metrics, Sensor, Value};
use crate::{amdgpu::AmdGpu, amdgpu_discovery as discovery, amdgpu_smc_firmware as firmware};
use alloc::vec::Vec;
use narf_bus::{BusDeviceCap, MmioRegion};
use narf_capabilities::{Cap, CapError, CapOp, Read, Write};
use narf_lib::mutex::{SharedMutex, SharedMutexGuard};

// linux-ctx: hdr=mp seg=0
// linux: mmMP1_SMN_C2PMSG_66
const MESSAGE: u32 = 0x282;
// linux: mmMP1_SMN_C2PMSG_82
const ARGUMENT: u32 = 0x292;
// linux: mmMP1_SMN_C2PMSG_90
const RESPONSE: u32 = 0x29a;
// linux-ctx: reset
// linux: PPSMC_MSG_GetSmuVersion
const GET_VERSION: u32 = 2;
const GET_INTERFACE: u32 = 3; // linux: PPSMC_MSG_GetDriverIfVersion
const SET_DRIVER_HIGH: u32 = 0xe; // linux: PPSMC_MSG_SetDriverDramAddrHigh
const SET_DRIVER_LOW: u32 = 0xf; // linux: PPSMC_MSG_SetDriverDramAddrLow
const TRANSFER_TABLE: u32 = 0x13; // linux: PPSMC_MSG_TransferTableDram2Smu
const RUN_DC_BTC: u32 = 0x36; // linux: PPSMC_MSG_RunDcBtc
const ALLOWED_HIGH: u32 = 5; // linux: PPSMC_MSG_SetAllowedFeaturesMaskHigh
const ALLOWED_LOW: u32 = 4; // linux: PPSMC_MSG_SetAllowedFeaturesMaskLow
const ENABLE_FEATURES: u32 = 6; // linux: PPSMC_MSG_EnableAllSmuFeatures
const RUNNING_LOW: u32 = 0xc; // linux: PPSMC_MSG_GetRunningSmuFeaturesLow
const RUNNING_HIGH: u32 = 0xd; // linux: PPSMC_MSG_GetRunningSmuFeaturesHigh
use crate::amdgpu_dpm_level::{ForcedLevel, Umd};
use crate::amdgpu_navi22_power_profile::{ActivityMonitor, ACTIVITY_MONITOR_BYTES};
use crate::amdgpu_workload_profile::{PowerProfile, SIENNA_CICHLID_WORKLOAD_MAP};
const SET_SOFT_MIN_BY_FREQ: u32 = 0x19; // linux: PPSMC_MSG_SetSoftMinByFreq
const SET_WORKLOAD_MASK: u32 = 0x22; // linux: PPSMC_MSG_SetWorkloadMask
const SET_GPO_FEATURE_PMASK: u32 = 0x45; // linux: PPSMC_MSG_SetGpoFeaturePMask
const DISALLOW_GPO: u32 = 0x56; // linux: PPSMC_MSG_DisallowGpo
/// `sienna_cichlid_gpo_control`: PMFW from 58.37.0 takes DisallowGpo;
/// older PMFW takes a SetGpoFeaturePMask of PACE|DEM.
const GPO_DISALLOW_FIRMWARE: u32 = 0x003a_2500;
// linux-lit: 1=GFX_GPO_PACE_MASK; 2=GFX_GPO_DEM_MASK
const GPO_PACE_DEM: u32 = 0x3;
const SET_SOFT_MAX_BY_FREQ: u32 = 0x1a; // linux: PPSMC_MSG_SetSoftMaxByFreq
const MIN_DPM_FREQ: u32 = 0x1d; // linux: PPSMC_MSG_GetMinDpmFreq
const MAX_DPM_FREQ: u32 = 0x1e; // linux: PPSMC_MSG_GetMaxDpmFreq
const DPM_FREQ_BY_INDEX: u32 = 0x1f; // linux: PPSMC_MSG_GetDpmFreqByIndex
const TRANSFER_TO_DRIVER: u32 = 0x12; // linux: PPSMC_MSG_TransferTableSmu2Dram
const GET_PPT_LIMIT: u32 = 0x33; // linux: PPSMC_MSG_GetPptLimit
const SET_PPT_LIMIT: u32 = 0x32; // linux: PPSMC_MSG_SetPptLimit
const REENABLE_ACDC_INTERRUPT: u32 = 0x34; // linux: PPSMC_MSG_ReenableAcDcInterrupt
const OVERRIDE_PCIE_PARAMETERS: u32 = 0x20; // linux: PPSMC_MSG_OverridePcieParameters
const DISABLE_ALL_FEATURES: u32 = 0x7; // linux: PPSMC_MSG_DisableAllSmuFeatures
const ENTER_BACO: u32 = 0x15; // linux: PPSMC_MSG_EnterBaco
const EXIT_BACO: u32 = 0x16; // linux: PPSMC_MSG_ExitBaco
const ARM_D3: u32 = 0x17; // linux: PPSMC_MSG_ArmD3
/// amdgpu_dpm.h `BACO_SUPPORT`, as `amdgpu_device_supports_baco` returns
/// it (sienna_cichlid has no MACO).
pub const BACO_SUPPORT: u8 = 1;
/// amdgpu_smu.h `enum smu_baco_seq`: the EnterBaco / ArmD3 argument.
// linux-lit: 0=BACO_SEQ_BACO; 3=BACO_SEQ_ULPS
const BACO_SEQ_BACO: u32 = 0;
const BACO_SEQ_ULPS: u32 = 3;
// linux: SMU_11_0_7_PP_PLATFORM_CAP_BACO
const PLATFORM_CAP_BACO: u32 = 0x8;
// linux-lit: 21=FEATURE_BACO_BIT
const FEATURE_BACO: u64 = 1 << 21;
/// `smu_v11_0_poll_baco_exit`: up to 100 polls, 1 ms apart, while
/// THM_BACO_CNTL bit 8 is set.
// linux: n/a (literal loop < 100 and 0x100 in smu_v11_0.c:smu_v11_0_poll_baco_exit)
const BACO_EXIT_POLLS: u32 = 100;
const BACO_EXIT_BUSY: u32 = 0x100;
/// `enum smu_baco_state`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BacoState {
    Exit,
    Enter,
}
/// `sienna_cichlid_check_bxco_support`'s SKU list: BACO entry/exit is
/// disabled on these (device, revision) pairs "to avoid hardware
/// intermittent failures".
pub(crate) fn baco_sku_excluded(device: u16, revision: u8) -> bool {
    // linux: n/a (literal PCI ids in sienna_cichlid_ppt.c:sienna_cichlid_check_bxco_support)
    matches!(
        (device, revision),
        (0x73a1, 0x00) | (0x73bf, 0xcf) | (0x7422, 0x00) | (0x73a3, 0x00) | (0x73e3, 0x00)
    )
}
// smu_v11_0_7_ppsmc.h runtime feature and GFXOFF messages.
const ENABLE_FEATURES_LOW: u32 = 0x8; // linux: PPSMC_MSG_EnableSmuFeaturesLow
const ENABLE_FEATURES_HIGH: u32 = 0x9; // linux: PPSMC_MSG_EnableSmuFeaturesHigh
const DISABLE_FEATURES_LOW: u32 = 0xa; // linux: PPSMC_MSG_DisableSmuFeaturesLow
const DISABLE_FEATURES_HIGH: u32 = 0xb; // linux: PPSMC_MSG_DisableSmuFeaturesHigh
const ALLOW_GFXOFF: u32 = 0x28; // linux: PPSMC_MSG_AllowGfxOff
const DISALLOW_GFXOFF: u32 = 0x29; // linux: PPSMC_MSG_DisallowGfxOff
const POWER_UP_VCN: u32 = 0x2a; // linux: PPSMC_MSG_PowerUpVcn
const POWER_DOWN_VCN: u32 = 0x2b; // linux: PPSMC_MSG_PowerDownVcn
const POWER_UP_JPEG: u32 = 0x2c; // linux: PPSMC_MSG_PowerUpJpeg
const POWER_DOWN_JPEG: u32 = 0x2d; // linux: PPSMC_MSG_PowerDownJpeg
                                   // linux-lit: 22=FEATURE_MM_DPM_PG_BIT
const MM_DPM_PG: u64 = 1 << 22;
// linux-lit: 1=FEATURE_DPM_GFXCLK_BIT
const DPM_GFXCLK: u64 = 1 << 1;
// linux-lit: 2=FEATURE_DPM_GFX_GPO_BIT
const DPM_GFX_GPO: u64 = 1 << 2;
/// `smu_v11_0_gfx_ulv_control`'s feature.
// linux-lit: 18=FEATURE_GFX_ULV_BIT
const GFX_ULV: u64 = 1 << 18;
/// `smu_v11_0_deep_sleep_control`'s features, in its order: DS_GFXCLK,
/// DS_UCLK, DS_FCLK, DS_SOCCLK, DS_LCLK.
// linux-lit: 12=FEATURE_DS_GFXCLK_BIT; 17=FEATURE_DS_UCLK_BIT; 14=FEATURE_DS_FCLK_BIT; 13=FEATURE_DS_SOCCLK_BIT; 15=FEATURE_DS_LCLK_BIT
const DEEP_SLEEP: [u64; 5] = [1 << 12, 1 << 17, 1 << 14, 1 << 13, 1 << 15];
/// The `PPCLK_e` clocks `smu_v11_0_set_performance_level` moves, with the
/// feature that gates each (`smu_cmn_clk_dpm_is_enabled`).
// linux-lit: 0=PPCLK_GFXCLK; 1=PPCLK_SOCCLK; 2=PPCLK_UCLK; 5=FEATURE_DPM_SOCCLK_BIT
const LEVEL_CLOCKS: [(u32, u64); 3] = [
    (0, DPM_GFXCLK),
    (2, crate::amdgpu_navi22_power_policy::SMU_DPM_UCLK),
    (1, crate::amdgpu_navi22_power_policy::SMU_DPM_SOCCLK),
];
/// The only feature bits the opt-in power-saving path may switch at runtime
/// (amdgpu_navi22_power_policy): UCLK/FCLK DPM with memory rail scaling,
/// DS_* and GFX ULV, GFXOFF and MMHUB/ATHUB PG. Never a protection bit.
pub(crate) const GATING_FEATURES: u64 = {
    use crate::amdgpu_navi22_power_policy as p;
    p::SMU_DPM_UCLK
        | p::SMU_DPM_FCLK
        | p::SMU_MEM_VDDCI_SCALING
        | p::SMU_MEM_MVDD_SCALING
        | p::SMU_DEEP_SLEEP
        | p::SMU_GFXOFF
        | p::SMU_HUB_PG
};
pub const DRIVER_INTERFACE: u32 = 0x0e; // linux: SMU11_DRIVER_IF_VERSION_Navy_Flounder
/// smu_v11_0.h: `MP1_Public | (smnMP1_FIRMWARE_FLAGS & 0xffffffff)`, read
/// through the NBIO PCIe index/data pair (nbio_v2_3 PCIE_INDEX2/PCIE_DATA2,
/// BASE_IDX 0, 0xe/0xf).
// linux: MP1_Public@ppsmc | (smnMP1_FIRMWARE_FLAGS@ppsmc & 0xffffffff)
const MP1_FIRMWARE_FLAGS: u32 = 0x03b0_0000 | 0x0301_0024;
// linux: MP1_FIRMWARE_FLAGS__INTERRUPTS_ENABLED_MASK
const FIRMWARE_FLAGS_INTERRUPTS_ENABLED: u32 = 1 << 0;
// linux-ctx: hdr=nbio seg=0
// linux: mmPCIE_INDEX2
const PCIE_INDEX2: u32 = 0xe;
// linux: mmPCIE_DATA2
const PCIE_DATA2: u32 = 0xf;
/// smu_cmn: `default_timeout = adev->usec_timeout * 20` polls of udelay(1),
/// i.e. at least 2 s per message.
// linux-ctx: reset
// linux: n/a (NARF bound for smu_cmn's usec_timeout * 20 polls)
const MESSAGE_TIMEOUT_MS: u64 = 2000;
/// `smu_cmn_get_metrics_table`: a metrics transfer is reused until it is more
/// than this old (`time_after(jiffies, metrics_time + msecs_to_jiffies(1))`).
// linux: n/a (msecs_to_jiffies(1) in smu_cmn.c:smu_cmn_get_metrics_table)
const METRICS_CACHE_NS: u64 = 1_000_000;
/// Bound on PMFW raising MP1_FIRMWARE_FLAGS.INTERRUPTS_ENABLED after PSP's
/// LOAD_IP_FW. Linux checks it once in smu_start_smc_engine, much later in
/// hw_init; NARF asks right after the upload, so it polls (bounded).
// linux: n/a (NARF bound)
const FIRMWARE_READY_TIMEOUT_MS: u64 = 1000;
// mp_11_0_offset.h, MP1 base index 0: MP1_SMN_IH_SW_INT{,_CTRL}.
// linux-ctx: hdr=mp seg=0
// linux: mmMP1_SMN_IH_SW_INT
pub(crate) const MP1_SW_INT: u32 = 0x2c2;
// linux: mmMP1_SMN_IH_SW_INT_CTRL
pub(crate) const MP1_SW_INT_CTRL: u32 = 0x2c3;
// linux-ctx: reset
// linux: n/a (literal ID 0xFE in smu_v11_0.c:smu_v11_0_set_irq_state)
const SW_INT_ID_TO_DRIVER: u32 = 0xfe;
// linux: MP1_SMN_IH_SW_INT__VALID_MASK
const SW_INT_VALID: u32 = 1 << 8;
// linux: MP1_SMN_IH_SW_INT_CTRL__INT_MASK_MASK
const SW_INT_CTRL_MASK: u32 = 1 << 0;
// linux: MP1_SMN_IH_SW_INT_CTRL__INT_ACK_MASK
const SW_INT_CTRL_ACK: u32 = 1 << 8;
// thm_11_0_2_offset.h, THM base index 0.
// linux-ctx: hdr=thm seg=0
// linux: mmTHM_THERMAL_INT_ENA
pub(crate) const THM_INT_ENA: u32 = 0x0a;
// linux: mmTHM_THERMAL_INT_CTRL
pub(crate) const THM_INT_CTRL: u32 = 0x0b;
// linux: mmCG_FDO_CTRL1
pub(crate) const CG_FDO_CTRL1: u32 = 0x68;
// linux: mmCG_THERMAL_STATUS
pub(crate) const CG_THERMAL_STATUS: u32 = 0x6c;
// linux: mmTHM_BACO_CNTL
pub(crate) const THM_BACO_CNTL: u32 = 0x81;
// THM_THERMAL_INT_CTRL / _ENA fields (thm_11_0_2_sh_mask.h).
// linux-ctx: reset
// linux: THM_THERMAL_INT_CTRL__DIG_THERM_INTH_MASK
const INT_CTRL_INTH: u32 = 0xff;
// linux: THM_THERMAL_INT_CTRL__DIG_THERM_INTL_MASK
const INT_CTRL_INTL: u32 = 0xff << 8;
// linux: THM_THERMAL_INT_CTRL__THERM_INTH_MASK_MASK
const INT_CTRL_INTH_MASK: u32 = 1 << 24;
// linux: THM_THERMAL_INT_CTRL__THERM_INTL_MASK_MASK
const INT_CTRL_INTL_MASK: u32 = 1 << 25;
// linux: THM_THERMAL_INT_CTRL__THERM_TRIGGER_MASK_MASK
const INT_CTRL_TRIGGER_MASK: u32 = 1 << 26;
// linux: THM_THERMAL_INT_CTRL__THERM_IH_HW_ENA_MASK
const INT_CTRL_IH_HW_ENA: u32 = 1 << 28;
// linux: THM_THERMAL_INT_CTRL__MAX_IH_CREDIT_MASK
const INT_CTRL_MAX_IH_CREDIT: u32 = 7 << 29;
// linux: THM_THERMAL_INT_ENA__THERM_INTH_CLR_MASK | THM_THERMAL_INT_ENA__THERM_INTL_CLR_MASK | THM_THERMAL_INT_ENA__THERM_TRIGGER_CLR_MASK
const INT_ENA_CLEAR: u32 = (1 << 3) | (1 << 4) | (1 << 5);
// smuio_11_0_0_offset.h, SMUIO base index 0: SMUSVI0_TEL_PLANE0.
// linux-ctx: hdr=smuio0 seg=0
// linux: mmSMUSVI0_TEL_PLANE0
pub(crate) const SVI0_TEL_PLANE0: u32 = 0x04;
/// Protection features whose loss after boot is reported: PPT, TDC,
/// VR0HOT, FW_CTF, FAN_CONTROL and THERMAL.
// linux-ctx: reset
// linux: (1ULL << FEATURE_PPT_BIT) | (1ULL << FEATURE_TDC_BIT) | (1ULL << FEATURE_VR0HOT_BIT) | (1ULL << FEATURE_FW_CTF_BIT) | (1ULL << FEATURE_FAN_CONTROL_BIT) | (1ULL << FEATURE_THERMAL_BIT)
const PROTECTION: u64 = (1 << 24) | (1 << 25) | (1 << 29) | (1 << 31) | (1 << 32) | (1 << 33);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    Unsupported,
    Invalid,
    Allocation,
    Revoked,
    Busy,
    Timeout,
    /// A timed-out command still owns the mailbox and transfer buffer
    /// (Linux `-ETIME` from the pre-poll).
    TelemetryPending,
    DeviceGone,
    Rejected(u32),
    UnexpectedResponse(u32),
    InterfaceMismatch(u32),
    Image(firmware::Error),
    Registry(narf_firmware::FirmwareError),
    PowerPolicy(u32),
    Features {
        allowed: u64,
        enabled: u64,
    },
}
pub(crate) fn mp1_bank(gpu: &AmdGpu) -> Result<u64, Error> {
    if gpu.chip.vid != crate::amdgpu::AMD_VENDOR || gpu.chip.did != crate::amdgpu::NAVI22 {
        return Err(Error::Unsupported);
    }
    let mut gc = gpu
        .ip_blocks
        .iter()
        .filter(|ip| ip.hw_id == discovery::HW_ID_GC && ip.instance == 0);
    let gc_ip = gc.next().ok_or(Error::Unsupported)?;
    if gc.next().is_some() || (gc_ip.major, gc_ip.minor, gc_ip.revision) != (10, 3, 2) {
        return Err(Error::Unsupported);
    }
    crate::amdgpu_psp_ring::bank(gpu, discovery::HW_ID_MP1, &[(11, 0, 11)], 0, RESPONSE).map_err(
        |error| match error {
            crate::amdgpu_psp_ring::Error::Invalid => Error::Invalid,
            _ => Error::Unsupported,
        },
    )
}
/// SMU11's shared THM11/SMUIO11 register backend, after exact GPU/MP1
/// validation. Linux smu_v11_0.c uses thm_11_0_2 and smuio_11_0_0 on
/// every Sienna Cichlid-family MP1. Other generations are refused.
pub(crate) fn runtime_bank(gpu: &AmdGpu, id: u16, last: u32) -> Result<u64, Error> {
    let ip = gpu
        .ip_blocks
        .iter()
        .find(|b| b.hw_id == id && b.instance == 0)
        .ok_or(Error::Unsupported)?;
    if ip.major != 11
        || ip.minor != 0
        || !matches!(id, discovery::HW_ID_THM | discovery::HW_ID_SMUIO)
    {
        return Err(Error::Unsupported);
    }
    crate::amdgpu_psp_ring::bank(gpu, id, &[(ip.major, ip.minor, ip.revision)], 0, last)
        .map_err(|_| Error::Unsupported)
}

/// Immutable image read through registry/blob capabilities. No raw-byte
/// constructor is exposed to callers of the hardware loader.
#[derive(Debug)]
pub struct Firmware {
    profile: &'static crate::amdgpu_rdna2::Profile,
    bytes: Vec<u8>,
}
struct Open(&'static crate::amdgpu_rdna2::Profile);
impl CapOp<narf_firmware::FirmwareRegistry, Read> for Open {
    type Output = Result<Vec<u8>, Error>;
    fn execute(
        self,
        cap: &Cap<narf_firmware::FirmwareRegistry, Read>,
    ) -> Result<Self::Output, CapError> {
        let blob = match narf_firmware::open(self.0.firmware.smc, cap) {
            Ok(blob) => blob,
            Err(error) => return Ok(Err(Error::Registry(error))),
        };
        blob.invoke(CopyImage)
    }
}
struct CopyImage;
impl CapOp<narf_firmware::FirmwareBlob, Read> for CopyImage {
    type Output = Result<Vec<u8>, Error>;
    fn execute(
        self,
        cap: &Cap<narf_firmware::FirmwareBlob, Read>,
    ) -> Result<Self::Output, CapError> {
        Ok((|| {
            let view = narf_firmware::view_of(cap).map_err(Error::Registry)?;
            firmware::Image::parse(view.bytes).map_err(Error::Image)?;
            let mut bytes = Vec::new();
            bytes
                .try_reserve_exact(view.bytes.len())
                .map_err(|_| Error::Allocation)?;
            bytes.extend_from_slice(view.bytes);
            Ok(bytes)
        })())
    }
}
impl Firmware {
    pub fn open(
        gpu: &AmdGpu,
        authority: &Cap<narf_firmware::FirmwareRegistry, Read>,
    ) -> Result<Self, Error> {
        mp1_bank(gpu)?;
        Self::open_rdna2(gpu, authority)
    }
    /// Prepare this discrete RDNA2 ASIC's SMC container without device I/O.
    /// Runtime policy retains this profile through metrics and thermal setup.
    pub fn open_rdna2(
        gpu: &AmdGpu,
        authority: &Cap<narf_firmware::FirmwareRegistry, Read>,
    ) -> Result<Self, Error> {
        let profile = crate::amdgpu_rdna2::for_pci_id(gpu.chip.vid, gpu.chip.did)
            .ok_or(Error::Unsupported)?;
        for (id, version, last) in [
            (discovery::HW_ID_GC, profile.gc_version, 0),
            (discovery::HW_ID_MP1, profile.psp_version, RESPONSE),
        ] {
            crate::amdgpu_psp_ring::bank(gpu, id, &[version], 0, last)
                .map_err(|_| Error::Unsupported)?;
        }
        Ok(Self {
            profile,
            bytes: authority
                .invoke(Open(profile))
                .map_err(|_| Error::Revoked)??,
        })
    }
    pub fn profile(&self) -> &'static crate::amdgpu_rdna2::Profile {
        self.profile
    }
    pub fn image(&self) -> Result<firmware::Image<'_>, Error> {
        firmware::Image::parse(&self.bytes).map_err(Error::Image)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum State {
    Prepared,
    Querying,
    Ready,
    UploadingPowerTable,
    PowerTableReady,
    ConfiguringPower,
    PowerReady,
    EnablingDisplayPower,
    DisplayPowerReady,
    /// A runtime telemetry/thermal command is in flight; cancellation keeps it.
    Runtime,
    /// A runtime command timed out: only its late firmware reply releases
    /// the mailbox (Linux's pre-poll before the next message).
    AwaitingReply {
        display_power_ready: bool,
    },
    /// PMFW accepted EnterBaco or ArmD3(BACO): only the matching exit may
    /// follow.
    Baco,
    /// A BACO entry or exit message is in flight; cancellation leaves it.
    BacoTransition,
    /// BACO was exited: this owner retired; the rebuild makes a new one.
    BacoExited,
    Failed,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Versions {
    pub firmware: u32,
    pub interface: u32,
}
/// Observed SMU policy and board frequency limits, not a clock override.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PowerStatus {
    pub allowed: u64,
    pub enabled: u64,
    pub gfx_min_mhz: u16,
    pub gfx_max_mhz: u16,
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
    /// Stage the PPTable into the transfer buffer; returns the PSP runtime
    /// DB SCPM status (0: disabled).
    fn stage_power(
        &mut self,
        memory: &crate::amdgpu_vram::Reservation,
        bytes: &[u8],
    ) -> Result<u32, Error>;
    /// CPU write into the retained transfer buffer, then the HDP flush
    /// (`amdgpu_asic_flush_hdp`) before the SMU reads it.
    fn write_table(
        &mut self,
        memory: &crate::amdgpu_vram::Reservation,
        bytes: &[u8],
    ) -> Result<(), Error>;
    /// HDP read-cache invalidate (`hdp_v5_0_invalidate_hdp`), then a CPU
    /// read of the SMU-written buffer.
    fn read_table(
        &mut self,
        memory: &crate::amdgpu_vram::Reservation,
        out: &mut [u8],
    ) -> Result<(), Error>;
    fn thm(&mut self, register: u32) -> Result<u32, Error>;
    fn set_thm(&mut self, register: u32, value: u32) -> Result<(), Error>;
    fn smuio(&mut self, register: u32) -> Result<u32, Error>;
    /// RREG32_SOC15(NBIO, 0, mmRCC_BIF_STRAP0).
    fn bif_strap0(&mut self) -> Result<u32, Error>;
    /// WREG32(bios_scratch_reg_offset + 6 and + 7, 0).
    fn clear_bios_scratch(&mut self, base: u32) -> Result<(), Error>;
    /// RREG32_PCIE(MP1_FIRMWARE_FLAGS) (`smu_v11_0_check_fw_status`).
    fn firmware_flags(&mut self) -> Result<u32, Error>;
    /// Monotonic nanoseconds: the `jiffies` the metrics cache is aged by.
    fn now_ns(&self) -> u64;
}
#[derive(Debug)]
struct Mmio {
    regs: MmioRegion,
    base: u64,
    vram: MmioRegion,
    vram_size: u64,
    nbio: Option<u64>,
    /// NBIO base-0 bank holding PCIE_INDEX2/PCIE_DATA2.
    pcie: Option<u64>,
    /// HDP / THM / SMUIO banks; None refuses runtime telemetry and alerts.
    hdp: Option<u64>,
    thm: Option<u64>,
    smuio: Option<u64>,
}
impl Mmio {
    fn flush(&mut self) -> Result<(), Error> {
        let nbio = self.nbio.ok_or(Error::Unsupported)?;
        // PSP ring startup already installed this exact HDP flush remapping.
        // Refuse a changed mapping instead of racing another HDP owner.
        // SAFETY: nbio and remap hole were bounded at construction.
        // linux-lit: 0x12d=mmREMAP_HDP_MEM_FLUSH_CNTL
        // linux: n/a (0x7f000 = MMIO_REG_HOLE_OFFSET, nbio_v2_3.c, 4 KiB pages)
        if unsafe { self.regs.read32(nbio + 0x12d * 4) } != 0x7f000 {
            return Err(Error::Invalid);
        }
        core::sync::atomic::fence(core::sync::atomic::Ordering::SeqCst);
        // SAFETY: verified remap; MEMSIZE read drains the posted flush write.
        unsafe {
            // linux: n/a (MMIO_REG_HOLE_OFFSET + KFD_MMIO_REMAP_HDP_MEM_FLUSH_CNTL, amdgpu_hdp_generic_flush)
            self.regs.write32(0x7f000, 0);
            self.regs.read32(nbio + 0xc3 * 4); // linux-lit: 0xc3=mmRCC_DEV0_EPF0_RCC_CONFIG_MEMSIZE
        }
        core::sync::atomic::fence(core::sync::atomic::Ordering::SeqCst);
        Ok(())
    }
    fn bank(bank: Option<u64>, register: u32, last: u32) -> Result<u64, Error> {
        let base = bank.ok_or(Error::Unsupported)?;
        if register > last {
            return Err(Error::Invalid);
        }
        Ok(base + u64::from(register) * 4)
    }
}
impl Io for Mmio {
    fn read(&mut self, register: u32) -> u32 {
        // SAFETY: exact MP1 window bounded through MP1_SW_INT_CTRL at
        // construction (every caller uses a constant register); permanent map.
        unsafe { self.regs.read32(self.base + u64::from(register) * 4) }
    }
    fn write(&mut self, register: u32, value: u32) {
        // SAFETY: same bounds, with exclusive ownership of this mailbox.
        unsafe {
            self.regs
                .write32(self.base + u64::from(register) * 4, value)
        };
    }
    fn write_table(
        &mut self,
        memory: &crate::amdgpu_vram::Reservation,
        bytes: &[u8],
    ) -> Result<(), Error> {
        if bytes.len() as u64 > memory.size() || bytes.len() % 4 != 0 {
            return Err(Error::Invalid);
        }
        let mapping = memory.mapping();
        for (index, word) in bytes.chunks_exact(4).enumerate() {
            // SAFETY: bounded by the retained reservation checked above.
            unsafe {
                mapping.write32(
                    index as u64 * 4,
                    u32::from_le_bytes(word.try_into().unwrap()),
                )
            };
        }
        self.flush()
    }
    fn read_table(
        &mut self,
        memory: &crate::amdgpu_vram::Reservation,
        out: &mut [u8],
    ) -> Result<(), Error> {
        if out.len() as u64 > memory.size() || out.len() % 4 != 0 {
            return Err(Error::Invalid);
        }
        // linux-lit: 0xd1=mmHDP_READ_CACHE_INVALIDATE
        let hdp = Self::bank(self.hdp, 0xd1, 0xd1)?;
        // SAFETY: HDP_READ_CACHE_INVALIDATE, bounded at construction.
        unsafe {
            self.regs.write32(hdp, 1);
            self.regs.read32(hdp);
        }
        core::sync::atomic::fence(core::sync::atomic::Ordering::SeqCst);
        let mapping = memory.mapping();
        for (index, word) in out.chunks_exact_mut(4).enumerate() {
            // SAFETY: completed transfer into the bounded retained buffer.
            word.copy_from_slice(&unsafe { mapping.read32(index as u64 * 4) }.to_le_bytes());
        }
        Ok(())
    }
    fn thm(&mut self, register: u32) -> Result<u32, Error> {
        let at = Self::bank(self.thm, register, THM_BACO_CNTL)?;
        // SAFETY: THM bank bounded through THM_BACO_CNTL at construction.
        Ok(unsafe { self.regs.read32(at) })
    }
    fn set_thm(&mut self, register: u32, value: u32) -> Result<(), Error> {
        let at = Self::bank(self.thm, register, THM_BACO_CNTL)?;
        // SAFETY: same bounds; the SMU owner exclusively owns THM alerts.
        unsafe { self.regs.write32(at, value) };
        Ok(())
    }
    fn smuio(&mut self, register: u32) -> Result<u32, Error> {
        let at = Self::bank(self.smuio, register, SVI0_TEL_PLANE0)?;
        // SAFETY: SMUIO bank bounded through SVI0_TEL_PLANE0; read-only.
        Ok(unsafe { self.regs.read32(at) })
    }
    fn bif_strap0(&mut self) -> Result<u32, Error> {
        let at = Self::bank(self.nbio, RCC_BIF_STRAP0, 0x12d)?;
        // SAFETY: the NBIO base-2 bank was bounded through
        // REMAP_HDP_MEM_FLUSH_CNTL at construction; a read-only strap.
        Ok(unsafe { self.regs.read32(at) })
    }
    fn clear_bios_scratch(&mut self, base: u32) -> Result<(), Error> {
        let last = (u64::from(base) + 7) * 4;
        if last + 4 > self.regs.len {
            return Err(Error::Invalid);
        }
        for register in [6, 7] {
            // SAFETY: BIOS_SCRATCH_6/7 lie inside the mapped register BAR
            // (checked above); the SMU owner's BACO exit owns them, as
            // smu_v11_0_baco_set_state does.
            unsafe { self.regs.write32((u64::from(base) + register) * 4, 0) };
        }
        Ok(())
    }
    fn now_ns(&self) -> u64 {
        narf_time::monotonic_ns()
    }
    fn firmware_flags(&mut self) -> Result<u32, Error> {
        let index = Self::bank(self.pcie, PCIE_INDEX2, PCIE_DATA2)?;
        let data = Self::bank(self.pcie, PCIE_DATA2, PCIE_DATA2)?;
        // SAFETY: NBIO PCIE_INDEX2/DATA2 bounded at construction; the cold
        // boot owner excludes every other indirect-register user. Like
        // amdgpu_device_indirect_rreg, the index write is posted by a read.
        unsafe {
            self.regs.write32(index, MP1_FIRMWARE_FLAGS);
            self.regs.read32(index);
            Ok(self.regs.read32(data))
        }
    }
    fn stage_power(
        &mut self,
        memory: &crate::amdgpu_vram::Reservation,
        bytes: &[u8],
    ) -> Result<u32, Error> {
        let nbio = self.nbio.ok_or(Error::Unsupported)?;
        // linux: n/a (1 << 20 = PSP_RUNTIME_DB_OFFSET below mc_vram_size, amdgpu_psp.c:psp_get_runtime_db_entry)
        let base = self.vram_size.checked_sub(1 << 20).ok_or(Error::Invalid)?;
        // SAFETY: exclusive GPU/index-latch ownership inherited from the SMU
        // constructor and uploader; this entire method runs in Cap::invoke.
        let mut reader =
            unsafe { crate::amdgpu_vram_access::MmioReader::new(&self.vram, &self.regs) };
        let scpm = power_policy(|offset, out| {
            crate::amdgpu_vram_access::read(&mut reader, self.vram_size, base + offset as u64, out)
                .map_err(|_| crate::amdgpu_gddr6::Error::Invalid)
        })?;
        // PSP ring startup already installed this exact HDP flush remapping.
        // Refuse a changed mapping instead of racing another HDP owner.
        // SAFETY: nbio and remap hole were bounded at construction.
        // linux-lit: 0x12d=mmREMAP_HDP_MEM_FLUSH_CNTL
        // linux: n/a (0x7f000 = MMIO_REG_HOLE_OFFSET, nbio_v2_3.c, 4 KiB pages)
        if unsafe { self.regs.read32(nbio + 0x12d * 4) } != 0x7f000 {
            return Err(Error::Invalid);
        }
        let mapping = memory.mapping();
        for (index, word) in bytes.chunks_exact(4).enumerate() {
            // SAFETY: the owned reservation is larger than this validated
            // table; its permanent mapping belongs to this GPU's VRAM pool.
            unsafe {
                mapping.write32(
                    index as u64 * 4,
                    u32::from_le_bytes(word.try_into().unwrap()),
                )
            };
        }
        core::sync::atomic::fence(core::sync::atomic::Ordering::SeqCst);
        // SAFETY: verified remap; MEMSIZE read drains the posted flush write.
        unsafe {
            // linux: n/a (MMIO_REG_HOLE_OFFSET + KFD_MMIO_REMAP_HDP_MEM_FLUSH_CNTL, amdgpu_hdp_generic_flush)
            self.regs.write32(0x7f000, 0);
            self.regs.read32(nbio + 0xc3 * 4); // linux-lit: 0xc3=mmRCC_DEV0_EPF0_RCC_CONFIG_MEMSIZE
        }
        core::sync::atomic::fence(core::sync::atomic::Ordering::SeqCst);
        Ok(scpm)
    }
}
/// psp_sw_init: the PSP runtime DB PPTABLE_ERR_STATUS entry (type 6). A
/// nonzero status is `adev->scpm_enabled`, which Linux does not treat as an
/// error ("TODO: stop gpu driver services"); it changes the SMU sequence.
fn power_policy(
    read: impl FnMut(usize, &mut [u8]) -> Result<(), crate::amdgpu_gddr6::Error>,
) -> Result<u32, Error> {
    Ok(crate::amdgpu_gddr6::runtime_entry::<4>(read, 6)
        .map_err(|_| Error::Invalid)?
        .map_or(0, u32::from_le_bytes))
}
/// `sienna_cichlid_update_pcie_parameters` for the board table's two link
/// levels (`PcieGenSpeed`, `PcieLaneCount`) and the platform's caps: the
/// `OverridePcieParameters` argument (`level << 16 | gen << 8 | lane`) for
/// each level PMFW must be told about. Without link DPM both levels run at
/// the platform maximum; with it, only a level above the platform's caps
/// is overridden.
pub(crate) fn pcie_overrides(
    gen: [u8; 2],
    lane: [u8; 2],
    caps: crate::amdgpu_pcie_info::Caps,
) -> [Option<u32>; 2] {
    let max_gen = caps.gen.min(gen[1]);
    let min_gen = gen[0].min(max_gen);
    let max_lane = caps.width.min(lane[1]);
    let min_lane = lane[0].max(1).min(max_lane);
    let table = if caps.dpm {
        [(min_gen, min_lane), (max_gen, max_lane)]
    } else {
        [(max_gen, max_lane); 2]
    };
    core::array::from_fn(|level| {
        (!caps.dpm || gen[level] > caps.gen || lane[level] > caps.width).then(|| {
            (level as u32) << 16 | u32::from(table[level].0) << 8 | u32::from(table[level].1)
        })
    })
}
/// The opted-in power saving `sienna_cichlid_init_allowed_features` puts in
/// the SMU hw_init mask: `amdgpu.rdna2_pg=` (or the default list), DS_LCLK
/// only with `amdgpu_device_should_use_aspm`.
fn init_power_saving() -> u64 {
    use crate::amdgpu_navi22_power_policy::{OptIn, SMU_DS_LCLK};
    let options = crate::amdgpu_rdna2::options::BootOptions::parse(narf_boot::args().raw());
    let lclk = if crate::amdgpu::should_use_aspm(false) {
        0
    } else {
        SMU_DS_LCLK
    };
    OptIn::parse(options.power_saving).smu_bits() & !lclk
}
#[derive(Debug)]
struct Engine<I: Io> {
    profile: &'static crate::amdgpu_rdna2::Profile,
    io: I,
    authority: Cap<BusDeviceCap, Write>,
    state: State,
    // A terminal runtime failure belongs to this owner until it is replaced.
    runtime_error: Option<Error>,
    // SMU retains DriverDramAddr even after acknowledgement. Keep this buffer
    // for the lifetime of the owner; Drop quarantines published allocations.
    power_memory: Option<crate::amdgpu_vram::Reservation>,
    power_policy: Option<crate::amdgpu_power_navi22::BootPolicy>,
    versions: Option<Versions>,
    limits: Option<Limits>,
    /// PROTECTION features running when boot power configuration completed.
    protection: Option<u64>,
    /// SCPM enabled (PSP runtime DB): PSP transfers the PPTable and the
    /// allowed-feature mask messages are not permitted (smu_smc_hw_setup).
    scpm: bool,
    /// Opt-in gating bits added to the allowed mask at runtime.
    gating_allowed: u64,
    /// `smu_table->metrics_table` and `metrics_time`: the last
    /// TABLE_SMU_METRICS transfer and when it completed.
    metrics: Option<(u64, [u8; METRICS_BYTES])>,
    /// `smu->pstate_table`: Linux fills it once
    /// (`sienna_cichlid_populate_umd_state_clk`) and serves every later
    /// `AMDGPU_INFO_SENSOR_*_PSTATE_*` read from it.
    pstates: Option<crate::amdgpu_info_stats::Pstates>,
    /// `smu->workload_refcount`, `power_profile_mode` and `workload_mask`.
    profiles: crate::amdgpu_workload_profile::ProfileRefs,
    /// `smu->custom_profile_params`, allocated by the first CUSTOM use.
    custom_profile: Option<crate::amdgpu_navi22_power_profile::CustomParams>,
    /// `smu_dpm_context.dpm_level` and `saved_dpm_level`.
    dpm_level: ForcedLevel,
    saved_level: ForcedLevel,
    /// GFX ULV / deep-sleep bits the UMD stable pstate switched off, to
    /// switch back on when it ends.
    umd_features: u64,
    /// `OverridePcieParameters` arguments `smu_smc_hw_setup` sends before
    /// `EnableAllSmuFeatures` ([`pcie_overrides`]).
    pcie_overrides: [Option<u32>; 2],
    /// The PCI device id (`adev->pdev->device`).
    device: u16,
    /// `smu_baco->platform_support` ([`Self::check_bxco_support`]).
    baco_platform: bool,
    /// `adev->bios_scratch_reg_offset` from the board's FirmwareInfo.
    scratch_base: Option<u32>,
    /// The features running after hw_init: the SUPPORTED list
    /// `smu_smc_hw_setup` records.
    boot_features: u64,
    /// `smu_baco->state`.
    baco: BacoState,
}
/// `sienna_cichlid_set_power_profile_mode`'s CUSTOM argument check: no
/// parameters, or ten whose first is a clock index below three (NARF also
/// refuses a negative index, which Linux would use to index its array).
/// The clock such a write records.
fn custom_clock(params: &[i64]) -> Result<Option<usize>, Error> {
    use crate::amdgpu_navi22_power_profile::{CUSTOM_CLOCKS, CUSTOM_PARAMS};
    if params.is_empty() {
        return Ok(None);
    }
    if params.len() != CUSTOM_PARAMS {
        return Err(Error::Invalid);
    }
    usize::try_from(params[0])
        .ok()
        .filter(|clock| *clock < CUSTOM_CLOCKS)
        .map(Some)
        .ok_or(Error::Invalid)
}
/// SMU11 PPSMC result codes, as decoded by Linux's smu_msg_v1_decode_response.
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
    /// I/O against the retained transfer buffer (`DriverDramAddr`).
    fn access_table<T>(
        &mut self,
        f: impl FnOnce(&mut I, &crate::amdgpu_vram::Reservation) -> Result<T, Error>,
    ) -> Result<T, Error> {
        let (io, memory) = (&mut self.io, self.power_memory.as_ref());
        let memory = memory.ok_or(Error::Invalid)?;
        self.authority
            .invoke(Op(|| f(io, memory)))
            .map_err(|_| Error::Revoked)?
    }
    async fn query(&mut self, message: u32) -> Result<u32, Error> {
        self.command(message, 0).await
    }
    async fn command(&mut self, message: u32, parameter: u32) -> Result<u32, Error> {
        self.access(|io| {
            if io.read(RESPONSE) == u32::MAX {
                return Err(Error::DeviceGone);
            }
            // A freshly loaded SMU may leave response=0. Linux's first message
            // skips pre-poll; after that we own and complete every command.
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
                    "amdgpu: SMU11 mailbox timeout: message={message:#x} parameter={parameter:#x} response={response:#x}"
                );
                return Err(Error::Timeout);
            }
            narf_time::SleepUntil::new(narf_time::Deadline::after_ms(1).as_instant()).await;
        }
    }
    /// smu_v11_0_check_fw_status: PMFW must have enabled its interrupts before
    /// the first PPSMC message ("SMC is not ready" otherwise).
    async fn wait_firmware(&mut self) -> Result<(), Error> {
        let deadline = narf_time::Deadline::after_ms(FIRMWARE_READY_TIMEOUT_MS);
        #[cfg(feature = "kernel-test")]
        let mut polls = self.io.wait_poll_limit();
        loop {
            match self.access(|io| io.firmware_flags())?? {
                u32::MAX => return Err(Error::DeviceGone),
                flags if flags & FIRMWARE_FLAGS_INTERRUPTS_ENABLED != 0 => return Ok(()),
                _ => {}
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
                return Err(Error::Timeout);
            }
            narf_time::SleepUntil::new(narf_time::Deadline::after_ms(1).as_instant()).await;
        }
    }
    async fn verify_inner(&mut self) -> Result<Versions, Error> {
        self.wait_firmware().await?;
        let interface = self.query(GET_INTERFACE).await?;
        if interface == u32::MAX {
            return Err(Error::DeviceGone);
        }
        let firmware = self.query(GET_VERSION).await?;
        if firmware == u32::MAX {
            return Err(Error::DeviceGone);
        }
        if firmware == 0 {
            return Err(Error::Invalid);
        }
        // smu_cmn_check_fw_version (sienna_cichlid .check_fw_version) only
        // logs the driver/firmware interface pair: shipping Navi22 PMFW
        // 0x413f00 reports interface 0x12 against the driver's 0xe.
        let driver = self.profile.smu_driver_interface();
        if interface != driver {
            use core::fmt::Write;
            let _ = writeln!(
                narf_console::Writer,
                "amdgpu: {} smu driver if version = {driver:#010x}, smu fw if version = {interface:#010x}, smu fw version = {firmware:#010x}", self.profile.asic
            );
        }
        Ok(Versions {
            firmware,
            interface,
        })
    }
    async fn verify(&mut self) -> Result<Versions, Error> {
        if self.state != State::Prepared {
            return Err(Error::Busy);
        }
        self.state = State::Querying;
        let result = self.verify_inner().await;
        self.state = if result.is_ok() {
            State::Ready
        } else {
            State::Failed
        };
        self.versions = result.ok();
        result
    }
    async fn upload(&mut self, bytes: &[u8], pool: &crate::amdgpu_vram::Pool) -> Result<(), Error> {
        if self.state != State::Ready {
            return Err(Error::Busy);
        }
        if ![crate::amdgpu_power_navi22::SMC_BYTES, 1700, 1888].contains(&bytes.len()) {
            return Err(Error::Invalid);
        }
        let mut memory = pool
            .reserve(bytes.len() as u64)
            .map_err(|_| Error::Allocation)?;
        self.state = State::UploadingPowerTable;
        let result = async {
            let scpm = self.access(|io| io.stage_power(&memory, bytes))??;
            // linux-lit: 0=SCPM_DISABLE
            if scpm != 0 {
                use core::fmt::Write;
                let _ = writeln!(
                    narf_console::Writer,
                    "amdgpu: navi22 SCPM enabled (status {scpm:#x}): PSP owns the PPTable"
                );
            }
            self.scpm = scpm != 0;
            let address = memory.address();
            memory.publish();
            self.power_memory = Some(memory);
            // smu_set_driver_table_location runs regardless of SCPM.
            self.command(SET_DRIVER_HIGH, (address >> 32) as u32)
                .await?;
            self.command(SET_DRIVER_LOW, address as u32).await?;
            // smu_smc_hw_setup: with SCPM, "PSP is responsible for the
            // PPTable transferring"; otherwise TABLE_PPTABLE == 0 (the upper
            // 16-bit table argument also zero).
            if !self.scpm {
                self.command(TRANSFER_TABLE, 0).await?; // linux-lit: 0=TABLE_PPTABLE
            }
            Ok(())
        }
        .await;
        self.state = if result.is_ok() {
            State::PowerTableReady
        } else {
            State::Failed
        };
        result
    }
    async fn configure_power(&mut self) -> Result<PowerStatus, Error> {
        if self.state != State::PowerTableReady {
            return Err(Error::Busy);
        }
        let policy = self.power_policy.ok_or(Error::Invalid)?;
        self.state = State::ConfiguringPower;
        let result = async {
            // Linux's init mask (`smu_smc_hw_setup`): the boot mask plus the
            // board-supported display DPM bits, so UCLK/FCLK/SOCCLK/DCEFCLK
            // DPM is live from cold boot instead of waiting for the first
            // modeset (`sienna_cichlid_get_allowed_feature_mask`), with
            // BACO, link DPM, ACDC and the opted-in deep sleep, hub power
            // gating and GFXOFF (`BootPolicy::with_init`). The display
            // owner keeps its later authority over clock floors.
            let allowed = policy.cold_boot_allowed();
            self.command(RUN_DC_BTC, 0).await?;
            // smu_feature_set_allowed_mask is skipped under SCPM ("not
            // needed and permitted"); the enabled set is still validated.
            if !self.scpm {
                self.command(ALLOWED_HIGH, (allowed >> 32) as u32).await?;
                self.command(ALLOWED_LOW, allowed as u32).await?;
            }
            // smu_update_pcie_parameters, before the features are enabled;
            // the first failure fails hw_init.
            for argument in self.pcie_overrides.into_iter().flatten() {
                self.command(OVERRIDE_PCIE_PARAMETERS, argument).await?;
            }
            self.command(ENABLE_FEATURES, 0).await?;
            let low = self.command(RUNNING_LOW, 0).await?;
            let high = self.command(RUNNING_HIGH, 0).await?;
            let enabled = u64::from(low) | (u64::from(high) << 32);
            if !policy.validate_cold_boot(enabled) {
                return Err(Error::Features { allowed, enabled });
            }
            {
                use core::fmt::Write;
                let _ = writeln!(
                    narf_console::Writer,
                    "amdgpu: navi22 smu features enabled={enabled:#018x} allowed={allowed:#018x}"
                );
            }
            // PPCLK_GFXCLK == 0 in the upper 16 bits. Read only: leave the
            // board's frequency/voltage limits intact and use automatic DPM.
            let min = self.command(MIN_DPM_FREQ, 0).await?; // linux-lit: 0=PPCLK_GFXCLK
            let max = self.command(MAX_DPM_FREQ, 0).await?; // linux-lit: 0=PPCLK_GFXCLK
            if min == 0 || min > max || max > u32::from(u16::MAX) {
                return Err(Error::Invalid);
            }
            // Linux-AUTO soft ranges (`smu_v11_0_set_soft_freq_limited_range`,
            // as `smu_late_init` replays them at probe): soft-max 0xffff
            // then soft-min 0, so PMFW runs the full DPM-table range from
            // cold boot instead of its power-on defaults. Only clocks whose
            // DPM feature actually runs get a range, as Linux skips disabled
            // clocks. The display owner re-programs floors later; this only
            // sets the boot-time automatic range.
            for (clk, runs) in [
                (0u32, true), // PPCLK_GFXCLK, in BOOT_REQUIRED
                (
                    1,
                    enabled & crate::amdgpu_navi22_power_policy::SMU_DPM_SOCCLK != 0,
                ), // PPCLK_SOCCLK
                (
                    2,
                    enabled & crate::amdgpu_navi22_power_policy::SMU_DPM_UCLK != 0,
                ), // PPCLK_UCLK
            ] {
                if runs {
                    self.command(SET_SOFT_MAX_BY_FREQ, clk << 16 | 0xffff)
                        .await?;
                    self.command(SET_SOFT_MIN_BY_FREQ, clk << 16).await?;
                }
            }
            Ok(PowerStatus {
                allowed,
                enabled,
                gfx_min_mhz: min as u16,
                gfx_max_mhz: max as u16,
            })
        }
        .await;
        self.state = if result.is_ok() {
            State::PowerReady
        } else {
            State::Failed
        };
        self.protection = result.ok().map(|status| status.enabled & PROTECTION);
        self.boot_features = result.map_or(0, |status| status.enabled);
        result
    }
    /// `sienna_cichlid_check_bxco_support`, run with the power-table
    /// check: the board's BACO circuitry cap and the RCC_BIF_STRAP0
    /// PX_CAPABLE strap, except on the SKUs Linux excludes. An unreadable
    /// strap counts as not capable.
    fn check_bxco_support(&mut self, platform_caps: u32, revision: u8) {
        self.baco_platform = platform_caps & PLATFORM_CAP_BACO != 0
            && matches!(
                self.access(|io| io.bif_strap0()),
                Ok(Ok(strap)) if strap & STRAP_PX_CAPABLE != 0
            )
            && !baco_sku_excluded(self.device, revision);
    }
    /// `smu_v11_0_get_bamaco_support`: nothing without `platform_support`
    /// (sienna_cichlid has no MACO); already in BACO, supported;
    /// FEATURE_BACO supported at hw_init but no longer running, not
    /// supported.
    async fn bamaco_support(&mut self) -> Result<u8, Error> {
        if !self.baco_platform {
            return Ok(0);
        }
        if self.baco == BacoState::Enter {
            return Ok(BACO_SUPPORT);
        }
        if self.boot_features & FEATURE_BACO != 0 {
            let resume = self.begin_runtime().await?;
            let result = self.running().await;
            self.end_runtime(resume, &result);
            if result? & FEATURE_BACO == 0 {
                return Ok(0);
            }
        }
        Ok(BACO_SUPPORT)
    }
    /// `smu_smc_hw_cleanup` when runtime PM suspends through BACO:
    /// `smu_v11_0_disable_thermal_alert` (with a thermal controller,
    /// `smu_v11_0_set_irq_state(DISABLE)` masks THM L2H/H2L, clears
    /// THM_THERMAL_INT_ENA and masks the MP1 software interrupt), then
    /// `smu_disable_dpms` with `use_baco`: sienna_cichlid (MP1 11.0.7)
    /// leaves the features to PMFW's BACO entry; navy_flounder and the
    /// other MP1 11.0.x parts disable every feature but BACO while it runs
    /// (`smu_cmn_disable_all_features_with_exception`), else every feature
    /// (`smu_system_features_control(false)`, not permitted under SCPM).
    async fn suspend_for_baco(&mut self) -> Result<(), Error> {
        let limits = self.limits.ok_or(Error::Invalid)?;
        let resume = self.begin_runtime().await?;
        let result = async {
            if limits.thermal_controller != 0 {
                self.access(|io| {
                    let ctrl = io.thm(THM_INT_CTRL)?;
                    if ctrl == u32::MAX {
                        return Err(Error::DeviceGone);
                    }
                    io.set_thm(THM_INT_CTRL, ctrl | INT_CTRL_INTH_MASK | INT_CTRL_INTL_MASK)?;
                    io.set_thm(THM_INT_ENA, 0)?;
                    let ctrl = io.read(MP1_SW_INT_CTRL);
                    io.write(MP1_SW_INT_CTRL, ctrl | SW_INT_CTRL_MASK);
                    Ok(())
                })??;
            }
            if self.profile.psp_version == (11, 0, 7) {
                return Ok(());
            }
            if self.running().await? & FEATURE_BACO != 0 {
                let mask = !FEATURE_BACO;
                self.command(DISABLE_FEATURES_LOW, mask as u32).await?;
                self.command(DISABLE_FEATURES_HIGH, (mask >> 32) as u32)
                    .await?;
            } else if !self.scpm {
                self.command(DISABLE_ALL_FEATURES, 0).await?;
            }
            Ok(())
        }
        .await;
        self.end_runtime(resume, &result);
        result
    }
    /// One BACO message from a powered owner (entry) or a BACO owner
    /// (exit). A clean rejection restores the previous state; anything else
    /// is terminal, and cancellation leaves `BacoTransition`.
    async fn baco_message(
        &mut self,
        message: u32,
        parameter: u32,
        enter: bool,
    ) -> Result<(), Error> {
        self.check_runtime_mailbox().await?;
        let resume = self.state;
        let allowed = if enter {
            matches!(resume, State::PowerReady | State::DisplayPowerReady)
        } else {
            resume == State::Baco
        };
        if !allowed {
            return Err(Error::Busy);
        }
        self.state = State::BacoTransition;
        let result = self.command(message, parameter).await.map(|_| ());
        self.state = match (&result, enter) {
            (Ok(()), true) => State::Baco,
            (Ok(()), false) => State::BacoExited,
            (Err(Error::Rejected(_)), _) => resume,
            (Err(_), _) => State::Failed,
        };
        result
    }
    /// `smu_v11_0_baco_set_state`: EnterBaco(D3HOT_BACO_SEQUENCE) on MP1
    /// 11.0.11, or ExitBaco then the BIOS scratch 6/7 clear for the coming
    /// ASIC re-init; nothing when already in that state.
    async fn baco_set_state(&mut self, state: BacoState) -> Result<(), Error> {
        if self.baco == state {
            self.access(|_| ())?;
            return Ok(());
        }
        match state {
            // linux-lit: 0=D3HOT_BACO_SEQUENCE (smu_v11_0.c; no MACO, so never BAMACO)
            BacoState::Enter => self.baco_message(ENTER_BACO, 0, true).await?,
            BacoState::Exit => {
                let base = self.scratch_base.ok_or(Error::Invalid)?;
                self.baco_message(EXIT_BACO, 0, false).await?;
                self.access(|io| io.clear_bios_scratch(base))??;
            }
        }
        self.baco = state;
        Ok(())
    }
    /// `sienna_cichlid_baco_enter`: with the audio function enabled during
    /// runtime PM (`armd3`), ArmD3(BACO_SEQ_BACO) and PMFW enters BACO on
    /// the functions' D3; otherwise `smu_v11_0_baco_enter` (EnterBaco, then
    /// 10 ms).
    async fn baco_enter(&mut self, armd3: bool) -> Result<(), Error> {
        if armd3 {
            return self.baco_message(ARM_D3, BACO_SEQ_BACO, true).await;
        }
        self.baco_set_state(BacoState::Enter).await?;
        self.sleep_ms(10).await;
        Ok(())
    }
    /// msleep/usleep_range of the BACO sequences; register models yield.
    async fn sleep_ms(&mut self, ms: u64) {
        #[cfg(feature = "kernel-test")]
        if self.io.wait_poll_limit().is_some() {
            narf_scheduler::yield_now().await;
            return;
        }
        narf_time::SleepUntil::new(narf_time::Deadline::after_ms(ms).as_instant()).await;
    }
    /// `sienna_cichlid_baco_exit`: with `armd3`, 10 ms for PMFW's D-state
    /// handling, then ArmD3(BACO_SEQ_ULPS); otherwise
    /// `smu_v11_0_baco_exit` (ExitBaco and the scratch clear, then
    /// `smu_v11_0_poll_baco_exit`).
    async fn baco_exit(&mut self, armd3: bool) -> Result<(), Error> {
        if armd3 {
            self.sleep_ms(10).await;
            return self.baco_message(ARM_D3, BACO_SEQ_ULPS, false).await;
        }
        self.baco_set_state(BacoState::Exit).await?;
        // PMFW finished the exit once THM_BACO_CNTL bit 8 clears; Linux
        // proceeds after 100 polls either way.
        for _ in 0..BACO_EXIT_POLLS {
            self.sleep_ms(1).await;
            if self.access(|io| io.thm(THM_BACO_CNTL))?? & BACO_EXIT_BUSY == 0 {
                break;
            }
        }
        Ok(())
    }
    /// Linux's pre-poll (`smu_msg_v1_send_msg`): a command that timed out
    /// still owns the mailbox, so the next runtime command first waits up
    /// to the message timeout for its late reply. A completed reply (OK or
    /// a PMFW rejection) releases the mailbox and the caller proceeds, a
    /// transfer buffer included: the late reply has landed before anyone
    /// rewrites it. A mailbox still busy after the wait refuses the new
    /// command without sending it (Linux's `-ETIME`; here
    /// `TelemetryPending`), and the next command polls again. An
    /// unknown reply is Linux's `SMU_FW_HANG` (`-EREMOTEIO`): terminal.
    async fn check_runtime_mailbox(&mut self) -> Result<(), Error> {
        if let Some(error) = self.runtime_error {
            return Err(error);
        }
        let State::AwaitingReply {
            display_power_ready,
        } = self.state
        else {
            return Ok(());
        };
        let deadline = narf_time::Deadline::after_ms(MESSAGE_TIMEOUT_MS);
        #[cfg(feature = "kernel-test")]
        let mut polls = self.io.wait_poll_limit();
        loop {
            match self
                .access(|io| io.read(RESPONSE))
                .and_then(mailbox_complete)
            {
                reply @ (Ok(true) | Err(Error::Rejected(_))) => {
                    use core::fmt::Write;
                    let _ = writeln!(
                        narf_console::Writer,
                        "amdgpu: SMU11 late runtime reply {reply:?}, mailbox available"
                    );
                    self.state = if display_power_ready {
                        State::DisplayPowerReady
                    } else {
                        State::PowerReady
                    };
                    return Ok(());
                }
                Ok(false) => {}
                Err(error) => {
                    self.runtime_error = Some(error);
                    self.state = State::Failed;
                    return Err(error);
                }
            }
            #[cfg(feature = "kernel-test")]
            if let Some(left) = &mut polls {
                if *left == 0 {
                    return Err(Error::TelemetryPending);
                }
                *left -= 1;
                narf_scheduler::yield_now().await;
                continue;
            }
            if deadline.expired() {
                return Err(Error::TelemetryPending);
            }
            narf_time::SleepUntil::new(narf_time::Deadline::after_ms(1).as_instant()).await;
        }
    }
    async fn begin_runtime(&mut self) -> Result<State, Error> {
        self.check_runtime_mailbox().await?;
        let resume = self.state;
        if !matches!(resume, State::PowerReady | State::DisplayPowerReady) {
            return Err(Error::Busy);
        }
        self.state = State::Runtime;
        Ok(resume)
    }
    /// As in Linux, a clean PMFW rejection leaves the mailbox idle and a
    /// timeout leaves the command pending in it ([`check_runtime_mailbox`]
    /// waits for its reply before the next command); neither retires the
    /// owner. Any other failure (an unknown reply, a removed device, a
    /// revoked capability) is terminal.
    ///
    /// [`check_runtime_mailbox`]: Self::check_runtime_mailbox
    fn end_runtime<T>(&mut self, resume: State, result: &Result<T, Error>) {
        self.state = match result {
            Ok(_) | Err(Error::Rejected(_)) => resume,
            Err(Error::Timeout) => State::AwaitingReply {
                display_power_ready: resume == State::DisplayPowerReady,
            },
            Err(error) => {
                self.runtime_error = Some(*error);
                State::Failed
            }
        };
    }
    fn protected(&self, enabled: u64) -> bool {
        self.protection
            .is_some_and(|protection| enabled & protection == protection)
    }
    async fn running(&mut self) -> Result<u64, Error> {
        let low = u64::from(self.command(RUNNING_LOW, 0).await?);
        Ok(low | u64::from(self.command(RUNNING_HIGH, 0).await?) << 32)
    }
    /// smu_v11_0_get_dpm_ultimate_freq: fixed boot MCLK when UCLK DPM
    /// is disabled, otherwise the PMFW UCLK range (PPCLK_UCLK == 2).
    async fn memory_range(&mut self, boot_khz: u64) -> Result<(u64, u64), Error> {
        let resume = self.begin_runtime().await?;
        let result = async {
            let enabled = self.running().await?;
            if enabled & crate::amdgpu_navi22_power_policy::SMU_DPM_UCLK == 0 {
                return if boot_khz == 0 {
                    Err(Error::Invalid)
                } else {
                    Ok((boot_khz, boot_khz))
                };
            }
            let min = self.command(MIN_DPM_FREQ, 2 << 16).await?;
            let max = self.command(MAX_DPM_FREQ, 2 << 16).await?;
            if min == 0 || min > max || max > u32::from(u16::MAX) {
                return Err(Error::Invalid);
            }
            Ok((u64::from(min) * 1000, u64::from(max) * 1000))
        }
        .await;
        if result == Err(Error::Invalid) {
            // An absent boot clock or malformed read-only range is unknown
            // metadata. The acknowledged mailbox remains reusable.
            self.state = resume;
        } else {
            self.end_runtime(resume, &result);
        }
        result
    }
    async fn pstate_max(&mut self, clock: u32, fallback: Option<u32>) -> Result<u32, Error> {
        if let Some(mhz) = fallback {
            return crate::amdgpu_info_stats::dpm_mhz(mhz).ok_or(Error::Invalid);
        }
        let raw = self.command(DPM_FREQ_BY_INDEX, clock << 16 | 0xff).await?;
        let last = crate::amdgpu_info_stats::last_dpm_index(raw).ok_or(Error::Invalid)?;
        let raw = self.command(DPM_FREQ_BY_INDEX, clock << 16 | last).await?;
        crate::amdgpu_info_stats::dpm_mhz(raw).ok_or(Error::Invalid)
    }
    /// Linux's UMD profiling clocks and the actual last GFX/UCLK DPM levels.
    /// Disabled clock DPM uses firmware_info boot values, as set_default_dpm_table.
    async fn read_pstates(
        &mut self,
        boot_gfx: Option<u32>,
        boot_memory: Option<u32>,
    ) -> Result<crate::amdgpu_info_stats::Pstates, Error> {
        if let Some(pstates) = self.pstates {
            return Ok(pstates);
        }
        let resume = self.begin_runtime().await?;
        let result = async {
            let enabled = self.running().await?;
            let gfx_fallback = if enabled & (1 << 1) == 0 {
                // FEATURE_DPM_GFXCLK_BIT
                Some(boot_gfx.ok_or(Error::Invalid)?)
            } else {
                None
            };
            let memory_fallback = if enabled & (1 << 3) == 0 {
                // FEATURE_DPM_UCLK_BIT
                Some(boot_memory.ok_or(Error::Invalid)?)
            } else {
                None
            };
            let live = gfx_fallback.is_none() && memory_fallback.is_none();
            let gfx_peak = self.pstate_max(0, gfx_fallback).await?;
            let memory_peak = self.pstate_max(2, memory_fallback).await?;
            // sienna_cichlid_populate_umd_state_clk; *_UMD_PSTATE_PROFILING_*
            // in sienna_cichlid_ppt.h, in MHz, not instantaneous clocks.
            let [gfx_standard, memory_standard, _] = self.umd_standard()?;
            Ok((
                crate::amdgpu_info_stats::Pstates {
                    gfx_standard,
                    memory_standard,
                    gfx_peak,
                    memory_peak,
                },
                live,
            ))
        }
        .await;
        if matches!(result, Err(Error::Invalid | Error::Unsupported)) {
            // A malformed read-only table is not an unfinished mailbox command.
            self.state = resume;
        } else {
            self.end_runtime(resume, &result);
        }
        // As in the SMU14 owner: Linux fills `pstate_table` once from
        // the live DPM tables, so a boot-clock-fallback table (DPM
        // feature still off) is served for this read but not cached
        // fill-once; a soft-range pin does not invalidate a live table.
        self.pstates = match result {
            Ok((pstates, true)) => Some(pstates),
            _ => None,
        };
        result.map(|(pstates, _)| pstates)
    }
    /// A sensor query that timed out leaves its command in the mailbox, as
    /// every runtime command does ([`end_runtime`](Self::end_runtime)); the
    /// reader sees `TelemetryPending`.
    fn end_sensor<T>(&mut self, resume: State, result: Result<T, Error>) -> Result<T, Error> {
        self.end_runtime(resume, &result);
        match result {
            Err(Error::Timeout) => Err(Error::TelemetryPending),
            result => result,
        }
    }
    /// Linux `smu_cmn_get_metrics_table`: SMU -> DRAM of TABLE_SMU_METRICS
    /// into the retained driver table, unless the last transfer is within
    /// the cache window. Every hwmon, sysfs, `AMDGPU_INFO_SENSOR` and
    /// debugfs read of a metrics field comes through here, so a burst of
    /// attribute reads costs one PPSMC message and an idle system none.
    async fn metrics(&mut self) -> Result<Metrics, Error> {
        let layout =
            Layout::for_profile(self.profile, self.versions.ok_or(Error::Invalid)?.firmware);
        // The transfer buffer is the board table's until that is parsed.
        if self.limits.is_none() {
            return Err(Error::Invalid);
        }
        // A cached table is admitted like a transfer: a failed, busy or
        // powered-down owner answers with its error, not with old data.
        let resume = self.begin_runtime().await?;
        if let Some((at, bytes)) = &self.metrics {
            if self.io.now_ns().saturating_sub(*at) <= METRICS_CACHE_NS {
                self.state = resume;
                return Ok(Metrics::decode(bytes, layout));
            }
        }
        let result = async {
            // Zeroed staging: an acknowledged but unwritten table reads as
            // zeros, never as the board table that shared this buffer.
            self.access_table(|io, memory| io.write_table(memory, &[0; METRICS_BYTES]))?;
            self.command(TRANSFER_TO_DRIVER, METRICS_TABLE).await?;
            let mut bytes = [0; METRICS_BYTES];
            self.access_table(|io, memory| io.read_table(memory, &mut bytes))?;
            Ok(bytes)
        }
        .await;
        let bytes = self.end_sensor(resume, result)?;
        self.metrics = Some((self.io.now_ns(), bytes));
        Ok(Metrics::decode(&bytes, layout))
    }
    /// `sienna_cichlid_get_power_limit`: PPT0 for the AC source
    /// (`smu_v11_0_get_current_power_limit`, POWER_SOURCE_AC = 0) while
    /// FEATURE_PPT runs, else the board table's AC limit. Linux asks PMFW on
    /// every `power1_cap` read for MP1 11.0.7/11/12/13 (`smu_get_power_limit`).
    async fn power_limit(&mut self) -> Result<u32, Error> {
        let table = u32::from(self.limits.ok_or(Error::Invalid)?.ppt_table_w);
        let resume = self.begin_runtime().await?;
        let result = async {
            if self.running().await? & telemetry::FEATURE_PPT == 0 {
                return Ok(table);
            }
            match self.command(GET_PPT_LIMIT, 0).await {
                Ok(watts) => Ok(watts),
                Err(Error::Rejected(_)) => Ok(table),
                Err(error) => Err(error),
            }
        }
        .await;
        self.end_sensor(resume, result)
    }
    /// Linux `smu_v11_0_set_ppt_limit`: PPT0 `SetPptLimit` in watts, which
    /// needs the PPT feature (`FEATURE_PPT_BIT`) running. The caller
    /// validates the watts against the board's powerplay range first.
    async fn set_ppt_limit(&mut self, watts: u32) -> Result<(), Error> {
        if watts == 0 || watts > 0xffff {
            return Err(Error::Invalid);
        }
        let resume = self.begin_runtime().await?;
        let result = async {
            if self.running().await? & telemetry::FEATURE_PPT == 0 {
                return Err(Error::Unsupported);
            }
            self.command(SET_PPT_LIMIT, watts).await.map(|_| ())
        }
        .await;
        self.end_runtime(resume, &result);
        result
    }
    /// Linux `smu_v11_0_get_dpm_ultimate_freq`'s enumeration, via
    /// `PPSMC_MSG_GetDpmFreqByIndex`: index 0xff returns the count, then
    /// each index returns that level in MHz. The DPM level table behind a
    /// `pp_dpm_*` file.
    async fn dpm_levels(&mut self, clock: u32) -> Result<Vec<u32>, Error> {
        let resume = self.begin_runtime().await?;
        let result = async {
            let raw = self.command(DPM_FREQ_BY_INDEX, clock << 16 | 0xff).await?;
            let count = crate::amdgpu_info_stats::last_dpm_index(raw).ok_or(Error::Invalid)?;
            let mut levels = Vec::with_capacity(count as usize + 1);
            for index in 0..=count {
                let raw = self.command(DPM_FREQ_BY_INDEX, clock << 16 | index).await?;
                levels.push(crate::amdgpu_info_stats::dpm_mhz(raw).ok_or(Error::Invalid)?);
            }
            Ok(levels)
        }
        .await;
        if result == Err(Error::Invalid) {
            // A malformed read-only table is unknown metadata. The
            // acknowledged mailbox remains reusable.
            self.state = resume;
            result
        } else {
            self.end_sensor(resume, result)
        }
    }
    /// A register sensor: no PPSMC message, so the mailbox state is not
    /// involved. All-ones is a removed device.
    fn register<const N: usize>(
        &mut self,
        read: impl FnOnce(&mut I) -> Result<[u32; N], Error>,
    ) -> Result<[u32; N], Error> {
        if self.limits.is_none() {
            return Err(Error::Invalid);
        }
        if let Some(error) = self.runtime_error {
            return Err(error);
        }
        let values = self.access(read)??;
        if values.contains(&u32::MAX) {
            self.runtime_error = Some(Error::DeviceGone);
            self.state = State::Failed;
            return Err(Error::DeviceGone);
        }
        Ok(values)
    }
    /// One sensor read with the traffic of Linux's getter for it
    /// (`sienna_cichlid_read_sensor`, `smu_v11_0_get_fan_speed_pwm`,
    /// `smu_v11_0_get_gfx_vdd`, `sienna_cichlid_get_power_limit`).
    async fn read_sensor(&mut self, sensor: Sensor) -> Result<Value, Error> {
        match sensor {
            Sensor::Metrics => self.metrics().await.map(Value::Metrics),
            Sensor::FanPwm => self
                .register(|io| Ok([io.thm(CG_FDO_CTRL1)?, io.thm(CG_THERMAL_STATUS)?]))
                .map(|[fdo, status]| Value::FanPwm(telemetry::fan_pwm(fdo, status))),
            Sensor::Vddgfx => self
                .register(|io| Ok([io.smuio(SVI0_TEL_PLANE0)?]))
                .map(|[vid]| Value::Vddgfx(telemetry::vddgfx_mv(vid))),
            Sensor::PowerLimit => self.power_limit().await.map(Value::PowerLimit),
        }
    }
    /// `smu_v11_0_enable_thermal_alert`: when the board has a thermal
    /// controller, `smu_v11_0_set_irq_state(ENABLE)` programs the THM
    /// L2H/H2L window and unmasks the MP1 SMU-to-driver software interrupt;
    /// then `smu_v11_0_process_pending_interrupt` re-arms AC/DC delivery.
    async fn enable_thermal_alert(&mut self) -> Result<Alert, Error> {
        let limits = self.limits.ok_or(Error::Invalid)?;
        let resume = self.begin_runtime().await?;
        let result = async {
            let mut alert = Alert {
                armed: false,
                window: limits.alert_window(),
                acdc_rearmed: false,
            };
            if limits.thermal_controller != 0 {
                let (low, high) = alert.window;
                self.access(|io| {
                    let ctrl = io.thm(THM_INT_CTRL)?;
                    if ctrl == u32::MAX {
                        return Err(Error::DeviceGone);
                    }
                    let ctrl = (ctrl
                        & !(INT_CTRL_INTH
                            | INT_CTRL_INTL
                            | INT_CTRL_INTH_MASK
                            | INT_CTRL_INTL_MASK
                            | INT_CTRL_TRIGGER_MASK
                            | INT_CTRL_MAX_IH_CREDIT))
                        | 5 << 29 // linux-lit: 29=THM_THERMAL_INT_CTRL__MAX_IH_CREDIT__SHIFT
                        | INT_CTRL_IH_HW_ENA
                        | u32::from(high)
                        // linux-lit: 8=THM_THERMAL_INT_CTRL__DIG_THERM_INTL__SHIFT
                        | u32::from(low) << 8;
                    io.set_thm(THM_INT_CTRL, ctrl)?;
                    io.set_thm(THM_INT_ENA, INT_ENA_CLEAR)?;
                    let sw = io.read(MP1_SW_INT);
                    io.write(
                        MP1_SW_INT,
                        // linux-lit: 0xff=MP1_SMN_IH_SW_INT__ID_MASK
                        (sw & !(0xff | SW_INT_VALID)) | SW_INT_ID_TO_DRIVER,
                    );
                    let ctrl = io.read(MP1_SW_INT_CTRL);
                    io.write(MP1_SW_INT_CTRL, ctrl & !SW_INT_CTRL_MASK);
                    Ok(())
                })??;
                alert.armed = true;
            }
            if limits.dc_by_gpio && self.running().await? & telemetry::FEATURE_ACDC != 0 {
                self.command(REENABLE_ACDC_INTERRUPT, 0).await?;
                alert.acdc_rearmed = true;
            }
            Ok(alert)
        }
        .await;
        self.end_runtime(resume, &result);
        result
    }
    /// `smu_v11_0_ack_ac_dc_interrupt` (AC/DC context of the SMU interrupt).
    async fn reenable_acdc(&mut self) -> Result<(), Error> {
        let resume = self.begin_runtime().await?;
        let result = self.command(REENABLE_ACDC_INTERRUPT, 0).await.map(|_| ());
        self.end_runtime(resume, &result);
        result
    }
    /// `smu_cmn_feature_update_enable_state`: Enable/DisableSmuFeatures
    /// Low then High with `mask`. An enable first re-sends the allowed mask
    /// cold boot sent (boot + display DPM bits) with them added, so it never
    /// drops the cold-boot DPM enablement (as the display transition does).
    /// PMFW runs only the allowed features the board's `FeaturesToRun`
    /// lists, as with Linux's init mask, so an enable asks for those
    /// (`Unsupported` if none). The running set is read back: the change
    /// must have taken effect and every boot protection feature must still
    /// run.
    async fn update_features(&mut self, mask: u64, enable: bool) -> Result<u64, Error> {
        if mask == 0 || mask & !GATING_FEATURES != 0 {
            return Err(Error::Invalid);
        }
        let policy = self.power_policy.ok_or(Error::Invalid)?;
        let mask = if enable {
            mask & policy.board_features()
        } else {
            mask
        };
        if mask == 0 {
            return Err(Error::Unsupported);
        }
        let resume = self.begin_runtime().await?;
        let result = async {
            let base = if resume == State::DisplayPowerReady {
                policy.display_allowed().map_err(|_| Error::Unsupported)?
            } else {
                // The mask cold boot sent (boot + display DPM bits), so a
                // runtime re-send never drops the cold-boot DPM enablement.
                policy.cold_boot_allowed()
            };
            let allowed = base | self.gating_allowed | mask;
            if enable {
                // Under SCPM every feature is allowed and the mask messages
                // are not permitted (smu_init_driver_allowed_feature_mask).
                if !self.scpm {
                    self.command(ALLOWED_HIGH, (allowed >> 32) as u32).await?;
                    self.command(ALLOWED_LOW, allowed as u32).await?;
                }
                self.command(ENABLE_FEATURES_LOW, mask as u32).await?;
                // From here the Low half may run even if High fails
                // (smu_cmn_feature_update_enable_state returns between the
                // two): record it so the opt-in's removal switches it off.
                self.gating_allowed |= mask & 0xffff_ffff;
                self.command(ENABLE_FEATURES_HIGH, (mask >> 32) as u32)
                    .await?;
            } else {
                self.command(DISABLE_FEATURES_LOW, mask as u32).await?;
                self.command(DISABLE_FEATURES_HIGH, (mask >> 32) as u32)
                    .await?;
            }
            let running = self.running().await?;
            let changed = if enable {
                running & mask == mask
            } else {
                running & mask == 0
            };
            if !changed || !self.protected(running) {
                return Err(Error::Features {
                    allowed,
                    enabled: running,
                });
            }
            if enable {
                self.gating_allowed |= mask;
            }
            Ok(running)
        }
        .await;
        self.end_runtime(resume, &result);
        result
    }
    /// `smu_v11_0_set_performance_level` for sienna_cichlid
    /// (drivers/gpu/drm/amd/pm/swsmu/smu11/smu_v11_0.c:1781), through
    /// `smu_v11_0_set_soft_freq_limited_range` (smu_v11_0.c:1698: SoftMax
    /// then SoftMin, only for a clock whose DPM runs, 0xffff/0 as PMFW's
    /// automatic bounds). GFXCLK, UCLK and SOCCLK, in that order, take the
    /// level's bounds: `high` pins all three at the table maximum and `low`
    /// at the table minimum (`SMU_DPM_TABLE_MAX`/`MIN`, read with
    /// `GetMaxDpmFreq`/`GetMinDpmFreq`), the profiling levels pin the UMD
    /// clocks, and `auto` restores PMFW's full range. A soft range never
    /// lowers the display's DAL hard minimums, which PMFW enforces over any
    /// soft maximum. `manual` sends nothing; `perf_determinism` is refused.
    async fn set_level_clocks(
        &mut self,
        level: ForcedLevel,
        running: u64,
        standard: [u32; 3],
    ) -> Result<(), Error> {
        #[derive(Clone, Copy)]
        enum Bound {
            Auto,
            Min,
            Max,
            Fixed(u32),
        }
        use Bound::*;
        let bounds = match level {
            ForcedLevel::Auto => [Some(Auto); 3],
            ForcedLevel::Low => [Some(Min); 3],
            ForcedLevel::High => [Some(Max); 3],
            ForcedLevel::ProfileStandard => standard.map(|mhz| Some(Fixed(mhz))),
            ForcedLevel::ProfileMinSclk => [Some(Min), None, None],
            ForcedLevel::ProfileMinMclk => [None, Some(Min), None],
            ForcedLevel::ProfilePeak => [Some(Max); 3],
            ForcedLevel::Manual | ForcedLevel::ProfileExit => return Ok(()),
            ForcedLevel::PerfDeterminism => return Err(Error::Invalid),
        };
        for ((clock, feature), bound) in LEVEL_CLOCKS.into_iter().zip(bounds) {
            let Some(bound) = bound else { continue };
            if running & feature == 0 {
                continue;
            }
            let clk = clock << 16;
            let (min, max) = match bound {
                Auto => (0, 0xffff),
                Fixed(mhz) => (mhz, mhz),
                Min | Max => {
                    let min = self.command(MIN_DPM_FREQ, clk).await?;
                    let max = self.command(MAX_DPM_FREQ, clk).await?;
                    if min == 0 || min > max || max > u32::from(u16::MAX) {
                        return Err(Error::Invalid);
                    }
                    let pinned = if matches!(bound, Max) { max } else { min };
                    (pinned, pinned)
                }
            };
            self.command(SET_SOFT_MAX_BY_FREQ, clk | max).await?;
            self.command(SET_SOFT_MIN_BY_FREQ, clk | min).await?;
        }
        Ok(())
    }
    /// `sienna_cichlid_populate_umd_state_clk`: the profiling GFXCLK,
    /// MEMCLK and SOCCLK (`*_UMD_PSTATE_PROFILING_*`, sienna_cichlid_ppt.h).
    fn umd_standard(&self) -> Result<[u32; 3], Error> {
        match self.profile.psp_version {
            (11, 0, 7 | 11) => Ok([1825, 1000, 960]),
            (11, 0, 12) => Ok([1950, 676, 960]),
            (11, 0, 13) => Ok([2200, 1000, 960]),
            _ => Err(Error::Unsupported),
        }
    }
    /// `smu_cmn_feature_update_enable_state` for one mask: Low then High.
    async fn feature_set(&mut self, mask: u64, enable: bool) -> Result<(), Error> {
        let (low, high) = if enable {
            (ENABLE_FEATURES_LOW, ENABLE_FEATURES_HIGH)
        } else {
            (DISABLE_FEATURES_LOW, DISABLE_FEATURES_HIGH)
        };
        self.command(low, mask as u32).await?;
        self.command(high, (mask >> 32) as u32).await.map(|_| ())
    }
    /// `sienna_cichlid_gpo_control`, only while DPM_GFX_GPO runs.
    async fn gpo_control(&mut self, enable: bool, running: u64) -> Result<(), Error> {
        if running & DPM_GFX_GPO == 0 {
            return Ok(());
        }
        let firmware = self.versions.ok_or(Error::Invalid)?.firmware;
        let (message, argument) = match (firmware < GPO_DISALLOW_FIRMWARE, enable) {
            (true, true) => (SET_GPO_FEATURE_PMASK, GPO_PACE_DEM),
            (true, false) => (SET_GPO_FEATURE_PMASK, 0),
            (false, true) => (DISALLOW_GPO, 0),
            (false, false) => (DISALLOW_GPO, 1),
        };
        self.command(message, argument).await.map(|_| ())
    }
    /// The SMU half of `smu_enable_umd_pstate`. Entry: GPO off, then GFX
    /// ULV, then deep sleep (DS_GFXCLK, DS_UCLK, DS_FCLK, DS_SOCCLK,
    /// DS_LCLK); exit in reverse. Linux switches the bits its driver allowed
    /// (`smu_cmn_feature_is_supported`); NARF allows ULV and deep sleep only
    /// through the power-saving opt-in, so the bits running at entry are the
    /// ones switched off and back on. Like Linux, a PMFW refusal does not
    /// stop the sequence; a timeout or a lost device does, since no further
    /// message may follow an unanswered one.
    async fn umd_pstate(&mut self, enter: bool, running: u64) -> Result<(), Error> {
        fn tolerate(result: Result<(), Error>) -> Result<(), Error> {
            match result {
                Err(Error::Rejected(_)) => Ok(()),
                result => result,
            }
        }
        if enter {
            tolerate(self.gpo_control(false, running).await)?;
            for bit in core::iter::once(GFX_ULV).chain(DEEP_SLEEP) {
                if running & bit != 0 {
                    tolerate(self.feature_set(bit, false).await)?;
                    self.umd_features |= bit;
                }
            }
        } else {
            for bit in DEEP_SLEEP.into_iter().chain(core::iter::once(GFX_ULV)) {
                if self.umd_features & bit != 0 {
                    tolerate(self.feature_set(bit, true).await)?;
                    self.umd_features &= !bit;
                }
            }
            tolerate(self.gpo_control(true, running).await)?;
        }
        Ok(())
    }
    /// `amdgpu_dpm_force_performance_level` → `smu_force_performance_level`:
    /// an unchanged level is a no-op; `profile_exit` resolves to the saved
    /// level and is refused outside a profiling level; entering or leaving
    /// the profiling levels runs the UMD stable-pstate sequence, which is
    /// undone if the clocks are refused. Then, outside `manual`, the
    /// workload profile is re-sent if it changed
    /// (`smu_adjust_power_state_dynamic`, whose result Linux ignores).
    async fn force_performance_level(&mut self, requested: ForcedLevel) -> Result<(), Error> {
        let Some(step) =
            crate::amdgpu_dpm_level::transition(self.dpm_level, self.saved_level, requested)
                .map_err(|_| Error::Invalid)?
        else {
            return Ok(());
        };
        if matches!(
            step.target,
            ForcedLevel::PerfDeterminism | ForcedLevel::ProfileExit
        ) {
            return Err(Error::Invalid);
        }
        let standard = if step.target == ForcedLevel::ProfileStandard {
            self.umd_standard()?
        } else {
            [0; 3]
        };
        self.bump_ready()?;
        let resume = self.begin_runtime().await?;
        let result = async {
            let running = self.running().await?;
            match step.umd {
                Umd::Enter => self.umd_pstate(true, running).await?,
                Umd::Exit => self.umd_pstate(false, running).await?,
                Umd::Stay => {}
            }
            let set = self.set_level_clocks(step.target, running, standard).await;
            // "If new level failed, retain the umd state as before", while
            // the mailbox is still free to take the reverse sequence.
            if let Err(Error::Rejected(_)) = set {
                let _ = match step.umd {
                    Umd::Enter => self.umd_pstate(false, running).await,
                    Umd::Exit => self.umd_pstate(true, running).await,
                    Umd::Stay => Ok(()),
                };
            }
            set
        }
        .await;
        let mut mailbox = result;
        if result.is_ok() {
            self.dpm_level = step.target;
            self.saved_level = step.saved;
            if !crate::amdgpu_dpm_level::freezes_workload(step.target) {
                mailbox = self.bump_profiles(None).await;
            }
        }
        self.end_runtime(resume, &mailbox);
        result
    }
    /// `smu_handle_task(AMD_PP_TASK_COMPLETE_INIT)`: outside `manual`, send
    /// the boot workload profile (`BOOTUP_DEFAULT`, firmware mask 0x1).
    async fn complete_init(&mut self) -> Result<(), Error> {
        if crate::amdgpu_dpm_level::freezes_workload(self.dpm_level) {
            return Ok(());
        }
        self.bump_ready()?;
        let resume = self.begin_runtime().await?;
        let result = self.bump_profiles(None).await;
        self.end_runtime(resume, &result);
        result
    }
    /// The activity-monitor table and the driver table share the retained
    /// transfer buffer; it is the board table's until that is parsed.
    fn tables_ready(&self) -> Result<(), Error> {
        if self.limits.is_none() || self.power_memory.is_none() {
            return Err(Error::Invalid);
        }
        Ok(())
    }
    /// A bump re-applies the CUSTOM coefficients while the user's profile
    /// is CUSTOM, which needs the transfer buffer: check before the runtime
    /// state is entered, so a missing table is not a firmware failure.
    fn bump_ready(&self) -> Result<(), Error> {
        if self.profiles.user() == PowerProfile::Custom {
            self.tables_ready()?;
        }
        Ok(())
    }
    /// `smu_cmn_update_table(SMU_TABLE_ACTIVITY_MONITOR_COEFF, bit, .., false)`:
    /// TransferTableSmu2Dram into zeroed staging (an acknowledged but
    /// unwritten table reads as zeros), then the HDP-invalidated read.
    async fn read_activity_monitor(&mut self, workload_bit: u8) -> Result<ActivityMonitor, Error> {
        use crate::amdgpu_navi22_power_profile::transfer_argument;
        self.access_table(|io, memory| io.write_table(memory, &[0; ACTIVITY_MONITOR_BYTES]))?;
        self.command(TRANSFER_TO_DRIVER, transfer_argument(workload_bit))
            .await?;
        let mut bytes = [0; ACTIVITY_MONITOR_BYTES];
        self.access_table(|io, memory| io.read_table(memory, &mut bytes))?;
        Ok(ActivityMonitor(bytes))
    }
    /// `smu_cmn_update_table(.., true)`: HDP-flushed staging write, then
    /// TransferTableDram2Smu.
    async fn write_activity_monitor(
        &mut self,
        workload_bit: u8,
        table: &ActivityMonitor,
    ) -> Result<(), Error> {
        use crate::amdgpu_navi22_power_profile::transfer_argument;
        self.access_table(|io, memory| io.write_table(memory, &table.0))?;
        self.command(TRANSFER_TABLE, transfer_argument(workload_bit))
            .await
            .map(|_| ())
    }
    /// `sienna_cichlid_set_power_profile_mode` for the profile mask `mask`:
    /// with CUSTOM in it, record a new CUSTOM write's coefficients, merge
    /// every recorded clock into PMFW's CUSTOM activity-monitor table
    /// (`sienna_cichlid_set_power_profile_mode_coeff`); without it, forget
    /// them. Then `SetWorkloadMask` of the firmware bits. A failure clears
    /// the set flag of the clock this call recorded. `custom` was checked
    /// by [`custom_clock`].
    async fn apply_profile_mask(&mut self, mask: u32, custom: &[i64]) -> Result<(), Error> {
        use crate::amdgpu_navi22_power_profile::{CUSTOM_CLOCKS, CUSTOM_PARAMS};
        let backend =
            crate::amdgpu_workload_profile::backend_mask(mask, &SIENNA_CICHLID_WORKLOAD_MAP);
        let mut recorded = None;
        if mask & 1 << PowerProfile::Custom as u32 != 0 {
            let mut params = self
                .custom_profile
                .unwrap_or([[0; CUSTOM_PARAMS]; CUSTOM_CLOCKS]);
            if let Some(clock) = custom_clock(custom)? {
                params[clock][0] = 1;
                params[clock][1..].copy_from_slice(&custom[1..]);
                recorded = Some(clock);
            }
            self.custom_profile = Some(params);
            // linux-lit: 6=WORKLOAD_PPLIB_CUSTOM_BIT
            let custom_bit = 6;
            let coefficients = async {
                let mut table = self.read_activity_monitor(custom_bit).await?;
                table.apply(&params);
                self.write_activity_monitor(custom_bit, &table).await
            }
            .await;
            if let Err(error) = coefficients {
                self.forget_custom_clock(recorded);
                return Err(error);
            }
        } else if let Some(params) = &mut self.custom_profile {
            *params = [[0; CUSTOM_PARAMS]; CUSTOM_CLOCKS];
        }
        if let Err(error) = self.command(SET_WORKLOAD_MASK, backend).await {
            self.forget_custom_clock(recorded);
            return Err(error);
        }
        Ok(())
    }
    fn forget_custom_clock(&mut self, clock: Option<usize>) {
        if let (Some(clock), Some(params)) = (clock, &mut self.custom_profile) {
            params[clock][0] = 0;
        }
    }
    /// `smu_bump_power_profile_mode`: send the referenced profiles when they
    /// differ from the mask PMFW last accepted.
    async fn bump_profiles(&mut self, custom: Option<&[i64]>) -> Result<(), Error> {
        let Some(mask) = self.profiles.pending() else {
            return Ok(());
        };
        self.apply_profile_mask(mask, custom.unwrap_or(&[])).await?;
        self.profiles.applied(mask);
        Ok(())
    }
    /// `smu_switch_power_profile`: take or drop one reference on a driver
    /// profile (below CUSTOM) and re-send the mask if it changed; a failed
    /// send undoes the reference. Under `manual` the references and the
    /// mask stay as they are.
    async fn switch_power_profile(
        &mut self,
        profile: PowerProfile,
        enable: bool,
    ) -> Result<(), Error> {
        if profile as u8 >= PowerProfile::Custom as u8 {
            return Err(Error::Invalid);
        }
        if crate::amdgpu_dpm_level::freezes_workload(self.dpm_level) {
            return Ok(());
        }
        self.bump_ready()?;
        let resume = self.begin_runtime().await?;
        if enable {
            self.profiles.get(profile);
        } else {
            self.profiles.put(profile);
        }
        let result = self.bump_profiles(None).await;
        if let Err(error) = result {
            use core::fmt::Write;
            let _ = writeln!(
                narf_console::Writer,
                "amdgpu: SMU11 workload {profile:?} enable={enable} rollback {error:?}"
            );
            if enable {
                self.profiles.put(profile);
            } else {
                self.profiles.get(profile);
            }
        }
        self.end_runtime(resume, &result);
        result
    }
    /// `smu_set_power_profile_mode` (`pp_power_profile_mode` writes): swap
    /// the user's profile reference and re-send. CUSTOM always re-sends, so
    /// new coefficients reach PMFW. A failure restores the previous user
    /// profile (Linux drops the new reference but does not retake the old).
    async fn set_power_profile_mode(
        &mut self,
        profile: PowerProfile,
        params: &[i64],
    ) -> Result<(), Error> {
        let custom = profile == PowerProfile::Custom;
        if SIENNA_CICHLID_WORKLOAD_MAP[profile as usize].is_none()
            || (!custom && !params.is_empty())
        {
            return Err(Error::Invalid);
        }
        custom_clock(params)?;
        if custom {
            self.tables_ready()?;
        } else if profile == self.profiles.user() {
            return Ok(());
        }
        let resume = self.begin_runtime().await?;
        if custom {
            self.profiles.forget_applied();
        }
        let old = self.profiles.select_user(profile);
        let result = self.bump_profiles(custom.then_some(params)).await;
        if result.is_err() {
            self.profiles.restore_user(profile, old);
        }
        self.end_runtime(resume, &result);
        result
    }
    /// `sienna_cichlid_get_power_profile_mode`'s reads: the activity-monitor
    /// table of every listed profile, and the user's profile.
    async fn power_profiles(&mut self) -> Result<(Vec<ActivityMonitor>, PowerProfile), Error> {
        self.tables_ready()?;
        let resume = self.begin_runtime().await?;
        let result = async {
            let mut tables = Vec::new();
            for (_, bit) in crate::amdgpu_navi22_power_profile::listed_profiles() {
                tables.push(self.read_activity_monitor(bit).await?);
            }
            Ok(tables)
        }
        .await;
        self.end_runtime(resume, &result);
        result.map(|tables| (tables, self.profiles.user()))
    }
    /// `smu_v11_0_set_soft_freq_limited_range` for one `PPCLK_e` domain:
    /// SoftMax then SoftMin, the order `set_level_clocks` uses. A
    /// `pp_dpm_*` pin passes the same frequency for both bounds and also
    /// reaches FCLK, so the caller owns the display-floor consequences (see
    /// `amdgpu_pp_dpm`).
    async fn set_soft_range(
        &mut self,
        clock: u32,
        min_mhz: u32,
        max_mhz: u32,
    ) -> Result<(), Error> {
        // Refuse an empty or inverted range before any message is sent and
        // before entering the runtime state: a bad caller argument is not a
        // PMFW failure, and must not wedge the owner into Failed (as
        // `set_ppt_limit` validates its watts before `begin_runtime`).
        if min_mhz == 0 || min_mhz > max_mhz || max_mhz > u32::from(u16::MAX) {
            return Err(Error::Invalid);
        }
        let resume = self.begin_runtime().await?;
        let result = async {
            let clk = clock << 16;
            self.command(SET_SOFT_MAX_BY_FREQ, clk | max_mhz).await?;
            self.command(SET_SOFT_MIN_BY_FREQ, clk | min_mhz).await?;
            Ok(())
        }
        .await;
        self.end_runtime(resume, &result);
        result
    }
    /// The PMFW running feature mask (`smu_cmn_get_enabled_mask`).
    async fn running_features(&mut self) -> Result<u64, Error> {
        let resume = self.begin_runtime().await?;
        let result = self.running().await;
        self.end_runtime(resume, &result);
        result
    }
    /// `smu_v11_0_gfx_off_control`: AllowGfxOff / DisallowGfxOff, only when
    /// FEATURE_GFXOFF is allowed (`PP_GFXOFF_MASK`): in the hw_init mask,
    /// or enabled later through `update_features`.
    async fn gfx_off_control(&mut self, allow: bool) -> Result<(), Error> {
        let allowed = self.power_policy.map_or(0, |p| p.allowed()) | self.gating_allowed;
        if allowed & crate::amdgpu_navi22_power_policy::SMU_GFXOFF == 0 {
            return Err(Error::Invalid);
        }
        let resume = self.begin_runtime().await?;
        let message = if allow { ALLOW_GFXOFF } else { DISALLOW_GFXOFF };
        let result = self.command(message, 0).await.map(|_| ());
        self.end_runtime(resume, &result);
        result
    }
    /// `sienna_cichlid_dpm_set_vcn_enable(true)` for each unharvested
    /// instance (PowerUpVcn, `0x10000 * inst`) and
    /// `sienna_cichlid_dpm_set_jpeg_enable(true)` (PowerUpJpeg), sent only
    /// while MM_DPM_PG runs, as Linux does. False when it does not run and
    /// nothing was sent.
    async fn power_up_media(&mut self, instances: [bool; 2]) -> Result<bool, Error> {
        let resume = self.begin_runtime().await?;
        let result = async {
            if self.running().await? & MM_DPM_PG == 0 {
                return Ok(false);
            }
            for (inst, _) in instances.iter().enumerate().filter(|(_, &on)| on) {
                self.command(POWER_UP_VCN, 0x1_0000 * inst as u32).await?;
            }
            self.command(POWER_UP_JPEG, 0).await?;
            Ok(true)
        }
        .await;
        self.end_runtime(resume, &result);
        result
    }
    async fn set_vcn_power(&mut self, instances: [bool; 2], on: bool) -> Result<bool, Error> {
        let resume = self.begin_runtime().await?;
        let result = async {
            if self.running().await? & MM_DPM_PG == 0 {
                return Ok(false);
            }
            for (i, active) in instances.into_iter().enumerate() {
                if active {
                    self.command(
                        if on { POWER_UP_VCN } else { POWER_DOWN_VCN },
                        (i as u32) << 16,
                    )
                    .await?;
                }
            }
            Ok(true)
        }
        .await;
        self.end_runtime(resume, &result);
        result
    }
    /// `sienna_cichlid_dpm_set_jpeg_enable`: PowerUpJpeg or PowerDownJpeg
    /// (argument 0), sent only while MM_DPM_PG runs. False when it does not
    /// run and nothing was sent.
    async fn set_jpeg_power(&mut self, on: bool) -> Result<bool, Error> {
        let resume = self.begin_runtime().await?;
        let result = async {
            if self.running().await? & MM_DPM_PG == 0 {
                return Ok(false);
            }
            self.command(if on { POWER_UP_JPEG } else { POWER_DOWN_JPEG }, 0)
                .await?;
            Ok(true)
        }
        .await;
        self.end_runtime(resume, &result);
        result
    }
    async fn enable_display_power(&mut self) -> Result<(), Error> {
        self.check_runtime_mailbox().await?;
        if self.state == State::DisplayPowerReady {
            return self.access(|_| ());
        }
        if self.state != State::PowerReady {
            return Err(Error::Busy);
        }
        let policy = self.power_policy.ok_or(Error::Invalid)?;
        let allowed = policy.display_allowed().map_err(|_| Error::Unsupported)?;
        self.state = State::EnablingDisplayPower;
        let result = async {
            // The hw_init mask already holds every display DPM bit and
            // `EnableAllSmuFeatures` enabled them before DC existed, as in
            // Linux: DC sends no feature mask. Verify they still run.
            let low = self.command(RUNNING_LOW, 0).await?;
            let high = self.command(RUNNING_HIGH, 0).await?;
            let enabled = u64::from(low) | u64::from(high) << 32;
            if !policy.validate_display(enabled) {
                return Err(Error::Features { allowed, enabled });
            }
            Ok(())
        }
        .await;
        self.state = if result.is_ok() {
            State::DisplayPowerReady
        } else {
            State::Failed
        };
        result
    }
}
/// Result of arming the SMU11 alert sources.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Alert {
    /// THM/MP1 sources were programmed (board has a thermal controller).
    pub armed: bool,
    /// DIG_THERM_INTL / DIG_THERM_INTH, in °C.
    pub window: (u8, u8),
    /// `ReenableAcDcInterrupt` was sent (GPIO-signalled DC with ACDC running).
    pub acdc_rearmed: bool,
}
/// `MP1_SMN_IH_SW_INT_CTRL.INT_ACK` from the SMU-to-driver handler. Only this
/// register is touched; it is independent of the PPSMC mailbox, as in Linux's
/// `smu_v11_0_irq_process`.
#[derive(Clone, Copy, Debug)]
pub struct InterruptAck {
    regs: MmioRegion,
    at: u64,
    authority: Cap<BusDeviceCap, Write>,
}
impl InterruptAck {
    pub fn ack(&self) -> Result<(), Error> {
        let (regs, at) = (self.regs, self.at);
        self.authority
            .invoke(Op(|| {
                // SAFETY: MP1_SW_INT_CTRL, bounded at SMU construction.
                let value = unsafe { regs.read32(at) };
                if value == u32::MAX {
                    return Err(Error::DeviceGone);
                }
                // SAFETY: same register; read-modify-write sets only INT_ACK.
                unsafe { regs.write32(at, value | SW_INT_CTRL_ACK) };
                Ok(())
            }))
            .map_err(|_| Error::Revoked)?
    }
}
#[derive(Debug)]
pub struct Smu {
    profile: &'static crate::amdgpu_rdna2::Profile,
    engine: Engine<Mmio>,
}

/// The SMU11 mailbox, serialized by this lock alone.
///
/// Linux holds `smu->message_lock` across a mailbox transaction and the
/// metrics-table cache behind its own lock; the platform owner
/// (display/submit/modeset) is never involved. A sensor read takes only
/// this lock, so it can delay another SMU user for one transaction but
/// never submission or presentation. The SMU is installed here when a
/// boot completes (`ColdBoot::run`) and taken out again at recovery or
/// teardown, so an empty slot means "no live SMU", never a stale one.
static SMU: SharedMutex<Option<Smu>> = SharedMutex::new(None);

/// Acquire the SMU11 mailbox for one transaction. Never held across a
/// platform-owner acquisition: sensor reads take only this lock, and
/// boot/power/media paths take it under the platform owner, in that
/// order, so the two orders can never invert.
pub(crate) async fn lock() -> SharedMutexGuard<'static, Option<Smu>> {
    SMU.lock().await
}

/// Install the SMU of a completed boot. Called once per boot, from
/// `ColdBoot::run`, after the boot stages filled it.
pub(crate) async fn install(smu: Smu) {
    *SMU.lock().await = Some(smu);
}

/// Take the installed SMU out, dropping it: recovery and teardown.
/// A sensor read in flight finishes first; a later one finds no SMU.
pub(crate) async fn take() -> Option<Smu> {
    SMU.lock().await.take()
}

/// Take the installed SMU without waiting: teardown from a sync context.
/// `None` when a sensor read holds the lock; the caller reports `Busy`
/// and the teardown is retried.
pub(crate) fn try_take() -> Option<Smu> {
    SMU.try_lock().and_then(|mut slot| slot.take())
}
impl Smu {
    pub(crate) async fn memory_range(&mut self, boot_khz: u64) -> Result<(u64, u64), Error> {
        self.engine.memory_range(boot_khz).await
    }
    /// # Safety
    /// Every display pipe and stream on this physical GPU must be retired.
    /// The exclusive DCN owner must install memory/fabric/display floors before
    /// enabling another stream. Cancellation retains EnablingDisplayPower.
    pub(crate) async unsafe fn enable_display_power(&mut self) -> Result<(), Error> {
        self.engine.enable_display_power().await
    }
    /// # Safety
    /// Caller owns this physical GPU's MP1 mailbox and reset/power controls
    /// exclusively, with permanent mappings. PSP must have successfully loaded
    /// SMC for this cold boot, with no mailbox command outstanding. This is not
    /// an attach/resume or firmware-reload path. Exclude legacy SMU helpers.
    pub unsafe fn after_upload(
        gpu: &AmdGpu,
        authority: Cap<BusDeviceCap, Write>,
    ) -> Result<Self, Error> {
        mp1_bank(gpu)?;
        // SAFETY: forwarded exclusive post-upload GPU ownership contract.
        unsafe { Self::after_upload_rdna2(gpu, authority) }
    }
    /// Claim the common Sienna Cichlid SMU mailbox after profile-matched upload.
    /// # Safety
    /// Same exclusive physical GPU/MP1/reset contract as `after_upload`; this
    /// cold boot must have loaded this profile's PMFW and matching board table.
    pub unsafe fn after_upload_rdna2(
        gpu: &AmdGpu,
        authority: Cap<BusDeviceCap, Write>,
    ) -> Result<Self, Error> {
        let profile = crate::amdgpu_rdna2::for_pci_id(gpu.chip.vid, gpu.chip.did)
            .ok_or(Error::Unsupported)?;
        crate::amdgpu_psp_ring::bank(gpu, discovery::HW_ID_GC, &[profile.gc_version], 0, 0)
            .map_err(|_| Error::Unsupported)?;
        let base = crate::amdgpu_psp_ring::bank(
            gpu,
            discovery::HW_ID_MP1,
            &[profile.psp_version],
            0,
            RESPONSE,
        )
        .map_err(|_| Error::Unsupported)?;
        // The alert registers extend the same MP1 window past RESPONSE.
        crate::amdgpu_psp_ring::bank(
            gpu,
            discovery::HW_ID_MP1,
            &[profile.psp_version],
            0,
            MP1_SW_INT_CTRL,
        )
        .map_err(|_| Error::Invalid)?;
        let optional = |id, versions: &[(u8, u8, u8)], last| {
            crate::amdgpu_psp_ring::bank(gpu, id, versions, 0, last).ok()
        };
        let nbio_versions = [
            (2, 3, 0),
            (2, 3, 1),
            (2, 3, 2),
            (3, 3, 0),
            (3, 3, 1),
            (3, 3, 2),
            (3, 3, 3),
        ];
        Ok(Self {
            profile,
            engine: Engine {
                profile,
                io: Mmio {
                    regs: gpu.regs,
                    base,
                    hdp: optional(
                        discovery::HW_ID_HDP,
                        &[(5, 0, 0), (5, 0, 1), (5, 0, 2), (5, 0, 3), (5, 0, 4)],
                        0xd1, // linux-lit: 0xd1=mmHDP_READ_CACHE_INVALIDATE
                    ),
                    thm: runtime_bank(gpu, discovery::HW_ID_THM, THM_BACO_CNTL).ok(),
                    smuio: runtime_bank(gpu, discovery::HW_ID_SMUIO, SVI0_TEL_PLANE0).ok(),
                    pcie: optional(discovery::HW_ID_NBIF, &nbio_versions, PCIE_DATA2),
                    vram: gpu.fb_bar,
                    vram_size: gpu.vram.size,
                    // linux: n/a (MMIO_REG_HOLE_OFFSET + 4, end of the remapped flush register)
                    nbio: if gpu.regs.len >= 0x7f004 {
                        crate::amdgpu_psp_ring::bank(
                            gpu,
                            discovery::HW_ID_NBIF,
                            &[
                                (2, 3, 0),
                                (2, 3, 1),
                                (2, 3, 2),
                                (3, 3, 0),
                                (3, 3, 1),
                                (3, 3, 2),
                                (3, 3, 3),
                            ],
                            2,     // linux-lit: 2=mmREMAP_HDP_MEM_FLUSH_CNTL_BASE_IDX
                            0x12d, // linux-lit: 0x12d=mmREMAP_HDP_MEM_FLUSH_CNTL
                        )
                        .ok()
                    } else {
                        None
                    },
                },
                authority,
                state: State::Prepared,
                runtime_error: None,
                power_memory: None,
                power_policy: None,
                versions: None,
                limits: None,
                protection: None,
                scpm: false,
                gating_allowed: 0,
                metrics: None,
                pstates: None,
                profiles: crate::amdgpu_workload_profile::ProfileRefs::new(),
                custom_profile: None,
                dpm_level: ForcedLevel::Auto,
                saved_level: ForcedLevel::Auto,
                umd_features: 0,
                pcie_overrides: [None; 2],
                device: gpu.chip.did,
                baco_platform: false,
                scratch_base: None,
                boot_features: 0,
                baco: BacoState::Exit,
            },
        })
    }
    pub fn state(&self) -> State {
        self.engine.state
    }
    /// Send the prepared board table once after the version handshake. This
    /// does not enable DPM or run BTC. Nonzero/invalid PSP SCPM policy refuses
    /// the transfer before publishing an address or writing SMU commands.
    ///
    /// # Safety
    /// Caller owns this GPU's CPU-visible pool, HDP remap and VRAM index latch,
    /// with trained VRAM and completed PSP startup. The pool must use this
    /// GPU's GMC addresses and permanent mappings with all clients excluded.
    /// The table must come from this GPU's VBIOS, SMC image and PCI identity.
    /// Retain the SMU owner through failure/cancellation; do not reset or
    /// reuse its transfer buffer without independent hardware recovery.
    pub async unsafe fn upload_power_table(
        &mut self,
        table: &crate::amdgpu_power_navi22::Prepared,
        pool: &crate::amdgpu_vram::Pool,
    ) -> Result<(), Error> {
        if table.profile != self.profile {
            return Err(Error::Unsupported);
        }
        let policy = table.boot_policy().map_err(|_| Error::Unsupported)?;
        let info = table.info();
        self.engine.upload(table.bytes(), pool).await?;
        let limits = Limits::from_table(
            table.bytes(),
            info.software_shutdown_celsius,
            info.thermal_controller,
            info.platform_caps,
            info.od_power_min_percent,
        );
        // amdgpu_device_get_pcie_info and the pp_feature mask, as
        // `sienna_cichlid_init_allowed_features` and
        // `sienna_cichlid_update_pcie_parameters` read them.
        let pcie = crate::amdgpu_pcie_info::current();
        let (gen, lane) = table.pcie_levels();
        self.engine.power_policy = Some(policy.with_init(crate::amdgpu_power_navi22::Init {
            link_dpm: pcie.dpm,
            power_saving: init_power_saving(),
            acdc: limits.is_some_and(|l| l.dc_by_gpio),
        }));
        self.engine.pcie_overrides = pcie_overrides(gen, lane, pcie);
        self.engine.limits = limits;
        self.engine
            .check_bxco_support(info.platform_caps, info.revision);
        self.engine.scratch_base = Some(info.scratch_base);
        Ok(())
    }
    /// Run board calibration and enable the uploaded table's boot policy
    /// once: Linux's init allowed mask (display DPM live from cold boot)
    /// plus Linux-AUTO soft ranges for GFXCLK/SOCCLK/UCLK. Retains the
    /// owner/buffer on error or cancellation.
    ///
    /// # Safety
    /// All upload ownership contracts still apply. RLC autoload must have
    /// completed and queues must remain idle. This must precede any workload.
    /// Native DCN clock policy and OS thermal interrupt handling are separate.
    pub async unsafe fn configure_power(&mut self) -> Result<PowerStatus, Error> {
        self.engine.configure_power().await
    }
    /// Query the interface and running firmware version once. Cancellation
    /// retains Querying and prevents replay. Success does not enable DPM.
    pub async fn verify(&mut self) -> Result<Versions, Error> {
        self.engine.verify().await
    }
    pub fn versions(&self) -> Option<Versions> {
        self.engine.versions
    }
    /// Board limits of the uploaded table; None without a valid table.
    pub fn limits(&self) -> Option<Limits> {
        self.engine.limits
    }
    /// One sensor read after boot power setup, on demand: nothing calls
    /// this on a timer. A metrics read shares the retained transfer buffer
    /// and the mailbox, at most once per cache window; after a timeout both
    /// stay reserved until firmware replies.
    pub async fn read_sensor(&mut self, sensor: Sensor) -> Result<Value, Error> {
        self.engine.read_sensor(sensor).await
    }
    pub(crate) async fn read_pstates(
        &mut self,
        boot_gfx: Option<u32>,
        boot_memory: Option<u32>,
    ) -> Result<crate::amdgpu_info_stats::Pstates, Error> {
        self.engine.read_pstates(boot_gfx, boot_memory).await
    }
    /// Arm the THM/MP1 alert sources once IH routes them (Linux enables them
    /// in smu_smc_hw_setup, after IH hw_init). Fan control stays automatic.
    pub async fn enable_thermal_alert(&mut self) -> Result<Alert, Error> {
        self.engine.enable_thermal_alert().await
    }
    /// Re-arm AC/DC notification after an AC/DC SMU-to-driver interrupt.
    pub async fn reenable_acdc_interrupt(&mut self) -> Result<(), Error> {
        self.engine.reenable_acdc().await
    }
    /// Switch opt-in power-saving feature bits (`GATING_FEATURES` only),
    /// returning the running set. Rejection leaves the owner reusable.
    ///
    /// # Safety
    /// `amdgpu_navi22_power_policy` admitted every feature these bits belong
    /// to (display admission and driver readiness) under the explicit opt-in,
    /// and the DCN owner holds whatever floors that admission assumed.
    pub(crate) async unsafe fn update_gating_features(
        &mut self,
        mask: u64,
        enable: bool,
    ) -> Result<u64, Error> {
        self.engine.update_features(mask, enable).await
    }
    /// AllowGfxOff/DisallowGfxOff for `amdgpu_navi22_gfxoff`.
    pub(crate) async fn gfx_off_control(&mut self, allow: bool) -> Result<(), Error> {
        self.engine.gfx_off_control(allow).await
    }
    /// Power the VCN `instances` and JPEG up through PMFW when MM_DPM_PG
    /// runs (see [`Engine::power_up_media`]).
    pub(crate) async fn power_up_media(&mut self, instances: [bool; 2]) -> Result<bool, Error> {
        self.engine.power_up_media(instances).await
    }
    pub(crate) async fn set_vcn_power(
        &mut self,
        instances: [bool; 2],
        on: bool,
    ) -> Result<bool, Error> {
        self.engine.set_vcn_power(instances, on).await
    }
    /// JPEG power for the JPEG idle work and `begin_use` (see
    /// [`Engine::set_jpeg_power`]).
    pub(crate) async fn set_jpeg_power(&mut self, on: bool) -> Result<bool, Error> {
        self.engine.set_jpeg_power(on).await
    }
    /// `power_dpm_force_performance_level`; see
    /// [`Engine::force_performance_level`]. `Invalid` refuses the level
    /// before any message (`profile_exit` outside a profiling level,
    /// `perf_determinism`); a rejection leaves the owner reusable.
    pub async fn force_performance_level(&mut self, level: ForcedLevel) -> Result<(), Error> {
        self.engine.force_performance_level(level).await
    }
    /// The level last applied (`smu_dpm_context.dpm_level`).
    pub fn performance_level(&self) -> ForcedLevel {
        self.engine.dpm_level
    }
    /// `AMD_PP_TASK_COMPLETE_INIT`: send the boot workload profile.
    pub async fn complete_init(&mut self) -> Result<(), Error> {
        self.engine.complete_init().await
    }
    /// Set the PPT0 power limit in watts through PMFW; see
    /// [`Engine::set_ppt_limit`].
    pub(crate) async fn set_ppt_limit(&mut self, watts: u32) -> Result<(), Error> {
        self.engine.set_ppt_limit(watts).await
    }
    /// The `pp_dpm_*` level list for one `PPCLK_e` domain; see
    /// [`Engine::dpm_levels`].
    pub(crate) async fn dpm_levels(&mut self, clock: u32) -> Result<Vec<u32>, Error> {
        self.engine.dpm_levels(clock).await
    }
    /// Pin one `PPCLK_e` domain's soft min/max; see
    /// [`Engine::set_soft_range`].
    pub async fn set_soft_range(
        &mut self,
        clock: u32,
        min_mhz: u32,
        max_mhz: u32,
    ) -> Result<(), Error> {
        self.engine.set_soft_range(clock, min_mhz, max_mhz).await
    }
    /// `amdgpu_dpm_switch_power_profile`: the GFX submitter takes the
    /// FULLSCREEN_3D reference on first use and drops it after an idle
    /// second (`PPSMC_MSG_SetWorkloadMask`, 0x22 on SMU 11.0.7). Rejection
    /// leaves the owner reusable.
    pub(crate) async fn switch_power_profile(
        &mut self,
        profile: PowerProfile,
        enable: bool,
    ) -> Result<(), Error> {
        self.engine.switch_power_profile(profile, enable).await
    }
    /// A `pp_power_profile_mode` write; see
    /// [`Engine::set_power_profile_mode`].
    pub async fn set_power_profile_mode(
        &mut self,
        profile: PowerProfile,
        params: &[i64],
    ) -> Result<(), Error> {
        self.engine.set_power_profile_mode(profile, params).await
    }
    /// The tables behind a `pp_power_profile_mode` read, and the user's
    /// profile.
    pub async fn power_profiles(&mut self) -> Result<(Vec<ActivityMonitor>, PowerProfile), Error> {
        self.engine.power_profiles().await
    }
    /// The PMFW running feature mask, for `pp_features`.
    pub async fn running_features(&mut self) -> Result<u64, Error> {
        self.engine.running_features().await
    }
    /// Opt-in bits enabled at runtime through `update_gating_features`.
    pub fn gating_features(&self) -> u64 {
        self.engine.gating_allowed
    }
    /// `amdgpu_device_supports_baco` (`smu_v11_0_get_bamaco_support`):
    /// `BACO_SUPPORT`, or 0 without board BACO support or when the query
    /// fails.
    pub async fn bamaco_support(&mut self) -> u8 {
        self.engine.bamaco_support().await.unwrap_or(0)
    }
    pub fn baco_state(&self) -> BacoState {
        self.engine.baco
    }
    /// `smu_suspend`'s `smu_smc_hw_cleanup` for runtime PM through BACO:
    /// thermal alert off, then every feature but BACO off (PMFW does that
    /// itself on sienna_cichlid).
    ///
    /// # Safety
    /// As [`Self::baco_enter`], which must follow.
    pub async unsafe fn suspend_for_baco(&mut self) -> Result<(), Error> {
        self.engine.suspend_for_baco().await
    }
    /// `sienna_cichlid_baco_enter`. For runtime PM with the audio function
    /// enabled (`armd3`), ArmD3(BACO): PMFW enters on the next D3 of both
    /// functions. Otherwise EnterBaco, then the 10 ms of
    /// `smu_v11_0_baco_enter`.
    ///
    /// # Safety
    /// Every engine, display, IH and CPU accessor of this GPU is quiesced
    /// and client VRAM is evicted; until the matching [`Self::baco_exit`]
    /// only the PCI layer touches the function.
    pub async unsafe fn baco_enter(&mut self, armd3: bool) -> Result<(), Error> {
        self.engine.baco_enter(armd3).await
    }
    /// `sienna_cichlid_baco_exit`: after the PCI layer restored D0, wait
    /// 10 ms and ArmD3(ULPS) (`armd3`), else ExitBaco, clear
    /// BIOS_SCRATCH_6/7 for the coming ASIC re-init and wait for PMFW
    /// (`smu_v11_0_poll_baco_exit`). The owner retires either way: the card
    /// is rebuilt.
    ///
    /// # Safety
    /// As [`Self::baco_enter`]; the PCI function is back in D0.
    pub async unsafe fn baco_exit(&mut self, armd3: bool) -> Result<(), Error> {
        self.engine.baco_exit(armd3).await
    }
    /// The board table's `FeaturesToRun` (0 before the table upload).
    pub fn board_features(&self) -> u64 {
        self.engine
            .power_policy
            .map_or(0, |policy| policy.board_features())
    }
    /// The SMU-to-driver acknowledge register handle.
    pub fn interrupt_ack(&self) -> InterruptAck {
        InterruptAck {
            regs: self.engine.io.regs,
            at: self.engine.io.base + u64::from(MP1_SW_INT_CTRL) * 4,
            authority: self.engine.authority,
        }
    }
}

#[cfg(feature = "kernel-test")]
#[path = "amdgpu_smu_navi22_tests.rs"]
pub(crate) mod tests;
