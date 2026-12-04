// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Display version 20 — Xe2_LPD (Lunar Lake): identification, per-device
//! display admission, and the display-20 deltas the display-14 (Xe_LPD+,
//! Meteor/Arrow Lake) chain dispatches on.
//!
//! Pinned source: MIT Linux b90c984d615e8ce2af96f5b1411a962d83fed2ad.
//!
//! ## Identification
//!
//! `intel_display_device.c::probe_gmdid_display` reads `GMD_ID_DISPLAY`
//! (0x510a0): zero is "Device doesn't have display", otherwise the
//! architecture (31:22) and release (21:14) select `gmdid_display_map`.
//! 14.00 is `xe_lpdp_display` (MTL/ARL) and 20.00 is `xe2_lpd_display`
//! (LNL): `XE_LPDP_FEATURES` plus FBC on all four pipes and DBUF overlap
//! detection. 14.01 (BMG, `xe2_hpd_display`), 30.00/30.02 (PTL/WCL) and
//! 35.00 (NVL-S) are other IPs: [`DisplayIp::decode`] refuses them, and only
//! [`DisplayIp::decode_all`] admits 30.00, 30.02 and 35.00, for their own
//! routes. `INTEL_LNL_IDS` binds
//! the three LNL PCI IDs to `lnl_desc`, which carries no display info:
//! display 20 is known only from the hardware's GMD.
//! `__intel_display_device_info_runtime_init` then drops fused pipes
//! (`SKL_DFSM`) and, for display >= 20, reads `XE2LPD_DE_CAP` (DSC
//! removed, single scaler).
//!
//! ## Admission and the headless profile
//!
//! Lunar Lake's existing profile is the headless main GT
//! ([`crate::intel_gpu_lnl_takeover`]), which owns the device through a
//! driver FLR. `xe_device.c::__xe_driver_flr` resets GT, display and stolen
//! memory, so that FLR would tear down the panel a display takeover adopts.
//! The display route therefore never runs a driver FLR: it adopts the
//! firmware-lit Pipe A exactly as the Meteor Lake takeover does. The two
//! owners are exclusive per function. This route is taken only when it is
//! requested (`narf.intel.lnl_display=1`), the GMD is display 20.00, Pipe A
//! is not fused off and firmware left Pipe A lit; every refusal keeps the
//! headless profile, which itself still refuses while a boot framebuffer
//! or a KMS display exists.
//!
//! ## Display-20 deltas (each against its display-14 counterpart)
//!
//! - Power wells (`intel_display_power_map.c::xe2lpd_power_wells`): the
//!   same PW_1, PW_2, PW_A–D (`xelpdp_power_wells_main`) and per-channel
//!   AUX requests (`xelpdp_power_wells_aux`); a new always-requested
//!   `PICA_TC` well (`XE2LPD_PICA_PW_CTL`, Type-C lanes and AUX only); and
//!   a DC_off well whose domains add pipes C/D and `AUDIO_MMIO`. The Pipe-A
//!   eDP sequence is unchanged.
//! - CDCLK (`intel_cdclk.c`): `xe2lpd_cdclk_table` (21 rungs, squash
//!   waveforms on every rung, 0xffff at the full VCO), the same
//!   `rplu_cdclk_funcs` voltage levels and 652.8 MHz maximum.
//!   `bxt_cdclk_ctl` writes `MDCLK_SOURCE_SEL_CDCLK_PLL` instead of the
//!   decimal field (`mdclk_source_is_cdclk_pll`), and `bxt_set_cdclk`
//!   reprograms the MDCLK/CDCLK ratio (`xe2lpd_mdclk_cdclk_ratio_program`)
//!   before lowering and after raising. Wa_13012396614 is 30.00 only;
//!   `pll_enable_wa_needed` covers 20.00.
//! - DBUF/MBUS (`skl_watermark.c`): the ratio is `DIV_ROUND_UP(vco,
//!   cdclk)` instead of 2; `intel_dbuf_mdclk_cdclk_ratio_update` writes
//!   `MBUS_TRANSLATION_THROTTLE_MIN(ratio - 1)` and each slice's
//!   `DBUF_MIN_TRACKER_STATE_SERVICE` with the ratio doubled when joined.
//!   `pipe_mbus_dbox_ctl` drops the 14.00-only BW credits.
//!   `intel_program_dpkgc_latency` programs `LNL_PKG_C_LATENCY`.
//! - PM demand (`intel_pmdemand.c`): the pre-Xe3 fields; display 20 polls
//!   `REQ_ENABLE` (Wa_14024400148), as the display-14 owner already does.
//! - PHY (`intel_cx0_phy.c::intel_encoder_is_c10phy`): ports A/B are C10
//!   on LNL as on MTL, so the DDI A eDP PLL tables are shared; the C20
//!   HDMI TMDS `tx_misc`/`term_ctl` differ (TC only).
//! - DDI (`intel_ddi.c`): `mtl_ddi_enable_d2d` moves the D2D link
//!   enable/state to `DDI_BUF_CTL` bits 29/28.
//! - Transcoder (`intel_display.c::intel_enable_transcoder`): display >= 14
//!   clears `DP_DSC_INSERT_SF_AT_EOL_WA`; only display 14 sets
//!   `DP_FEC_BS_JITTER_WA`.
//! - Planes (`intel_dpt_common.c::intel_dpt_configure`): the
//!   `PLANE_CHICKEN` no-DPT bit is display 14 only, so a tiled primary
//!   without DPT is not a display-20 profile; FBC moves to the HDR planes
//!   (`skl_plane_has_fbc`), Tile4 refuses horizontal flips and the LNL CCS
//!   modifier replaces the MTL ones.
//! - DMC (`intel_dmc.c`): `xe2lpd_dmc.bin` with an 0x8000 payload ceiling;
//!   no pipe-DMC MMIO restore and no Wa_16015201720; `DMC_FQ_W2_PTS_CFG_SEL`
//!   after every load; pipe enable/disable reset the flip queue and arm or
//!   mask `PIPEDMC_INTERRUPT`. `get_allowed_dc_mask` caps display 20 at
//!   DC6 (no DC3CO).
//! - PSR (`intel_psr.c`): no PSR1 max-sleep field, entry setup frames,
//!   Wa_16025596647 DMC package-C blocking and the SRD_STATUS set-context
//!   latency — none implemented, so PSR on display 20 stays refused.
//!
//! ## Panther Lake (display 30.00, Xe3_LPD)
//!
//! [`DisplayIp::Xe3Lpd`] is decoded only by [`DisplayIp::decode_all`]: the
//! Meteor and Lunar Lake entries here keep refusing 30.00 through
//! [`DisplayIp::decode`]. Its opted-in route, deltas and owned modeset entry
//! live in [`crate::intel_gpu_xe3lpd`].
//!
//! ## Wildcat Lake (display 30.02)
//!
//! [`DisplayIp::WildcatLake`] is decoded only by [`DisplayIp::decode_all`]
//! and admitted only for the exact [`crate::intel_gpu_gt::GtPlatform::WildcatLake`]
//! route. It keeps the source three-pipe topology and C10/C20 PHY split; it
//! is not an LT-PHY platform.
//!
//! ## Nova Lake-S (display 35.00, Xe3P_LPD)
//!
//! [`DisplayIp::NovaLakeS`] is decoded only by [`DisplayIp::decode_all`]
//! and admitted only through the exact opted-in Nova Lake-S route
//! ([`crate::intel_gpu_xe3plpd`]). It shares every display-30 branch
//! (`DISPLAY_VER >= 30`) and adds the display-35 deltas: the
//! `xe3p_lpd_cdclk_table`, level-0 latency ignored and linear method 2 in
//! the watermarks, the Xe3P MBUS throttle field, no `TRANS_VSYNCSHIFT` or
//! interlace field, and the LT PHY behind ports A, B, TC1 and TC2.

use crate::intel_gpu_aux::MmioWindow;
use crate::intel_gpu_xelpg::XeLpgPort;
use crate::intel_gpu_xelpg_cdclk::Rung;

// ── Identification ───────────────────────────────────────────────

/// `GMD_ID_DISPLAY`.
pub(crate) const GMD_ID_DISPLAY: u64 = 0x510a0;
/// `SKL_DFSM` and its `SKL_DFSM_PIPE_A_DISABLE`.
pub(crate) const SKL_DFSM: u64 = 0x51000;
pub(crate) const DFSM_PIPE_A_DISABLE: u32 = 1 << 30;
/// `XE2LPD_DE_CAP` (display >= 20).
pub(crate) const DE_CAP: u64 = 0x41100;

/// A display IP the display-14 chain is dispatched on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum DisplayIp {
    /// 14.00 (`xe_lpdp_display`): Meteor Lake and Arrow Lake.
    Xelpdp,
    /// 20.00 (`xe2_lpd_display`): Lunar Lake.
    Xe2Lpd,
    /// 30.00 (`xe2_lpd_display` again in `gmdid_display_map`): Panther
    /// Lake, reached only through [`DisplayIp::decode_all`] and the
    /// opted-in Panther Lake route ([`crate::intel_gpu_xe3lpd`]).
    Xe3Lpd,
    /// 30.02 (`wcl_display`): Wildcat Lake's three-pipe Xe3_LPD
    /// descriptor. Only the exact opted-in Wildcat Lake route constructs it;
    /// broad Panther Lake generation dispatch remains insufficient.
    WildcatLake,
    /// 35.00 (`xe3p_lpd`): Nova Lake-S, reached only through
    /// [`DisplayIp::decode_all`] and the opted-in Nova Lake-S route
    /// ([`crate::intel_gpu_xe3plpd`]). Its ports drive the LT PHY.
    NovaLakeS,
}

/// Exact `GMD_ID_DISPLAY` identities published by Linux's
/// `gmdid_display_map`.
///
/// This is deliberately wider than [`DisplayIp`]: recognizing a live IP is
/// not authority to program it. Nova Lake-S 35.00 is programmed only by its
/// opted-in route; elsewhere it remains a read-only admission proof.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum DisplayIdentity {
    /// 14.00, `xe_lpdp_display`.
    Xelpdp,
    /// 14.01, `xe2_hpd_display` (Battlemage).
    Xe2Hpd,
    /// 20.00, `xe2_lpd_display` (Lunar Lake).
    Xe2Lpd,
    /// 30.00, `xe2_lpd_display` (Panther Lake).
    Xe3Lpd,
    /// 30.02, the distinct `wcl_display` descriptor.
    WildcatLake,
    /// 35.00, `xe2_lpd_display` with the Xe3P_LPD clock/DMC policy.
    NovaLakeS,
}

/// Source-selected immutable metadata for an observed display identity.
/// This is diagnostic/qualification data, not a modeset capability.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct DisplayIdentityProfile {
    pub(crate) dmc_firmware: &'static str,
    pub(crate) dmc_max_size: usize,
    pub(crate) max_cdclk_khz: u32,
    /// Source `pipe_mask` / `cpu_transcoder_mask` (A = bit 0).
    pub(crate) pipe_mask: u8,
    /// Source `fbc_mask` (FBC A = bit 0).
    pub(crate) fbc_mask: u8,
    pub(crate) has_dbuf_overlap_detection: bool,
}

impl DisplayIdentityProfile {
    /// `MTL_PIPEDMC_CONTROL` enable bits for the identity's real pipes.
    pub(crate) const fn pipedmc_enable_mask(self) -> u32 {
        let mut mask = 0;
        let mut pipe = 0;
        while pipe < 4 {
            if self.pipe_mask & (1 << pipe) != 0 {
                mask |= 1 << (pipe * 4);
            }
            pipe += 1;
        }
        mask
    }

    /// `PWR_WELL_CTL*` request/state pairs: PW2 plus each real pipe well.
    pub(crate) const fn pipe_power_well_mask(self) -> u32 {
        let mut mask = 3 << 2;
        let mut pipe = 0;
        while pipe < 4 {
            if self.pipe_mask & (1 << pipe) != 0 {
                mask |= 3 << (10 + pipe * 2);
            }
            pipe += 1;
        }
        mask
    }
}

/// Discrete display IP families:
/// - `Dg1`: DG1 pre-GMD Display 12 (`dg1_display`: `XE_D_DISPLAY`, the
///   Tiger Lake display with Rocket Lake's port set), admitted only with
///   `narf.intel.dg1_kms=1`.
/// - `Dg2`: Alchemist pre-GMD Display 13.
/// - `Xe2Hpd`: Battlemage `GMD_ID_DISPLAY` 14.01 (`xe2_hpd_display`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum DiscreteDisplayIp {
    /// Display 12 (pre-GMD DG1 discrete display).
    Dg1,
    /// Display 13 (pre-GMD DG2 / Alchemist discrete display).
    Dg2,
    /// Display 14.01 (`xe2_hpd_display`: Battlemage discrete display).
    Xe2Hpd,
}

impl DiscreteDisplayIp {
    /// Major display version (`13` for DG2, `14` for BMG `Xe2_HPD`).
    pub(crate) const fn ver(self) -> u8 {
        match self {
            Self::Dg1 => 12,
            Self::Dg2 => 13,
            Self::Xe2Hpd => 14,
        }
    }

    /// Minor release (`0` for DG2, `1` for BMG `Xe2_HPD`).
    pub(crate) const fn rel(self) -> u8 {
        match self {
            Self::Dg1 | Self::Dg2 => 0,
            Self::Xe2Hpd => 1,
        }
    }

    /// GGTT PTE codec matching the discrete display's page table format.
    /// DG1 and DG2 take `gen8_ggtt_pte_encode` with `GEN12_GGTT_PTE_LM`
    /// for local memory ([`crate::intel_gpu_gtt::PTE_DM`]).
    pub(crate) const fn pte_format(self) -> crate::intel_gpu_gtt::PteFormat {
        match self {
            Self::Dg1 | Self::Dg2 => crate::intel_gpu_gtt::PteFormat::Gen12,
            Self::Xe2Hpd => crate::intel_gpu_gtt::PteFormat::XeLpg,
        }
    }

    /// Decode `GMD_ID_DISPLAY` for Battlemage (`14.01` = `Xe2_HPD`).
    pub(crate) const fn decode_bmg(gmd: u32) -> Result<Self, IpError> {
        if gmd == 0 {
            return Err(IpError::Absent);
        }
        let ver = ((gmd >> 22) & 0x3ff) as u16;
        let rel = ((gmd >> 14) & 0xff) as u8;
        if ver == 14 && rel == 1 {
            Ok(Self::Xe2Hpd)
        } else {
            Err(IpError::Unqualified { ver, rel })
        }
    }

    /// Read-only discrete display identification and Pipe-A fuse admission.
    /// DG1 (display 12) is identified like DG2, from its PCI identity; its
    /// probe admits it only with `narf.intel.dg1_kms=1`.
    pub(crate) fn identify(
        io: &(impl MmioWindow + ?Sized),
        platform: crate::intel_gpu_gt::GtPlatform,
    ) -> Result<Self, IpError> {
        use crate::intel_gpu_gt::{Gen12Platform, GtPlatform};
        if !matches!(
            platform,
            GtPlatform::Alchemist | GtPlatform::Battlemage | GtPlatform::Gen12(Gen12Platform::Dg1)
        ) {
            return Err(IpError::Unqualified { ver: 0, rel: 0 });
        }
        let dfsm = io.read32(SKL_DFSM);
        if dfsm == u32::MAX || !io.display_access_ok() {
            return Err(IpError::NoDevice);
        }
        let ip = match platform {
            GtPlatform::Gen12(Gen12Platform::Dg1) => Self::Dg1,
            GtPlatform::Alchemist => Self::Dg2,
            GtPlatform::Battlemage => {
                let a = io.read32(GMD_ID_DISPLAY);
                let b = io.read32(GMD_ID_DISPLAY);
                if a == u32::MAX || a != b || !io.display_access_ok() {
                    return Err(IpError::NoDevice);
                }
                Self::decode_bmg(a)?
            }
            _ => unreachable!(),
        };
        if dfsm & DFSM_PIPE_A_DISABLE != 0 {
            return Err(IpError::Unqualified {
                ver: u16::from(ip.ver()),
                rel: ip.rel(),
            });
        }
        Ok(ip)
    }
}

/// Observe a live firmware Pipe-A primary plane on a discrete GPU (`DG2` /
/// `BMG`). Returns `None` when Pipe A or its primary plane is dark or invalid.
pub(crate) fn discrete_pipe_a_scanout(
    io: &(impl MmioWindow + ?Sized),
) -> Option<crate::intel_gpu::ActiveScanout> {
    use crate::intel_gpu_pipes::{
        Pipe, PIPECONF_OFFSET, PIPE_SRCSZ_OFFSET, PLANE_CTL_ENABLE, PLANE_CTL_OFFSET,
        PLANE_PRIMARY_OFFSET, PLANE_STRIDE_OFFSET, PLANE_SURF_OFFSET,
    };
    let pipe_base = Pipe::A.base();
    let pipeconf = io.read32(pipe_base + PIPECONF_OFFSET);
    if pipeconf == u32::MAX || pipeconf & 0xc000_0000 != 0xc000_0000 {
        return None;
    }
    let plane_base = pipe_base + PLANE_PRIMARY_OFFSET;
    let plane_ctl = io.read32(plane_base + PLANE_CTL_OFFSET);
    let srcsz = io.read32(Pipe::A.trans_base() + PIPE_SRCSZ_OFFSET);
    let stride_reg = io.read32(plane_base + PLANE_STRIDE_OFFSET);
    let surf = io.read32(plane_base + PLANE_SURF_OFFSET);
    if !io.display_access_ok()
        || plane_ctl == u32::MAX
        || plane_ctl & PLANE_CTL_ENABLE == 0
        || srcsz == u32::MAX
        || stride_reg == u32::MAX
        || surf == u32::MAX
    {
        return None;
    }
    let width = ((srcsz >> 16) & 0x1fff) + 1;
    let height = (srcsz & 0xfff) + 1;
    let stride_bytes = (stride_reg & 0xfff) * 64;
    if !(1..=8192).contains(&width) || !(1..=4320).contains(&height) || stride_bytes < width * 4 {
        return None;
    }
    Some(crate::intel_gpu::ActiveScanout {
        width,
        height,
        stride_bytes,
        gtt_offset: surf & !0xfff,
        phys_base: 0,
    })
}

/// Why a display IP is not dispatched.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum IpError {
    /// Current access was lost, the read was all-ones or not stable.
    NoDevice,
    /// `GMD_ID_DISPLAY` reads zero: "Device doesn't have display".
    Absent,
    /// A display IP outside the qualified set (`gmdid_display_map` maps
    /// 14.01, 30.00, 30.02 and 35.00 to other descriptors).
    Unqualified { ver: u16, rel: u8 },
}

impl DisplayIdentity {
    /// Decode exactly the current Linux `gmdid_display_map` census.
    pub(crate) const fn decode(gmd: u32) -> Result<Self, IpError> {
        if gmd == 0 {
            return Err(IpError::Absent);
        }
        let ver = (gmd >> 22) as u16;
        let rel = ((gmd >> 14) & 0xff) as u8;
        match (ver, rel) {
            (14, 0) => Ok(Self::Xelpdp),
            (14, 1) => Ok(Self::Xe2Hpd),
            (20, 0) => Ok(Self::Xe2Lpd),
            (30, 0) => Ok(Self::Xe3Lpd),
            (30, 2) => Ok(Self::WildcatLake),
            (35, 0) => Ok(Self::NovaLakeS),
            _ => Err(IpError::Unqualified { ver, rel }),
        }
    }

    /// Read a stable live identity. Recognition remains read-only.
    pub(crate) fn read(io: &(impl MmioWindow + ?Sized)) -> Result<Self, IpError> {
        let a = io.read32(GMD_ID_DISPLAY);
        let b = io.read32(GMD_ID_DISPLAY);
        if a == u32::MAX || a != b || !io.display_access_ok() {
            return Err(IpError::NoDevice);
        }
        Self::decode(a)
    }

    /// `(DISPLAY_VER, DISPLAY_REL)` for typed refusal reporting.
    pub(crate) const fn version(self) -> (u16, u8) {
        match self {
            Self::Xelpdp => (14, 0),
            Self::Xe2Hpd => (14, 1),
            Self::Xe2Lpd => (20, 0),
            Self::Xe3Lpd => (30, 0),
            Self::WildcatLake => (30, 2),
            Self::NovaLakeS => (35, 0),
        }
    }

    /// Linux `dmc_firmware_default` plus `intel_update_max_cdclk` for the
    /// exact observed identity. No caller may infer programming support from
    /// this metadata; [`DisplayIp`] remains the authority boundary.
    pub(crate) const fn profile(self) -> DisplayIdentityProfile {
        match self {
            Self::Xelpdp => DisplayIdentityProfile {
                dmc_firmware: "i915/mtl_dmc.bin",
                dmc_max_size: 0x7000,
                max_cdclk_khz: 652_800,
                pipe_mask: 0x0f,
                fbc_mask: 0x03,
                has_dbuf_overlap_detection: false,
            },
            Self::Xe2Hpd => DisplayIdentityProfile {
                dmc_firmware: "i915/bmg_dmc.bin",
                dmc_max_size: 0x7000,
                max_cdclk_khz: 652_800,
                pipe_mask: 0x0f,
                fbc_mask: 0x03,
                has_dbuf_overlap_detection: false,
            },
            Self::Xe2Lpd => DisplayIdentityProfile {
                dmc_firmware: XE2LPD_DMC_FIRMWARE,
                dmc_max_size: XE2LPD_DMC_MAX_FW_SIZE,
                max_cdclk_khz: 652_800,
                pipe_mask: 0x0f,
                fbc_mask: 0x0f,
                has_dbuf_overlap_detection: true,
            },
            Self::Xe3Lpd => DisplayIdentityProfile {
                dmc_firmware: crate::intel_gpu_xe3lpd::XE3LPD_DMC_FIRMWARE,
                dmc_max_size: XE2LPD_DMC_MAX_FW_SIZE,
                max_cdclk_khz: 691_200,
                pipe_mask: 0x0f,
                fbc_mask: 0x0f,
                has_dbuf_overlap_detection: true,
            },
            Self::WildcatLake => DisplayIdentityProfile {
                dmc_firmware: "i915/xe3lpd_3002_dmc.bin",
                dmc_max_size: XE2LPD_DMC_MAX_FW_SIZE,
                max_cdclk_khz: 480_000,
                pipe_mask: 0x07,
                fbc_mask: 0x07,
                has_dbuf_overlap_detection: false,
            },
            Self::NovaLakeS => DisplayIdentityProfile {
                dmc_firmware: "i915/xe3p_lpd_dmc.bin",
                dmc_max_size: XE2LPD_DMC_MAX_FW_SIZE,
                max_cdclk_khz: 787_200,
                pipe_mask: 0x0f,
                fbc_mask: 0x0f,
                has_dbuf_overlap_detection: true,
            },
        }
    }
}

impl DisplayIp {
    const fn from_identity(identity: DisplayIdentity, display30: bool) -> Result<Self, IpError> {
        match identity {
            DisplayIdentity::Xelpdp => Ok(Self::Xelpdp),
            DisplayIdentity::Xe2Lpd => Ok(Self::Xe2Lpd),
            DisplayIdentity::Xe3Lpd if display30 => Ok(Self::Xe3Lpd),
            DisplayIdentity::WildcatLake if display30 => Ok(Self::WildcatLake),
            DisplayIdentity::NovaLakeS if display30 => Ok(Self::NovaLakeS),
            other => {
                let (ver, rel) = other.version();
                Err(IpError::Unqualified { ver, rel })
            }
        }
    }

    /// `probe_gmdid_display` restricted to the qualified IPs.
    #[cfg(any(test, doc, feature = "kernel-test"))]
    pub(crate) const fn decode(gmd: u32) -> Result<Self, IpError> {
        match DisplayIdentity::decode(gmd) {
            Ok(identity) => Self::from_identity(identity, false),
            Err(error) => Err(error),
        }
    }

    /// Read and decode `GMD_ID_DISPLAY`; two equal reads are required.
    pub(crate) fn read(io: &(impl MmioWindow + ?Sized)) -> Result<Self, IpError> {
        match DisplayIdentity::read(io) {
            Ok(identity) => Self::from_identity(identity, false),
            Err(error) => Err(error),
        }
    }

    /// [`DisplayIp::decode`] widened by display 30.00, 30.02 and 35.00. Only
    /// the display-30 and display-35 routes and the per-IP owners behind them
    /// use it; the Meteor Lake and Lunar Lake entries keep
    /// [`DisplayIp::decode`], so 30.00, 30.02 and 35.00 stay typed refusals
    /// there, and each route compares the result with its exact platform. 30.02 (`wcl_display`: three
    /// pipes, C10 on PHY A and B, `xe3lpd_3002_dmc.bin`, a 480 MHz CDCLK
    /// ceiling and `xe3lpd_3002_sa_info`) belongs to the exact Wildcat Lake
    /// route; decoding it here does not bypass that platform admission.
    pub(crate) const fn decode_all(gmd: u32) -> Result<Self, IpError> {
        match DisplayIdentity::decode(gmd) {
            Ok(identity) => Self::from_identity(identity, true),
            Err(error) => Err(error),
        }
    }

    /// [`DisplayIp::read`] over [`DisplayIp::decode_all`].
    pub(crate) fn read_all(io: &(impl MmioWindow + ?Sized)) -> Result<Self, IpError> {
        match DisplayIdentity::read(io) {
            Ok(identity) => Self::from_identity(identity, true),
            Err(error) => Err(error),
        }
    }

    /// The qualified display IP retained by an admitted integrated-display
    /// route. The caller must already have excluded alternate descriptors
    /// sharing a generation (notably Wildcat Lake display 30.02).
    pub(crate) const fn for_generation(generation: crate::intel_gpu::Generation) -> Option<Self> {
        match generation {
            crate::intel_gpu::Generation::MeteorLake => Some(Self::Xelpdp),
            crate::intel_gpu::Generation::LunarLake => Some(Self::Xe2Lpd),
            crate::intel_gpu::Generation::PantherLake => Some(Self::Xe3Lpd),
            _ => None,
        }
    }

    /// `DISPLAY_VER`.
    pub(crate) const fn ver(self) -> u16 {
        match self {
            Self::Xelpdp => 14,
            Self::Xe2Lpd => 20,
            Self::Xe3Lpd | Self::WildcatLake => 30,
            Self::NovaLakeS => 35,
        }
    }

    /// `DISPLAY_VER >= 30`: the mandatory VRR timing generator, Xe3 PM
    /// demand fields and display-30 watermark programming. Display 35
    /// shares every one of these branches.
    pub(crate) const fn is_display30(self) -> bool {
        matches!(self, Self::Xe3Lpd | Self::WildcatLake | Self::NovaLakeS)
    }

    /// `DISPLAY_VER >= 35`: the Xe3P_LPD deltas on top of display 30.
    pub(crate) const fn is_display35(self) -> bool {
        matches!(self, Self::NovaLakeS)
    }

    /// Source `pipe_mask` width. Wildcat Lake has only A-C; the other
    /// admitted integrated descriptors have A-D.
    pub(crate) const fn pipe_count(self) -> usize {
        match self {
            Self::WildcatLake => 3,
            Self::Xelpdp | Self::Xe2Lpd | Self::Xe3Lpd | Self::NovaLakeS => 4,
        }
    }

    /// `DISPLAY_VER >= 20`: the display-20 branches display 30 shares (the
    /// MDCLK source and ratio, the D2D link in `DDI_BUF_CTL`, the DBOX
    /// credits, `XE2LPD_DE_CAP`, the package-C latency and the pipe-DMC
    /// flip queue).
    pub(crate) const fn xe2_plus(self) -> bool {
        !matches!(self, Self::Xelpdp)
    }

    /// Number of FBC instances (`fbc_mask`): A–B on 14.00, A–D on 20.00,
    /// 30.00 and 35.00, and A–C on Wildcat Lake 30.02.
    pub(crate) const fn fbc_instances(self) -> u64 {
        match self {
            Self::Xelpdp => 2,
            Self::Xe2Lpd | Self::Xe3Lpd | Self::NovaLakeS => 4,
            Self::WildcatLake => 3,
        }
    }

    /// `intel_dpt_configure`: only display 14 programs the `PLANE_CHICKEN`
    /// no-DPT bit a tiled primary without DPT depends on.
    pub(crate) const fn has_no_dpt_chicken(self) -> bool {
        matches!(self, Self::Xelpdp)
    }

    /// `get_allowed_dc_mask` (display parameters at their defaults):
    /// `max_dc` 4 on display 12–19 and >= 35 (DC3CO | DC6), 2 on display
    /// 20–30 (DC6), with DC9 always allowed on display >= 11. The DC service
    /// targets DC6 on each; this records the cap for its install.
    #[cfg(any(test, feature = "kernel-test"))]
    pub(crate) const fn allowed_dc_mask(self) -> u32 {
        use crate::intel_gpu_dc_states::{
            DC_STATE_EN_DC3CO, DC_STATE_EN_DC9, DC_STATE_EN_UPTO_DC6,
        };
        match self {
            Self::Xelpdp | Self::NovaLakeS => {
                DC_STATE_EN_DC9 | DC_STATE_EN_DC3CO | DC_STATE_EN_UPTO_DC6
            }
            Self::Xe2Lpd | Self::Xe3Lpd | Self::WildcatLake => {
                DC_STATE_EN_DC9 | DC_STATE_EN_UPTO_DC6
            }
        }
    }

    /// `dmc_firmware_default`: the container and its payload ceiling.
    #[cfg(any(test, feature = "kernel-test"))]
    pub(crate) const fn dmc_firmware(self) -> (&'static str, usize) {
        match self {
            Self::Xelpdp => ("i915/mtl_dmc.bin", 0x7000),
            Self::Xe2Lpd => (XE2LPD_DMC_FIRMWARE, XE2LPD_DMC_MAX_FW_SIZE),
            Self::Xe3Lpd => (
                crate::intel_gpu_xe3lpd::XE3LPD_DMC_FIRMWARE,
                XE2LPD_DMC_MAX_FW_SIZE,
            ),
            Self::WildcatLake => ("i915/xe3lpd_3002_dmc.bin", XE2LPD_DMC_MAX_FW_SIZE),
            Self::NovaLakeS => ("i915/xe3p_lpd_dmc.bin", XE2LPD_DMC_MAX_FW_SIZE),
        }
    }

    /// `intel_enable_transcoder`'s `CHICKEN_TRANS` (clear, set) bits.
    pub(crate) const fn chicken_trans(self) -> (u32, u32) {
        match self {
            Self::Xelpdp => (DP_DSC_INSERT_SF_AT_EOL_WA, DP_FEC_BS_JITTER_WA),
            Self::Xe2Lpd | Self::Xe3Lpd | Self::WildcatLake | Self::NovaLakeS => {
                (DP_DSC_INSERT_SF_AT_EOL_WA, 0)
            }
        }
    }

    /// The register and (enable, state) bits of the port's D2D link
    /// (`mtl_ddi_enable_d2d`).
    pub(crate) const fn d2d(self, port: XeLpgPort) -> (u64, u32, u32) {
        match self {
            Self::Xelpdp => (
                port.buf_ctl1(),
                crate::intel_gpu_xelpg::PORT_BUF_D2D_LINK_ENABLE,
                crate::intel_gpu_xelpg::PORT_BUF_D2D_LINK_STATE,
            ),
            Self::Xe2Lpd | Self::Xe3Lpd | Self::WildcatLake | Self::NovaLakeS => (
                ddi_buf_ctl(port),
                DDI_BUF_D2D_LINK_ENABLE,
                DDI_BUF_D2D_LINK_STATE,
            ),
        }
    }
}

/// `DDI_BUF_CTL(port)` (`_MMIO_PORT`, keyed by i915 `enum port`).
pub(crate) const fn ddi_buf_ctl(port: XeLpgPort) -> u64 {
    0x64000 + 0x100 * port.port_enum() as u64
}
/// `XE2LPD_DDI_BUF_D2D_LINK_ENABLE` / `_STATE`.
pub(crate) const DDI_BUF_D2D_LINK_ENABLE: u32 = 1 << 29;
pub(crate) const DDI_BUF_D2D_LINK_STATE: u32 = 1 << 28;
/// `CHICKEN_TRANS` bits `intel_enable_transcoder` touches.
pub(crate) const DP_FEC_BS_JITTER_WA: u32 = 1 << 15;
pub(crate) const DP_DSC_INSERT_SF_AT_EOL_WA: u32 = 1 << 4;

/// Display-20 capability fuses (`XE2LPD_DE_CAP`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct DeCap {
    /// `XE2LPD_DE_CAP_DSC_REMOVED`: `has_dsc` cleared.
    pub(crate) dsc_removed: bool,
    /// `XE2LPD_DE_CAP_SCALER_SINGLE`: one scaler per pipe.
    pub(crate) single_scaler: bool,
}

impl DeCap {
    pub(crate) const fn decode(cap: u32) -> Self {
        Self {
            dsc_removed: (cap >> 28) & 3 == 1,
            single_scaler: (cap >> 26) & 3 == 1,
        }
    }
    pub(crate) fn read(io: &(impl MmioWindow + ?Sized)) -> Result<Self, IpError> {
        let cap = io.read32(DE_CAP);
        if cap == u32::MAX || !io.display_access_ok() {
            return Err(IpError::NoDevice);
        }
        Ok(Self::decode(cap))
    }
}

// ── Per-device admission (the LNL display route) ────────────────

/// The boot option requesting the Lunar Lake display route.
pub(crate) const OPT_IN: &str = "narf.intel.lnl_display";

/// `narf.intel.lnl_display=1`, with the strict grammar every Intel
/// destructive opt-in uses ([`crate::intel_gpu_gt::boot_opt_in`]).
pub(crate) fn requested(args: narf_boot::args::KernelCmdline<'_>) -> bool {
    crate::intel_gpu_gt::boot_opt_in(args, OPT_IN)
}

/// Why a Lunar Lake function keeps its headless profile.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RouteRefusal {
    /// Not a Lunar Lake function.
    NotLunarLake,
    /// `narf.intel.lnl_display=1` was not given.
    NotRequested,
    /// The display IP is not 20.00 (absent, foreign or unreadable).
    Ip(IpError),
    /// `SKL_DFSM` fuses Pipe A off.
    PipeAFused,
    /// Firmware left Pipe A dark: there is no panel pipeline to take over.
    PipeADark,
}

/// Decide the display route for one Lunar Lake function. Read-only: no
/// register is written, so every refusal leaves the function exactly as
/// the headless profile expects to find it.
pub(crate) fn display_route(
    generation: crate::intel_gpu::Generation,
    requested: bool,
    io: &(impl MmioWindow + ?Sized),
) -> Result<DisplayIp, RouteRefusal> {
    if generation != crate::intel_gpu::Generation::LunarLake {
        return Err(RouteRefusal::NotLunarLake);
    }
    if !requested {
        return Err(RouteRefusal::NotRequested);
    }
    let ip = DisplayIp::read(io).map_err(RouteRefusal::Ip)?;
    if ip != DisplayIp::Xe2Lpd {
        return Err(RouteRefusal::Ip(IpError::Unqualified {
            ver: ip.ver(),
            rel: 0,
        }));
    }
    let dfsm = io.read32(SKL_DFSM);
    let conf = io.read32(0x70008);
    if dfsm == u32::MAX || conf == u32::MAX || !io.display_access_ok() {
        return Err(RouteRefusal::Ip(IpError::NoDevice));
    }
    if dfsm & DFSM_PIPE_A_DISABLE != 0 {
        return Err(RouteRefusal::PipeAFused);
    }
    if conf & (3 << 30) != 3 << 30 {
        return Err(RouteRefusal::PipeADark);
    }
    Ok(ip)
}

/// The probe's route decision for one Lunar Lake function: `true` only when
/// [`display_route`] admits the display. Without the option no register is
/// touched, so the headless profile's probe runs exactly as before; with it,
/// the decision reads BAR0 (`GMD_ID_DISPLAY`, `SKL_DFSM`, `TRANSCONF_A`)
/// and nothing else.
pub(crate) fn probe_route(
    device: &narf_bus::BusDevice,
    cap: &narf_capabilities::Cap<narf_bus::BusDeviceCap, narf_capabilities::Write>,
) -> bool {
    let lnl = crate::intel_gpu_gt::GtPlatform::from_pci(device.id.vendor, device.id.device)
        .is_some_and(|p| p.is_lnl());
    if !lnl || !requested(narf_boot::args()) {
        return false;
    }
    let generation = crate::intel_gpu::Generation::LunarLake;
    if narf_bus::pci::set_command(
        cap,
        device,
        narf_bus::pci::cmd::MEM_SPACE | narf_bus::pci::cmd::INTX_DISABLE,
    )
    .is_err()
    {
        return false;
    }
    // SAFETY: the PCI probe grants exclusive ownership of this function's
    // BAR0; an identical later mapping reuses the same typed VA.
    let Ok(bar) = (unsafe { narf_bus::bar::map_bar(device, 0) }) else {
        return false;
    };
    let route = display_route(generation, true, &crate::intel_gpu_edp::BarWindow(&bar));
    {
        use core::fmt::Write as _;
        let _ = writeln!(
            narf_console::Writer,
            "intel-gpu: Lunar Lake display route (PCI {:04x}:{:04x}): {:?}",
            device.id.vendor,
            device.id.device,
            route,
        );
    }
    route.is_ok()
}

/// `DUMMY_REG_OFFSET` of xe_mmio.c::mmio_flush_pending_writes.
pub(crate) const MMIO_FLUSH_DUMMY: u64 = 0x130030;

/// A display-20 view with Wa_15015404425 (xe_device_wa_oob.rules:
/// `PLATFORM(LUNARLAKE)`): xe_mmio.c::mmio_flush_pending_writes issues four
/// dummy writes before every MMIO read, display reads included.
pub(crate) struct Flushed<'a, M: MmioWindow + ?Sized>(pub(crate) &'a M);

impl<M: MmioWindow + ?Sized> MmioWindow for Flushed<'_, M> {
    fn display_access_ok(&self) -> bool {
        self.0.display_access_ok()
    }
    fn cx0_xe3(&self) -> bool {
        self.0.cx0_xe3()
    }
    fn cx0_c20_port_b(&self) -> bool {
        self.0.cx0_c20_port_b()
    }
    fn read32(&self, off: u64) -> u32 {
        for _ in 0..4 {
            self.0.write32(MMIO_FLUSH_DUMMY, 0);
        }
        self.0.read32(off)
    }
    fn write32(&self, off: u64, val: u32) {
        self.0.write32(off, val)
    }
}

/// The display-20 register view of the external route: [`Flushed`]'s
/// dummy writes before every read, and DDI A/B's PHY and AUX registers
/// relocated into the PICA block as on every display >= 20
/// (`__xe2lpd_port_idx`, `__xe2lpd_aux_ch_idx`,
/// [`crate::intel_gpu_xe3lpd::pica_port_reg`]). The display-14 Cx0 code
/// then addresses combo DDI B's C10 PHY and AUX where display 20 has them.
pub(crate) struct PicaFlushed<'a, M: MmioWindow + ?Sized>(pub(crate) &'a M);

impl<M: MmioWindow + ?Sized> MmioWindow for PicaFlushed<'_, M> {
    fn display_access_ok(&self) -> bool {
        self.0.display_access_ok()
    }
    fn cx0_xe3(&self) -> bool {
        self.0.cx0_xe3()
    }
    fn cx0_c20_port_b(&self) -> bool {
        self.0.cx0_c20_port_b()
    }
    fn read32(&self, off: u64) -> u32 {
        for _ in 0..4 {
            self.0.write32(MMIO_FLUSH_DUMMY, 0);
        }
        self.0
            .read32(crate::intel_gpu_xe3lpd::pica_port_reg(off).unwrap_or(off))
    }
    fn write32(&self, off: u64, val: u32) {
        self.0.write32(
            crate::intel_gpu_xe3lpd::pica_port_reg(off).unwrap_or(off),
            val,
        )
    }
}

/// The GGTT PAT index of a present firmware scanout PTE (xe_ggtt.c
/// `xelpg_ggtt_pte_flags`, used on Xe2: `XELPG_GGTT_PTE_PAT0` bit 52,
/// `XELPG_GGTT_PTE_PAT1` bit 53). `None` for an absent or unreadable entry.
pub(crate) const fn firmware_pte_pat(low: u32, high: u32) -> Option<u8> {
    if low == u32::MAX || high == u32::MAX || low & 1 == 0 {
        return None;
    }
    Some(((high >> 20) & 3) as u8)
}

/// The PAT index the display-20 console is mapped with: the firmware's own
/// lit surface's, which must be 0. The GT owner later programs Linux's PAT0
/// (`xe2_pat_table`: L4 uncached, non-coherent) beneath it, as Linux does
/// beneath an inherited plane; GEM flips use PAT3 only after the GT owner
/// programmed it.
pub(crate) const fn console_pat(firmware: Option<u8>) -> Option<u8> {
    match firmware {
        Some(0) => Some(0),
        _ => None,
    }
}

/// Whether the display route still holds Pipe A for its eDP panel (the claim
/// probe records after a successful [`takeover`]). The display-preserving GT
/// profile is admitted only beside that owner.
pub(crate) fn route_owns_pipe_a() -> bool {
    crate::intel_gpu_multipipe::pipe_owner(crate::intel_gpu_pipes::Pipe::A)
        == Some(crate::intel_gpu_multipipe::PipeOwner {
            ddi: crate::intel_gpu_ddi::Ddi::A,
            used_for: crate::intel_gpu_multipipe::PipeUse::InternalPanel,
        })
}

/// The display-20 owned Pipe-A modeset, through the display-14
/// orchestrator dispatched on Xe2_LPD. Refused read-only unless the
/// hardware reports display 20.00: the generation alone never selects it
/// ([`crate::intel_gpu_modeset::modeset_display`] keeps refusing Lunar
/// Lake).
pub(crate) fn modeset<M: MmioWindow + ?Sized>(
    mmio: &M,
    fb: &crate::intel_gpu_modeset::Framebuffer,
    mode: Option<&crate::intel_gpu_modeset::Mode>,
) -> Result<crate::intel_gpu_modeset::Mode, crate::intel_gpu_modeset::ModesetError> {
    if DisplayIp::read(mmio) != Ok(DisplayIp::Xe2Lpd) {
        return Err(crate::intel_gpu_modeset::ModesetError::UnsupportedGeneration);
    }
    let mut ms = crate::intel_gpu_modeset_xelpg::XeLpgModeset::new(mmio, XeLpgPort::A)
        .with_display_ip(DisplayIp::Xe2Lpd);
    match mode {
        Some(mode) => ms.modeset_fixed(fb, mode),
        None => ms.modeset(fb, None),
    }
}

/// Take over the firmware-lit Pipe A at its current surface
/// (`takeover_display`'s shape), running the display-20 modeset at the
/// panel's EDID mode.
pub(crate) fn takeover<M: MmioWindow + ?Sized>(mmio: &M) -> Option<crate::intel_gpu_modeset::Mode> {
    use crate::intel_gpu_pipes::{
        Pipe, PIPECONF_ENABLE, PIPECONF_OFFSET, PLANE_PRIMARY_OFFSET, PLANE_STRIDE_OFFSET,
        PLANE_SURF_OFFSET,
    };
    let pipe_base = Pipe::A.base();
    let conf = mmio.read32(pipe_base + PIPECONF_OFFSET);
    if conf == u32::MAX || conf & PIPECONF_ENABLE == 0 {
        return None;
    }
    let plane_base = pipe_base + PLANE_PRIMARY_OFFSET;
    let surf = mmio.read32(plane_base + PLANE_SURF_OFFSET);
    let stride = mmio.read32(plane_base + PLANE_STRIDE_OFFSET);
    if surf == u32::MAX || stride == u32::MAX {
        return None;
    }
    let fb = crate::intel_gpu_modeset::Framebuffer {
        phys_addr: u64::from(surf & !0xFFF),
        stride_bytes: stride.checked_mul(64)?,
        format: crate::intel_gpu_modeset::PixelFormat::Xrgb8888,
    };
    modeset(mmio, &fb, None).ok()
}

/// The route's probe-time modeset window (§17 10.5): eDP panel power
/// sequencing on `pps`, `light` (production: [`takeover`]) on `mode`, and
/// the PPS backlight gate once the panel is lit. Every read in either window
/// follows Wa_15015404425's four dummy writes, as every Lunar Lake read does
/// in xe (xe_mmio.c::xe_mmio_read32 → `mmio_flush_pending_writes`); `mode`
/// is [`PicaFlushed`], so the panel's DDI A PHY and AUX registers are the
/// PICA block's, as on every display >= 20 (`__xe2lpd_port_idx`). `Err` is a
/// panel power failure, with nothing lit; `Ok(None)` a refused takeover.
/// The route decision before it ([`display_route`]) stays read-only.
pub(crate) fn probe_window<P, M, T>(
    pps: &P,
    mode: &M,
    light: impl FnOnce(&PicaFlushed<'_, M>) -> Option<T>,
) -> Result<Option<T>, crate::intel_gpu_edp::PpsError>
where
    P: MmioWindow + ?Sized,
    M: MmioWindow + ?Sized,
{
    let pps = Flushed(pps);
    let mut sequencer = crate::intel_gpu_edp::PanelPowerSequencer::new(&pps);
    sequencer.init_registers();
    sequencer.power_on()?;
    let lit = light(&PicaFlushed(mode));
    if lit.is_some() {
        let _ = sequencer.backlight_on();
    }
    Ok(lit)
}

// ── CDCLK and MDCLK ──────────────────────────────────────────────

const fn rung(cdclk_khz: u32, ratio: u32, waveform: u16) -> Rung {
    Rung {
        cdclk_khz,
        ratio,
        waveform,
    }
}

/// `xe2lpd_cdclk_table` (38.4 MHz reference).
pub(crate) const CDCLK_TABLE: [Rung; 21] = [
    rung(153_600, 16, 0xaaaa),
    rung(172_800, 16, 0xad5a),
    rung(192_000, 16, 0xb6b6),
    rung(211_200, 16, 0xdbb6),
    rung(230_400, 16, 0xeeee),
    rung(249_600, 16, 0xf7de),
    rung(268_800, 16, 0xfefe),
    rung(288_000, 16, 0xfffe),
    rung(307_200, 16, 0xffff),
    rung(330_000, 25, 0xdbb6),
    rung(360_000, 25, 0xeeee),
    rung(390_000, 25, 0xf7de),
    rung(420_000, 25, 0xfefe),
    rung(450_000, 25, 0xfffe),
    rung(480_000, 25, 0xffff),
    rung(487_200, 29, 0xfefe),
    rung(522_000, 29, 0xfffe),
    rung(556_800, 29, 0xffff),
    rung(571_200, 34, 0xfefe),
    rung(612_000, 34, 0xfffe),
    rung(652_800, 34, 0xffff),
];

/// `MDCLK_SOURCE_SEL_CDCLK_PLL` (`CDCLK_CTL` bit 25), which
/// `bxt_cdclk_ctl` writes in place of the decimal field on display >= 20.
pub(crate) const MDCLK_SOURCE_SEL_CDCLK_PLL: u32 = 1 << 25;
/// `MBUS_TRANSLATION_THROTTLE_MIN_MASK` (display 20–34).
pub(crate) const MBUS_THROTTLE_MASK: u32 = 7 << 13;
/// `DBUF_MIN_TRACKER_STATE_SERVICE_MASK`.
pub(crate) const DBUF_MIN_TRACKER_MASK: u32 = 7 << 16;

/// `intel_mdclk_cdclk_ratio` with the MDCLK sourced from the CDCLK PLL:
/// `DIV_ROUND_UP(vco, cdclk)`.
pub(crate) fn mdclk_cdclk_ratio(r: Rung) -> u32 {
    (r.ratio * crate::intel_gpu_xelpg_cdclk::REF_KHZ).div_ceil(r.cdclk_khz)
}

/// `MBUS_TRANSLATION_THROTTLE_MIN(ratio - 1)`.
#[cfg(any(test, feature = "kernel-test"))]
pub(crate) fn mbus_throttle(ratio: u32) -> u32 {
    (ratio.saturating_sub(1) << 13) & MBUS_THROTTLE_MASK
}

/// `DBUF_MIN_TRACKER_STATE_SERVICE(ratio - 1)`, the ratio doubled when the
/// MBUS is joined.
#[cfg(any(test, feature = "kernel-test"))]
pub(crate) fn dbuf_min_tracker(ratio: u32, joined: bool) -> u32 {
    dbuf_min_tracker_ip(DisplayIp::Xe2Lpd, ratio, joined)
}

/// `intel_dbuf_mdclk_cdclk_ratio_update`'s `MBUS_CTL` field for `ip`:
/// `XE3P_MBUS_TRANSLATION_THROTTLE_MIN_MASK` (16:13) on display >= 35,
/// `MBUS_TRANSLATION_THROTTLE_MIN_MASK` (15:13) on display 20-34.
pub(crate) const fn mbus_throttle_mask(ip: DisplayIp) -> u32 {
    if ip.is_display35() {
        crate::intel_gpu_xelpg_cdclk::NOVA_LAKE_MBUS_THROTTLE_MASK
    } else {
        MBUS_THROTTLE_MASK
    }
}

/// The `DBUF_CTL_S` minimum tracker for `ip`:
/// `XE3P_DBUF_MIN_TRACKER_STATE_SERVICE_MASK` (20:16) on display >= 35,
/// `DBUF_MIN_TRACKER_STATE_SERVICE_MASK` (18:16) before.
pub(crate) const fn dbuf_min_tracker_mask(ip: DisplayIp) -> u32 {
    if ip.is_display35() {
        crate::intel_gpu_xelpg_cdclk::NOVA_LAKE_DBUF_MIN_TRACKER_MASK
    } else {
        DBUF_MIN_TRACKER_MASK
    }
}

/// [`mbus_throttle`] in `ip`'s field.
pub(crate) fn mbus_throttle_ip(ip: DisplayIp, ratio: u32) -> u32 {
    (ratio.saturating_sub(1) << 13) & mbus_throttle_mask(ip)
}

/// [`dbuf_min_tracker`] in `ip`'s field.
pub(crate) fn dbuf_min_tracker_ip(ip: DisplayIp, ratio: u32, joined: bool) -> u32 {
    let ratio = if joined { ratio * 2 } else { ratio };
    (ratio.saturating_sub(1) << 16) & dbuf_min_tracker_mask(ip)
}

/// `DBUF_CTL_S(slice)` on display 20 over `old`: the power request for
/// `enabled` and the MDCLK minimum tracker at `ratio`. The tracker state
/// service field (23:19) is preserved: Linux programs it only on display
/// 12 and DG2 (`gen12_dbuf_slices_config`).
pub(crate) fn dbuf_ctl(
    ip: DisplayIp,
    slice: usize,
    old: u32,
    enabled: u8,
    ratio: u32,
    joined: bool,
) -> u32 {
    let request = if enabled & (1 << slice) != 0 {
        1 << 31
    } else {
        0
    };
    (old & !((1 << 31) | (1 << 30) | dbuf_min_tracker_mask(ip)))
        | request
        | dbuf_min_tracker_ip(ip, ratio, joined)
}

/// `pipe_mbus_dbox_ctl` for display 20: the display >= 14 credits without
/// the 14.00-only `MBUS_DBOX_BW_*CREDITS_MTL` field.
pub(crate) fn dbox(joined: bool) -> u32 {
    let mut v = 2 << 5; // I_CREDIT(2)
    v |= (16 << 20) | (1 << 17) | (1 << 16); // B2B max 16, delay 1, regulate
    v |= if joined { 12 } else { 8 }; // A_CREDIT
    v | (0xa << 8) // B_CREDIT
}

/// `intel_dbuf_mdclk_cdclk_ratio_update` on display 20 for `target`:
/// read-modify-write the MBUS throttle and every slice's minimum tracker.
/// Every write is read back.
#[cfg(any(test, feature = "kernel-test"))]
pub(crate) fn program_mdclk_ratio(
    io: &(impl MmioWindow + ?Sized),
    target: Rung,
    joined: bool,
) -> Result<(), IpError> {
    program_mdclk_ratio_ip(io, DisplayIp::Xe2Lpd, target, joined)
}

/// [`program_mdclk_ratio`] in `ip`'s throttle and tracker fields.
pub(crate) fn program_mdclk_ratio_ip(
    io: &(impl MmioWindow + ?Sized),
    ip: DisplayIp,
    target: Rung,
    joined: bool,
) -> Result<(), IpError> {
    let (throttle_mask, tracker_mask) = (mbus_throttle_mask(ip), dbuf_min_tracker_mask(ip));
    let ratio = mdclk_cdclk_ratio(target);
    let read = |r| {
        let v = io.read32(r);
        if v == u32::MAX || !io.display_access_ok() {
            Err(IpError::NoDevice)
        } else {
            Ok(v)
        }
    };
    let mbus = crate::intel_gpu_xelpg_dbuf::MBUS_CTL;
    let value = (read(mbus)? & !throttle_mask) | mbus_throttle_ip(ip, ratio);
    io.write32(mbus, value);
    if read(mbus)? & throttle_mask != value & throttle_mask {
        return Err(IpError::NoDevice);
    }
    for r in crate::intel_gpu_xelpg_dbuf::DBUF_CTL {
        let old = read(r)?;
        let value = (old & !(tracker_mask | (1 << 30))) | dbuf_min_tracker_ip(ip, ratio, joined);
        io.write32(r, value);
        if read(r)? & tracker_mask != value & tracker_mask {
            return Err(IpError::NoDevice);
        }
    }
    Ok(())
}

/// The inherited (raise-only) display-20 CDCLK floor: `bxt_set_cdclk` from
/// the current clock to the first `xe2lpd_cdclk_table` rung at or above
/// `floor_khz`, followed by the MDCLK ratio (raising programs it after the
/// clock) with the current MBUS join. A faster acknowledged clock is kept.
#[allow(dead_code)]
pub(crate) fn raise_cdclk_floor(
    io: &(impl MmioWindow + ?Sized),
    floor_khz: u32,
) -> Result<(), crate::intel_gpu_xelpg_cdclk::CdclkError> {
    raise_cdclk_floor_ip(io, DisplayIp::Xe2Lpd, floor_khz)
}

/// [`raise_cdclk_floor`] on `ip` (display 20 or 30: both take the MDCLK
/// ratio after a raise in `bxt_set_cdclk`).
pub(crate) fn raise_cdclk_floor_ip(
    io: &(impl MmioWindow + ?Sized),
    ip: DisplayIp,
    floor_khz: u32,
) -> Result<(), crate::intel_gpu_xelpg_cdclk::CdclkError> {
    use crate::intel_gpu_xelpg_cdclk::{self as cdclk, CdclkError};
    if !ip.xe2_plus() {
        return Err(CdclkError::Readback);
    }
    let current = cdclk::Current::read_ip(io, ip)?;
    if current.known.is_some() && floor_khz <= current.actual_khz {
        return Ok(());
    }
    let target =
        cdclk::calc_cdclk_ip(ip, floor_khz.max(current.actual_khz)).ok_or(CdclkError::Readback)?;
    cdclk::program_ip(io, ip, &current, target)?;
    let joined = io.read32(crate::intel_gpu_xelpg_dbuf::MBUS_CTL);
    if joined == u32::MAX {
        return Err(CdclkError::NoDevice);
    }
    program_mdclk_ratio_ip(io, ip, target, joined & (1 << 31) != 0)
        .map_err(|_| CdclkError::Readback)
}

// ── Package C latency ────────────────────────────────────────────

/// `LNL_PKG_C_LATENCY`.
pub(crate) const PKG_C_LATENCY: u64 = 0x46460;
/// `LNL_PKG_C_LATENCY_MASK` (12:0): its all-ones value is "no latency".
pub(crate) const PKG_C_LATENCY_MASK: u32 = 0x1fff;

/// `intel_program_dpkgc_latency` for the pipes `linetimes` lists (each a
/// `WM_LINETIME` value, 1/8 µs; none means no active pipe), with the
/// adjusted `latency` levels. No flip queue is used, so the added wake time
/// is zero (and Wa_22020432604 folds it into the latency anyway).
pub(crate) fn pkgc_latency(
    latency: &crate::intel_gpu_xelpg_wm::Latency,
    linetimes: &[u32],
) -> Option<u32> {
    // skl_watermark_max_latency(display, 1)
    let max_latency = latency.levels[1..]
        .iter()
        .rev()
        .copied()
        .find(|l| *l != 0)
        .map_or(0, u32::from);
    // pkgc_max_linetime: DIV_ROUND_UP(crtc_state->linetime, 8).
    let max_linetime = linetimes.iter().map(|l| l.div_ceil(8)).max().unwrap_or(0);
    let value = if max_linetime == 0 || max_latency == 0 {
        PKG_C_LATENCY_MASK
    } else {
        // Wa_22020299601: a multiple of the pipeline time.
        max_latency.div_ceil(max_linetime) * max_linetime
    };
    (value <= PKG_C_LATENCY_MASK).then_some(value)
}

/// Write `LNL_PKG_C_LATENCY` (added wake time zero) and read it back.
pub(crate) fn program_pkgc_latency(
    io: &(impl MmioWindow + ?Sized),
    value: u32,
) -> Result<(), IpError> {
    if value > PKG_C_LATENCY_MASK {
        return Err(IpError::NoDevice);
    }
    io.write32(PKG_C_LATENCY, value);
    let back = io.read32(PKG_C_LATENCY);
    if back == u32::MAX || !io.display_access_ok() || back != value {
        return Err(IpError::NoDevice);
    }
    Ok(())
}

// ── DMC ──────────────────────────────────────────────────────────

/// `DMC_PATH(xe2lpd)`, the container the display-20 DC service acquires.
pub(crate) const XE2LPD_DMC_FIRMWARE: &str = "i915/xe2lpd_dmc.bin";
/// `XE2LPD_DMC_MAX_FW_SIZE`.
pub(crate) const XE2LPD_DMC_MAX_FW_SIZE: usize = 0x8000;
/// `DMC_FQ_W2_PTS_CFG_SEL` and the value `intel_dmc_load_program` writes on
/// display >= 20 (each pipe's DMC selects its own pipe).
pub(crate) const DMC_FQ_W2_PTS_CFG_SEL: u64 = 0x8f240;
pub(crate) const W2_PTS_CONFIG: u32 = (3 << 24) | (2 << 16) | (1 << 8);
/// `PIPEDMC_INTERRUPT(pipe)` / `PIPEDMC_INTERRUPT_MASK(pipe)` (lnl+).
pub(crate) const fn pipedmc_interrupt(pipe: u32) -> u64 {
    0x5f190 + 0x400 * pipe as u64
}
pub(crate) const fn pipedmc_interrupt_mask(pipe: u32) -> u64 {
    0x5f194 + 0x400 * pipe as u64
}
/// `pipedmc_interrupt_mask`: FLIPQ_PROG_DONE | GTT_FAULT | ATS_FAULT
/// (PIPEDMC_ERROR stays off, as the pinned tree leaves it).
pub(crate) const PIPEDMC_IRQS: u32 = (1 << 3) | (1 << 1) | 1;
/// `pipedmc_interrupt_mask` for display >= 35 (Linux 7.4-rc4):
/// `PIPEDMC_FLIPQ_PROG_DONE | PIPEDMC_ERROR`, without the GTT and ATS fault
/// bits.
pub(crate) const PIPEDMC_IRQS_XE3PLPD: u32 = (1 << 3) | (1 << 2);

/// The pipe-DMC interrupts a container's platform arms: display 35 takes
/// [`PIPEDMC_IRQS_XE3PLPD`], display 20/30 keep the pinned [`PIPEDMC_IRQS`].
pub(crate) const fn pipedmc_interrupt_bits(platform: crate::intel_gpu_dmc::DmcPlatform) -> u32 {
    match platform {
        crate::intel_gpu_dmc::DmcPlatform::Xe3pLpd => PIPEDMC_IRQS_XE3PLPD,
        _ => PIPEDMC_IRQS,
    }
}
/// `intel_flipq_reset` registers for `pipe`, in source write order:
/// `PIPEDMC_FQ_CTRL`, `SCANLINECMPLOWER`, `SCANLINECMPUPPER`, then
/// `FPQ_HP` and `FPQ_CHP` of each of the five flip queues, then
/// `FPQ_ATOMIC_TP`.
pub(crate) const fn flipq_reset_registers(pipe: u32) -> [u64; 14] {
    let p = 0x400 * pipe as u64;
    // _PICK_EVEN_2RANGES(fq_id, INTEL_FLIPQ_PLANE_3, FPQ1, FPQ2, FPQ3, FPQ4)
    [
        0x5f078 + p,
        0x5f120 + p,
        0x5f124 + p,
        0x5f128 + p,
        0x5f130 + p,
        0x5f138 + p,
        0x5f140 + p,
        0x5f168 + p,
        0x5f170 + p,
        0x5f174 + p,
        0x5f17c + p,
        0x5f180 + p,
        0x5f188 + p,
        0x5f0a0 + p,
    ]
}

fn flipq_reset(io: &(impl MmioWindow + ?Sized), pipe: u32) {
    for r in flipq_reset_registers(pipe) {
        io.write32(r, 0);
    }
}

/// The display >= 20 half of `intel_dmc_enable_pipe` that precedes
/// `PIPEDMC_ENABLE_MTL`: reset the flip queue, clear and unmask the pipe
/// DMC interrupts `irqs` ([`pipedmc_interrupt_bits`]).
pub(crate) fn pipe_dmc_enable_prologue(io: &(impl MmioWindow + ?Sized), pipe: u32, irqs: u32) {
    flipq_reset(io, pipe);
    io.write32(pipedmc_interrupt(pipe), irqs);
    io.write32(pipedmc_interrupt_mask(pipe), !irqs);
}

/// The display >= 20 half of `intel_dmc_disable_pipe` that follows the
/// `PIPEDMC_ENABLE_MTL` clear: mask and clear the pipe DMC interrupts
/// `irqs`, then reset the flip queue.
pub(crate) fn pipe_dmc_disable_epilogue(io: &(impl MmioWindow + ?Sized), pipe: u32, irqs: u32) {
    io.write32(pipedmc_interrupt_mask(pipe), !0);
    io.write32(pipedmc_interrupt(pipe), irqs);
    flipq_reset(io, pipe);
}

// ── PICA power well (Type-C) ─────────────────────────────────────

/// `XE2LPD_PICA_PW_CTL` and its request/status bits.
pub(crate) const PICA_PW_CTL: u64 = 0x16fe04;
pub(crate) const PICA_POWER_REQUEST: u32 = 1 << 31;
pub(crate) const PICA_POWER_STATUS: u32 = 1 << 30;

fn wait(
    io: &(impl MmioWindow + ?Sized),
    r: u64,
    mask: u32,
    want: u32,
    us: u64,
) -> Result<(), IpError> {
    let mut lost = false;
    let done = narf_scheduler::responsive_spin_until(
        || {
            let v = io.read32(r);
            lost = v == u32::MAX || !io.display_access_ok();
            lost || v & mask == want
        },
        narf_time::Deadline::after_us(us),
    );
    if lost || !done {
        Err(IpError::NoDevice)
    } else {
        Ok(())
    }
}

/// `xe2lpd_pica_power_well_enable`: request, then status within 1 ms.
pub(crate) fn pica_enable(io: &(impl MmioWindow + ?Sized)) -> Result<(), IpError> {
    io.write32(PICA_PW_CTL, PICA_POWER_REQUEST);
    wait(io, PICA_PW_CTL, PICA_POWER_STATUS, PICA_POWER_STATUS, 1_000)
}

/// `xe2lpd_pica_power_well_disable`: clear, then status off within 1 ms.
pub(crate) fn pica_disable(io: &(impl MmioWindow + ?Sized)) -> Result<(), IpError> {
    io.write32(PICA_PW_CTL, 0);
    wait(io, PICA_PW_CTL, PICA_POWER_STATUS, 0, 1_000)
}

// ── D2D link ─────────────────────────────────────────────────────

/// `mtl_ddi_enable_d2d` on `ip`: set the enable bit, wait 100 µs for the
/// state bit.
pub(crate) fn enable_d2d(
    io: &(impl MmioWindow + ?Sized),
    ip: DisplayIp,
    port: XeLpgPort,
) -> Result<(), IpError> {
    let (reg, enable, state) = ip.d2d(port);
    enable_d2d_at(io, reg, enable, state)
}

fn enable_d2d_at(
    io: &(impl MmioWindow + ?Sized),
    reg: u64,
    enable: u32,
    state: u32,
) -> Result<(), IpError> {
    let v = io.read32(reg);
    if v == u32::MAX || !io.display_access_ok() {
        return Err(IpError::NoDevice);
    }
    io.write32(reg, v | enable);
    wait(io, reg, state, state, 100)
}

/// Display >= 20 `DDI_BUF_CTL` D2D owner, also used by the disconnected
/// exact Nova profile without constructing an operational [`DisplayIp`].
pub(crate) fn enable_d2d_xe2_plus(
    io: &(impl MmioWindow + ?Sized),
    port: XeLpgPort,
) -> Result<(), IpError> {
    enable_d2d_at(
        io,
        ddi_buf_ctl(port),
        DDI_BUF_D2D_LINK_ENABLE,
        DDI_BUF_D2D_LINK_STATE,
    )
}

/// `mtl_ddi_disable_d2d` on `ip`: clear the enable bit, then wait 100 µs
/// for the state bit to clear. Display 14 owns the link in `PORT_BUF_CTL1`;
/// display 20 and 30 own it in `DDI_BUF_CTL`.
pub(crate) fn disable_d2d(
    io: &(impl MmioWindow + ?Sized),
    ip: DisplayIp,
    port: XeLpgPort,
) -> Result<(), IpError> {
    let (reg, enable, state) = ip.d2d(port);
    disable_d2d_at(io, reg, enable, state)
}

fn disable_d2d_at(
    io: &(impl MmioWindow + ?Sized),
    reg: u64,
    enable: u32,
    state: u32,
) -> Result<(), IpError> {
    let v = io.read32(reg);
    if v == u32::MAX || !io.display_access_ok() {
        return Err(IpError::NoDevice);
    }
    io.write32(reg, v & !enable);
    wait(io, reg, state, 0, 100)
}

/// Display >= 20 `DDI_BUF_CTL` D2D release for an exact non-`DisplayIp`
/// owner such as disconnected Nova.
pub(crate) fn disable_d2d_xe2_plus(
    io: &(impl MmioWindow + ?Sized),
    port: XeLpgPort,
) -> Result<(), IpError> {
    disable_d2d_at(
        io,
        ddi_buf_ctl(port),
        DDI_BUF_D2D_LINK_ENABLE,
        DDI_BUF_D2D_LINK_STATE,
    )
}

#[cfg(any(test, feature = "kernel-test"))]
#[path = "intel_gpu_xe2lpd_tests.rs"]
pub(crate) mod tests;

#[cfg(any(test, feature = "kernel-test"))]
#[path = "intel_gpu_xe2lpd_gt_tests.rs"]
pub(crate) mod gt_tests;
