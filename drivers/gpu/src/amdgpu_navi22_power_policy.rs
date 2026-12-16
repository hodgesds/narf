// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Discrete RDNA2 power-saving policy. Linux enables GFXOFF, GC/hub clock and
//! power gating, memory/fabric DPM and deep sleep on sienna_cichlid by
//! default (`amdgpu_pp_feature_mask`, `adev->cg_flags`/`pg_flags` in nv.c,
//! `sienna_cichlid_init_allowed_features`). This module states, as types,
//! what each feature needs from display admission and from the driver, and
//! asks only what Linux's ordering implies:
//! * deep sleep (DS_*, GFX ULV, FW_DSTATE), MMHUB/ATHUB power gating and
//!   FCLK DPM are in the allowed mask `smu_smc_hw_setup` enables at SMU
//!   hw_init, before DC exists: no display prerequisite. DS_LCLK follows
//!   `amdgpu_device_should_use_aspm`.
//! * UCLK switching moves the floor `dcn3_update_clocks` derives from DML's
//!   DRAM clock change support, with DC's watermark ranges installed.
//! * hub clock gating runs at late init, after `dcn30_init_hw` sent the
//!   watermark ranges (`notify_wm_ranges`).
//! * GFXOFF and GC clock gating need the driver's GC-side readiness.
//!
//! `Policy::new()`/`Default` disable every feature and `request` refuses
//! everything (`HARDWARE_VALIDATED` is false). A gate opens only through
//! [`Policy::request_opted_in`] with an [`OptIn`] from `amdgpu.rdna2_pg=`;
//! when that argument is absent the boot uses
//! `amdgpu_rdna2::options::DEFAULT_POWER_SAVING` (every feature) as an
//! implicit opt-in, and `amdgpu.rdna2_pg=none` opts out. The deep-sleep,
//! hub power-gating and GFXOFF bits of that opt-in also go into the SMU
//! hw_init mask (`BootPolicy::with_init`), as in Linux; GFXOFF is only
//! allowed once the GFXOFF controller starts. Either way every
//! display-admission and driver prerequisite still applies; only the
//! hardware-validation facts (`HARDWARE_VALIDATED`, `recovery_validated`)
//! are waived. The sequences
//! that then run live in `amdgpu_navi22_gating` (clock gating),
//! `amdgpu_navi22_gfxoff` (GFXOFF), the SMU owner (feature bits) and
//! `amdgpu_dcn30_watermarks` (the PMFW watermark table).
//!
//! `Smu::enable_display_power` (UCLK/FCLK/SOCCLK/DCEFCLK DPM) is the DCN
//! owner's own, separately contracted path and is not driven from here.

/// Bits of smu11_driver_if_sienna_cichlid.h FEATURE_*_BIT.
const fn bit(n: u32) -> u64 {
    1 << n
}
pub const SMU_DPM_UCLK: u64 = bit(3); // linux-lit: 3=FEATURE_DPM_UCLK_BIT
pub const SMU_DPM_FCLK: u64 = bit(4); // linux-lit: 4=FEATURE_DPM_FCLK_BIT
pub const SMU_DPM_SOCCLK: u64 = bit(5); // linux-lit: 5=FEATURE_DPM_SOCCLK_BIT
pub const SMU_MEM_VDDCI_SCALING: u64 = bit(10); // linux-lit: 10=FEATURE_MEM_VDDCI_SCALING_BIT
pub const SMU_MEM_MVDD_SCALING: u64 = bit(11); // linux-lit: 11=FEATURE_MEM_MVDD_SCALING_BIT
/// DS_GFXCLK, DS_SOCCLK, DS_FCLK, DS_LCLK, DS_DCEFCLK, DS_UCLK, GFX_ULV and
/// FW_DSTATE: every idle power-down state in Linux's init mask. DS_LCLK is
/// allowed only where Linux's is ([`SMU_DS_LCLK`]).
// linux-lit: 12=FEATURE_DS_GFXCLK_BIT; 13=FEATURE_DS_SOCCLK_BIT; 14=FEATURE_DS_FCLK_BIT; 15=FEATURE_DS_LCLK_BIT; 16=FEATURE_DS_DCEFCLK_BIT; 17=FEATURE_DS_UCLK_BIT; 18=FEATURE_GFX_ULV_BIT; 19=FEATURE_FW_DSTATE_BIT
pub const SMU_DEEP_SLEEP: u64 =
    bit(12) | bit(13) | bit(14) | bit(15) | bit(16) | bit(17) | bit(18) | bit(19);
/// The deep-sleep bit `sienna_cichlid_init_allowed_features` allows only
/// when `amdgpu_device_should_use_aspm`: the GPU's link runs ASPM.
pub const SMU_DS_LCLK: u64 = bit(15); // linux-lit: 15=FEATURE_DS_LCLK_BIT
pub const SMU_GFXOFF: u64 = bit(20); // linux-lit: 20=FEATURE_GFXOFF_BIT
pub const SMU_BACO: u64 = bit(21); // linux-lit: 21=FEATURE_BACO_BIT
pub const SMU_MM_DPM_PG: u64 = bit(22); // linux-lit: 22=FEATURE_MM_DPM_PG_BIT
/// MMHUB_PG, ATHUB_PG.
// linux-lit: 40=FEATURE_MMHUB_PG_BIT; 41=FEATURE_ATHUB_PG_BIT
pub const SMU_HUB_PG: u64 = bit(40) | bit(41);

/// Policy switches the SMU/RLC could flip once admitted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Feature {
    /// GC power-off between submissions (`smu_v11_0_gfx_off_control`).
    GfxOff,
    /// MMHUB/ATHUB/HDP/IH/SDMA/SMUIO clock gating (nv.c cg_flags): the
    /// non-GC IP blocks of `amdgpu_device_set_cg_state`.
    ClockGating,
    /// MMHUB/ATHUB power gating (`FEATURE_MMHUB_PG/ATHUB_PG`).
    HubPowerGating,
    /// UCLK switching (`FEATURE_DPM_UCLK` with VDDCI/MVDD scaling): the UCLK
    /// floor drops to the admitted one.
    MemoryDpm,
    /// FCLK switching (`FEATURE_DPM_FCLK`). The DPM runs from cold boot, as
    /// in Linux's init mask, and DC never sets an FCLK floor
    /// (`dcn3_update_clocks`), so admitting it moves no floor.
    FabricDpm,
    /// DS_* clocks, GFX ULV and FW_DSTATE.
    DeepSleep,
    /// GC MGCG/CGCG/CGLS/3D CGCG (`gfx_v10_0_update_gfx_clock_gating`).
    /// GC-internal: display fetch does not pass through GC.
    GfxClockGating,
}
pub const FEATURES: [Feature; 7] = [
    Feature::GfxOff,
    Feature::ClockGating,
    Feature::HubPowerGating,
    Feature::MemoryDpm,
    Feature::FabricDpm,
    Feature::DeepSleep,
    Feature::GfxClockGating,
];

/// What the display owner certifies for the current configuration (DML30
/// mode support plus programmed state). Produced only by the DCN owner.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DisplayAdmission {
    /// Streams the admission covers; zero means all pipes are retired.
    pub active_streams: u8,
    /// DML `DRAMClockChangeSupport` (UCLK switch inside vblank or none).
    pub dram_clock_change: bool,
    /// HUBBUB watermark sets A-D and the PMFW `TABLE_WATERMARKS` installed
    /// (`smu_set_watermarks_for_clock_ranges`).
    pub watermarks: bool,
    /// The UCLK hard minimum the admitted plan needs (MHz).
    pub min_uclk_mhz: u16,
}

/// Driver-side prerequisites, independent of display.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DriverReadiness {
    /// Every GC register access is GFXOFF-safe (`amdgpu_gfx_off_ctrl`
    /// around MMIO, KIQ/RLCG paths), including TDR sampling.
    pub gfxoff_safe_gc_access: bool,
    /// RLC safe-mode entry/exit around CG programming.
    pub rlc_safe_mode: bool,
    /// Hang recovery has been hardware-validated (gating complicates it).
    pub recovery_validated: bool,
    /// `amdgpu_device_should_use_aspm`: DS_LCLK may run.
    pub aspm: bool,
}

/// What one feature needs before it may be allowed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Requirement {
    pub feature: Feature,
    /// SMU feature bits it would add to the allowed mask.
    pub smu_bits: u64,
    pub needs_watermarks: bool,
    pub needs_dram_clock_change: bool,
    pub needs_gfxoff_safe_access: bool,
    pub needs_rlc_safe_mode: bool,
}
pub const fn requirement(feature: Feature) -> Requirement {
    let none = Requirement {
        feature,
        smu_bits: 0,
        needs_watermarks: false,
        needs_dram_clock_change: false,
        needs_gfxoff_safe_access: false,
        needs_rlc_safe_mode: false,
    };
    match feature {
        // GC-internal: display fetch goes through MMHUB, not GC, but every
        // driver GC access must tolerate the powered-off state.
        Feature::GfxOff => Requirement {
            smu_bits: SMU_GFXOFF,
            needs_gfxoff_safe_access: true,
            needs_rlc_safe_mode: true,
            ..none
        },
        // Linux gates the hubs at late init, after `dcn30_init_hw` sent DC's
        // watermark ranges.
        Feature::ClockGating => Requirement {
            needs_watermarks: true,
            needs_rlc_safe_mode: true,
            ..none
        },
        // In Linux's init mask, enabled at SMU hw_init before DC exists:
        // Linux asks nothing of display admission for it.
        Feature::HubPowerGating => Requirement {
            smu_bits: SMU_HUB_PG,
            ..none
        },
        // `dcn3_update_clocks`: the UCLK floor follows DML's DRAM clock
        // change support.
        Feature::MemoryDpm => Requirement {
            smu_bits: SMU_DPM_UCLK | SMU_MEM_VDDCI_SCALING | SMU_MEM_MVDD_SCALING,
            needs_watermarks: true,
            needs_dram_clock_change: true,
            ..none
        },
        Feature::FabricDpm => Requirement {
            smu_bits: SMU_DPM_FCLK,
            ..none
        },
        // As hub power gating. Linux allows every DS_* whether or not DC
        // runs stutter (`PP_STUTTER_MODE` only switches DCN self-refresh).
        Feature::DeepSleep => Requirement {
            smu_bits: SMU_DEEP_SLEEP,
            ..none
        },
        Feature::GfxClockGating => Requirement {
            needs_rlc_safe_mode: true,
            ..none
        },
    }
}

/// Features the operator opted into with `amdgpu.rdna2_pg=a,b,...`
/// (tokens `gfxoff`, `cg`, `gfxcg`, `hubpg`, `memdpm`, `fclkdpm`, `ds`, and
/// `wm` for the PMFW watermark table). Absent or unparsable: nothing.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct OptIn {
    features: u8,
    /// Upload the PMFW `TABLE_WATERMARKS` (`dcn3_notify_wm_ranges`).
    pub watermarks: bool,
}
impl OptIn {
    pub const NONE: Self = Self {
        features: 0,
        watermarks: false,
    };
    /// Parse the boot argument's value. Any unknown or empty token rejects
    /// the whole list, so a typo never enables a different feature set.
    pub fn parse(value: Option<&str>) -> Self {
        let Some(value) = value else {
            return Self::NONE;
        };
        let mut optin = Self::NONE;
        for token in value.split(',') {
            let feature = match token.trim() {
                "gfxoff" => Feature::GfxOff,
                "cg" => Feature::ClockGating,
                "gfxcg" => Feature::GfxClockGating,
                "hubpg" => Feature::HubPowerGating,
                "memdpm" => Feature::MemoryDpm,
                "fclkdpm" => Feature::FabricDpm,
                "ds" => Feature::DeepSleep,
                "wm" => {
                    optin.watermarks = true;
                    continue;
                }
                _ => return Self::NONE,
            };
            optin.features |= 1 << feature as u8;
        }
        optin
    }
    pub fn contains(self, feature: Feature) -> bool {
        self.features & 1 << feature as u8 != 0
    }
    pub fn is_empty(self) -> bool {
        self.features == 0 && !self.watermarks
    }
    /// This opt-in with `feature` added or removed.
    pub fn with(mut self, feature: Feature, on: bool) -> Self {
        if on {
            self.features |= 1 << feature as u8;
        } else {
            self.features &= !(1 << feature as u8);
        }
        self
    }
    /// The PMFW bits of the opted-in features (`pp_features` view).
    pub fn smu_bits(self) -> u64 {
        FEATURES
            .iter()
            .filter(|f| self.contains(**f))
            .fold(0, |mask, f| mask | requirement(*f).smu_bits)
    }
    /// Replace the PMFW-backed features with exactly those whose bits are
    /// set in `mask`, keeping clock gating and watermarks. A feature must be
    /// named by all of its bits or none (`InvalidData` otherwise); bits no
    /// policy feature owns are not part of the result. DS_LCLK runs only
    /// with ASPM, so deep sleep is named with or without it, but never by
    /// DS_LCLK alone.
    pub fn with_smu_mask(self, mask: u64) -> Option<Self> {
        let mut optin = self;
        for feature in FEATURES {
            let bits = requirement(feature).smu_bits;
            if bits == 0 {
                continue;
            }
            let core = bits & !SMU_DS_LCLK;
            match mask & core {
                0 if mask & bits == 0 => optin = optin.with(feature, false),
                set if set == core => optin = optin.with(feature, true),
                _ => return None,
            }
        }
        Some(optin)
    }
}
/// Every PMFW bit some policy feature owns: the only bits `pp_features` may
/// change.
pub fn policy_smu_bits() -> u64 {
    FEATURES
        .iter()
        .fold(0, |mask, f| mask | requirement(*f).smu_bits)
}

/// No feature here has run on an RX 6750 XT under NARF.
pub const HARDWARE_VALIDATED: bool = false;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// No display admission was supplied (DCN owner absent).
    NoAdmission,
    /// The admission does not provide what the feature needs.
    Display(Feature),
    /// A driver-side prerequisite is missing.
    Driver(Feature),
    /// Requirements met, but enabling stays off until validated.
    NotValidated(Feature),
    /// `request_opted_in` for a feature the boot argument did not name.
    NotOptedIn(Feature),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Gate {
    Disabled,
    Allowed,
}

/// Per-feature gates. `Default` and `new` are all `Disabled`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Policy {
    gates: [Gate; FEATURES.len()],
}
impl Default for Policy {
    fn default() -> Self {
        Self::new()
    }
}
impl Policy {
    pub const fn new() -> Self {
        Self {
            gates: [Gate::Disabled; FEATURES.len()],
        }
    }
    pub fn gate(&self, feature: Feature) -> Gate {
        self.gates[feature as usize]
    }
    /// Check one feature against an admission. Never allows anything while
    /// `HARDWARE_VALIDATED` is false; the refusal names what is missing.
    pub fn request(
        &mut self,
        feature: Feature,
        admission: Option<&DisplayAdmission>,
        driver: &DriverReadiness,
    ) -> Result<(), Refusal> {
        check(feature, admission, driver)?;
        if !driver.recovery_validated {
            return Err(Refusal::Driver(feature));
        }
        if !HARDWARE_VALIDATED {
            return Err(Refusal::NotValidated(feature));
        }
        self.gates[feature as usize] = Gate::Allowed;
        Ok(())
    }
    /// The explicit opt-in path: `optin` must name `feature`, and every
    /// display-admission and driver-software prerequisite still applies.
    /// Only the hardware-validation facts are waived by the opt-in.
    pub fn request_opted_in(
        &mut self,
        feature: Feature,
        admission: Option<&DisplayAdmission>,
        driver: &DriverReadiness,
        optin: OptIn,
    ) -> Result<(), Refusal> {
        if !optin.contains(feature) {
            return Err(Refusal::NotOptedIn(feature));
        }
        check(feature, admission, driver)?;
        self.gates[feature as usize] = Gate::Allowed;
        Ok(())
    }
    /// Close a gate again (the feature was turned off).
    pub fn revoke(&mut self, feature: Feature) {
        self.gates[feature as usize] = Gate::Disabled;
    }
    /// SMU feature bits this policy adds to the boot allowed mask.
    pub fn smu_features(&self) -> u64 {
        FEATURES
            .iter()
            .filter(|f| self.gate(**f) == Gate::Allowed)
            .fold(0, |mask, f| mask | requirement(*f).smu_bits)
    }
    pub fn gfxoff(&self) -> bool {
        self.gate(Feature::GfxOff) == Gate::Allowed
    }
    pub fn clock_gating(&self) -> bool {
        self.gate(Feature::ClockGating) == Gate::Allowed
    }
    pub fn gfx_clock_gating(&self) -> bool {
        self.gate(Feature::GfxClockGating) == Gate::Allowed
    }
}

/// Display and driver-software prerequisites shared by both request paths.
fn check(
    feature: Feature,
    admission: Option<&DisplayAdmission>,
    driver: &DriverReadiness,
) -> Result<(), Refusal> {
    let r = requirement(feature);
    if r.needs_watermarks || r.needs_dram_clock_change {
        let a = admission.ok_or(Refusal::NoAdmission)?;
        // Retired pipes impose no display constraint.
        if a.active_streams != 0
            && ((r.needs_watermarks && !a.watermarks)
                || (r.needs_dram_clock_change && !a.dram_clock_change))
        {
            return Err(Refusal::Display(feature));
        }
    }
    if (r.needs_gfxoff_safe_access && !driver.gfxoff_safe_gc_access)
        || (r.needs_rlc_safe_mode && !driver.rlc_safe_mode)
    {
        return Err(Refusal::Driver(feature));
    }
    Ok(())
}

#[cfg(feature = "kernel-test")]
mod tests {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    fn navi22_power_policy_defaults_to_everything_disabled() -> TestResult {
        let policy = Policy::default();
        if FEATURES.iter().any(|f| policy.gate(*f) != Gate::Disabled)
            || policy.smu_features() != 0
            || policy.gfxoff()
            || policy.clock_gating()
            || Policy::new() != policy
        {
            return TestResult::Fail("a power-saving feature is enabled by default");
        }
        // The cold-boot SMU policy (even with every board feature present)
        // and the display transition exclude GFXOFF, hub gating and deep
        // sleep; only the DCN-owned display transition may add UCLK/FCLK
        // DPM. Multimedia DPM/power gating is Linux's Navi22 boot default
        // (`AMD_PG_SUPPORT_VCN`), owned by the VCN start and idle gate.
        let boot = crate::amdgpu_power_navi22::BootPolicy::from_features(u64::MAX).unwrap();
        let gated = SMU_GFXOFF | SMU_DEEP_SLEEP | SMU_HUB_PG | SMU_BACO;
        if boot.allowed() & (gated | SMU_DPM_UCLK | SMU_DPM_FCLK) != 0 {
            return TestResult::Fail("boot policy allows a gated feature");
        }
        if boot.allowed() & SMU_MM_DPM_PG == 0 {
            return TestResult::Fail("boot policy leaves out Linux's MM_DPM_PG");
        }
        if boot.display_allowed().unwrap() & gated != 0 {
            return TestResult::Fail("display transition allows GFXOFF/gating/deep sleep");
        }
        if SMU_GFXOFF != 1 << 20 || SMU_DPM_UCLK != 1 << 3 || SMU_HUB_PG != 3 << 40 {
            return TestResult::Fail("feature bit numbering");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/gpu/navi22-power",
        navi22_power_policy_defaults_to_everything_disabled
    );

    fn navi22_power_policy_never_enables_and_names_what_is_missing() -> TestResult {
        let full = DisplayAdmission {
            active_streams: 1,
            dram_clock_change: true,
            watermarks: true,
            min_uclk_mhz: 1000,
        };
        let ready = DriverReadiness {
            gfxoff_safe_gc_access: true,
            rlc_safe_mode: true,
            recovery_validated: true,
            aspm: true,
        };
        let mut policy = Policy::new();
        for feature in FEATURES {
            if policy.request(feature, Some(&full), &ready) != Err(Refusal::NotValidated(feature)) {
                return TestResult::Fail("fully admitted feature was not refused");
            }
        }
        if policy != Policy::new() || policy.smu_features() != 0 {
            return TestResult::Fail("a refused request changed the policy");
        }
        // Display-dependent features need an admission and its guarantees.
        if policy.request(Feature::MemoryDpm, None, &ready) != Err(Refusal::NoAdmission) {
            return TestResult::Fail("memory DPM without admission");
        }
        let no_pstate = DisplayAdmission {
            dram_clock_change: false,
            ..full
        };
        if policy.request(Feature::MemoryDpm, Some(&no_pstate), &ready)
            != Err(Refusal::Display(Feature::MemoryDpm))
            || policy.request(Feature::FabricDpm, Some(&no_pstate), &ready)
                != Err(Refusal::NotValidated(Feature::FabricDpm))
        {
            return TestResult::Fail("p-state requirement");
        }
        let no_watermarks = DisplayAdmission {
            watermarks: false,
            ..full
        };
        for feature in [Feature::ClockGating, Feature::MemoryDpm] {
            if policy.request(feature, Some(&no_watermarks), &ready)
                != Err(Refusal::Display(feature))
            {
                return TestResult::Fail("watermark requirement");
            }
        }
        // Linux's SMU hw_init features need neither an admission nor its
        // watermarks.
        for feature in [
            Feature::HubPowerGating,
            Feature::FabricDpm,
            Feature::DeepSleep,
        ] {
            for admission in [None, Some(&no_watermarks)] {
                if policy.request(feature, admission, &ready) != Err(Refusal::NotValidated(feature))
                {
                    return TestResult::Fail("SMU init feature asked for display admission");
                }
            }
        }
        // GFXOFF needs no display admission, but GFXOFF-safe GC access.
        let unsafe_gc = DriverReadiness {
            gfxoff_safe_gc_access: false,
            ..ready
        };
        if policy.request(Feature::GfxOff, None, &unsafe_gc)
            != Err(Refusal::Driver(Feature::GfxOff))
            || policy.request(Feature::GfxOff, None, &ready)
                != Err(Refusal::NotValidated(Feature::GfxOff))
        {
            return TestResult::Fail("GFXOFF prerequisites");
        }
        // Without validated recovery nothing passes the driver check.
        let unrecovered = DriverReadiness {
            recovery_validated: false,
            ..ready
        };
        if FEATURES
            .iter()
            .any(|f| policy.request(*f, Some(&full), &unrecovered) != Err(Refusal::Driver(*f)))
        {
            return TestResult::Fail("recovery validation prerequisite");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/gpu/navi22-power",
        navi22_power_policy_never_enables_and_names_what_is_missing
    );

    fn navi22_power_policy_opt_in_is_explicit_and_keeps_prerequisites() -> TestResult {
        // A default boot has no `amdgpu.navi22_pg`: nothing is opted in and
        // every opted-in request is refused without touching the policy.
        let none = OptIn::parse(None);
        if none != OptIn::NONE || !none.is_empty() {
            return TestResult::Fail("absent boot argument opted in");
        }
        for bad in ["", "gfxoff,", "gfxoff,bogus", "GFXOFF", "all", "gfxoff;cg"] {
            if OptIn::parse(Some(bad)) != OptIn::NONE {
                return TestResult::Fail("malformed opt-in accepted");
            }
        }
        let ready = DriverReadiness {
            gfxoff_safe_gc_access: true,
            rlc_safe_mode: true,
            recovery_validated: false,
            aspm: true,
        };
        let full = DisplayAdmission {
            active_streams: 1,
            dram_clock_change: true,
            watermarks: true,
            min_uclk_mhz: 1000,
        };
        let mut policy = Policy::new();
        for feature in FEATURES {
            if policy.request_opted_in(feature, Some(&full), &ready, none)
                != Err(Refusal::NotOptedIn(feature))
            {
                return TestResult::Fail("feature allowed without opt-in");
            }
        }
        if policy != Policy::new() {
            return TestResult::Fail("refused opt-in changed the policy");
        }
        let optin = OptIn::parse(Some("gfxoff, cg,gfxcg,hubpg,memdpm,fclkdpm,ds,wm"));
        if FEATURES.iter().any(|f| !optin.contains(*f)) || !optin.watermarks {
            return TestResult::Fail("opt-in tokens");
        }
        if OptIn::parse(Some("gfxcg")).contains(Feature::ClockGating) {
            return TestResult::Fail("gfxcg opted into SoC gating");
        }
        // A lit display without the PMFW watermark table.
        let kms = DisplayAdmission {
            watermarks: false,
            ..full
        };
        for feature in [Feature::ClockGating, Feature::MemoryDpm] {
            if policy.request_opted_in(feature, Some(&kms), &ready, optin)
                != Err(Refusal::Display(feature))
                || policy.request_opted_in(feature, None, &ready, optin)
                    != Err(Refusal::NoAdmission)
            {
                return TestResult::Fail("opt-in bypassed display admission");
            }
        }
        let unsafe_gc = DriverReadiness {
            gfxoff_safe_gc_access: false,
            ..ready
        };
        let no_safe_mode = DriverReadiness {
            rlc_safe_mode: false,
            ..ready
        };
        if policy.request_opted_in(Feature::GfxOff, None, &unsafe_gc, optin)
            != Err(Refusal::Driver(Feature::GfxOff))
            || policy.request_opted_in(Feature::GfxClockGating, None, &no_safe_mode, optin)
                != Err(Refusal::Driver(Feature::GfxClockGating))
        {
            return TestResult::Fail("opt-in bypassed driver readiness");
        }
        if policy != Policy::new() {
            return TestResult::Fail("refusal changed the policy");
        }
        // GC-only features need no display admission.
        if policy.request_opted_in(Feature::GfxClockGating, None, &ready, optin) != Ok(())
            || policy.request_opted_in(Feature::GfxOff, None, &ready, optin) != Ok(())
            || !policy.gfx_clock_gating()
            || !policy.gfxoff()
            || policy.clock_gating()
            || policy.smu_features() != SMU_GFXOFF
        {
            return TestResult::Fail("admitted GC features");
        }
        policy.revoke(Feature::GfxOff);
        if policy.gfxoff() || policy.smu_features() != 0 {
            return TestResult::Fail("revoke");
        }
        // The validated path still refuses everything.
        if policy.request(Feature::GfxClockGating, None, &ready)
            != Err(Refusal::Driver(Feature::GfxClockGating))
        {
            return TestResult::Fail("validated path allowed unvalidated recovery");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/gpu/navi22-power",
        navi22_power_policy_opt_in_is_explicit_and_keeps_prerequisites
    );

    /// Linux enables deep sleep (every DS_*, GFX ULV, FW_DSTATE), MMHUB/ATHUB
    /// power gating and FCLK DPM at SMU hw_init, before DC exists
    /// (`sienna_cichlid_init_allowed_features`). A lit 4K60 HDMI stream whose
    /// owner runs no stutter and sets no FCLK floor, and a GOP-only boot,
    /// admit them all.
    fn navi22_power_policy_smu_init_features_need_no_display() -> TestResult {
        let optin = OptIn::parse(Some("hubpg,fclkdpm,ds"));
        let ready = DriverReadiness {
            gfxoff_safe_gc_access: false,
            rlc_safe_mode: true,
            recovery_validated: false,
            aspm: false,
        };
        let lit = DisplayAdmission {
            active_streams: 1,
            dram_clock_change: false,
            watermarks: true,
            min_uclk_mhz: 1125,
        };
        for admission in [None, Some(&lit)] {
            let mut policy = Policy::new();
            for feature in [
                Feature::HubPowerGating,
                Feature::FabricDpm,
                Feature::DeepSleep,
            ] {
                if policy.request_opted_in(feature, admission, &ready, optin) != Ok(()) {
                    return TestResult::Fail("SMU init feature refused for display admission");
                }
            }
            if policy.smu_features() != SMU_HUB_PG | SMU_DPM_FCLK | SMU_DEEP_SLEEP {
                return TestResult::Fail("admitted bits");
            }
        }
        // FEATURE_DS_GFXCLK_BIT (12) through FEATURE_FW_DSTATE_BIT (19).
        if SMU_DEEP_SLEEP != 0xff << 12 || SMU_DS_LCLK != 1 << 15 {
            return TestResult::Fail("deep-sleep bits differ from Linux's init mask");
        }
        // `amdgpu_device_aspm_support_quirk`: Intel Alder Lake and friends
        // only, by model.
        if !crate::amdgpu::aspm_quirk_host(true, 0x97)
            || !crate::amdgpu::aspm_quirk_host(true, 0x8c)
            || crate::amdgpu::aspm_quirk_host(false, 0x97)
            || crate::amdgpu::aspm_quirk_host(true, 0xaa)
        {
            return TestResult::Fail("ASPM host quirk");
        }
        // `pp_features`: deep sleep is named with or without DS_LCLK (ASPM),
        // never by DS_LCLK alone or without FW_DSTATE.
        let none = OptIn::NONE;
        let on = |mask| {
            none.with_smu_mask(mask)
                .map(|o| o.contains(Feature::DeepSleep))
        };
        if on(SMU_DEEP_SLEEP) != Some(true)
            || on(SMU_DEEP_SLEEP & !SMU_DS_LCLK) != Some(true)
            || on(0) != Some(false)
            || on(SMU_DS_LCLK).is_some()
            || on(SMU_DEEP_SLEEP & !(1 << 19)).is_some()
        {
            return TestResult::Fail("pp_features deep-sleep grouping");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/gpu/navi22-power",
        navi22_power_policy_smu_init_features_need_no_display
    );
}
