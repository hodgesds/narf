// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Workload profiles: Linux's power-profile refcounts and the FULLSCREEN_3D
//! hint it takes on GFX use.
//!
//! Linux keeps one refcount per `PP_SMC_POWER_PROFILE_*`
//! (`smu->workload_refcount`, `swsmu/amdgpu_smu.c`). `smu_init_power_profile`
//! takes one reference on the user's profile (`smu->power_profile_mode`,
//! `BOOTUP_DEFAULT` unless `pp_power_profile_mode` chose another) for the
//! device's lifetime; `smu_switch_power_profile` takes and drops the
//! FULLSCREEN_3D reference for GFX use (`amdgpu_gfx_profile_ring_begin_use`
//! / `amdgpu_gfx_profile_idle_work_handler` in `amdgpu/amdgpu_gfx.c`), and
//! `smu_bump_power_profile_mode` sends the OR of every referenced profile,
//! mapped to firmware bits (`smu_cmn_get_backend_workload_mask`), only when
//! it changed. The workload mask is therefore never empty: a busy GFX ring
//! runs `DEFAULT|FULL_SCREEN_3D` (0x3) and an idle one `DEFAULT` (0x1).
//! [`ProfileRefs`] is that bookkeeping.
//!
//! GFX use (Linux `amdgpu_gfx_profile_ring_begin_use`):
//!
//! * the first GFX submission of a busy period takes the FULLSCREEN_3D
//!   reference (`amdgpu_dpm_switch_power_profile(.., true)`);
//! * when the last GFX fence retires, a delayed work item fires after
//!   `GFX_PROFILE_IDLE_TIMEOUT` (1 s); if no GFX fence is still emitted and
//!   no submission arrived meanwhile, it drops the reference; otherwise it
//!   re-arms for another second;
//! * the mask is only sent when it changes, so a game submitting
//!   continuously costs one SMU message per busy period, not one per submit.
//!
//! [`WorkloadProfile`] is that state machine. Owners without a
//! `pp_power_profile_mode` surface (Navi31) send the two masks the refcounts
//! produce for the boot profile, [`GFX_ACTIVE_MASK`] and [`GFX_IDLE_MASK`].
//!
//! The firmware bits are the same on every generation that has the message:
//! `WORKLOAD_PPLIB_DEFAULT_BIT` 0, `WORKLOAD_PPLIB_FULL_SCREEN_3D_BIT` 1,
//! `POWER_SAVING` 2, `VIDEO` 3, `VR` 4, `COMPUTE` 5, `CUSTOM` 6,
//! `WINDOW_3D`/`W3D` 7 — `smu11_driver_if_sienna_cichlid.h`,
//! `smu13_driver_if_v13_0_0.h`, `smu13_driver_if_v13_0_7.h`,
//! `smu14_driver_if_v14_0.h`.
//!
//! Per-ASIC `PPSMC_MSG_SetWorkloadMask` ids, all read from the matching
//! Linux header (never guessed) — the canonical constants live with their
//! ASIC's SMU module; this table is the census:
//!
//! | ASIC | SMU | Header | Id | Wired |
//! | ---- | --- | ------ | -- | ----- |
//! | Navi22 (Sienna Cichlid) | 11.0.7 | `smu_v11_0_7_ppsmc.h` | 0x22 | yes (`amdgpu_smu_navi22`, refcounted, `pp_power_profile_mode`) |
//! | Navi31 | 13.0.0 | `smu_v13_0_0_ppsmc.h` | 0x24 | yes (`amdgpu_smu_navi31`, GFX11 submitter hook) |
//! | Navi32 | 13.0.10 | (shares the 13.0.0 map; Linux `amdgpu_smu.c` routes 13.0.10 to `smu_v13_0_0_set_ppt_funcs`) | 0x24 | no — see below |
//! | Navi33 | 13.0.7 | `smu_v13_0_7_ppsmc.h` | 0x24 | no — see below |
//! | Navi48 | 14.0.3 | `smu_v14_0_2_ppsmc.h` | 0x24 | user profile only (`amdgpu_smu_navi48_profile`) |
//! | Phoenix | 13.0.4 | `smu_v13_0_4_ppsmc.h` | none | skipped |
//! | Raphael | 13.0.5 | `smu_v13_0_5_ppsmc.h` | none | skipped |
//! | Renoir | 12.0 | `smu_v12_0_ppsmc.h` | none | skipped |
//! | Strix | 14.0.0 | `smu_v14_0_0_ppsmc.h` | none | skipped |
//!
//! The retained SMU13 owner (`amdgpu_smu_navi31`) carries the Navi31
//! sender (`set_workload_mask`, 0x24), installed by the ColdBoot SMU
//! stage, and the GFX11 submitter calls it on first GFX use (Navi31
//! die only). Navi32 shares the profile but has no boot path yet, and
//! Navi33's 13.0.7 layout is ungrounded, so neither is wired.
//!
//! This module holds only the shared, hardware-free part: the profile ids,
//! the refcounts, the firmware-bit maps and the [`WorkloadProfile`] state
//! machine. The per-ASIC senders live with their SMU owners; the submit
//! hooks live with their submitters.

/// Linux `enum PP_SMC_POWER_PROFILE` (`kgd_pp_interface.h`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum PowerProfile {
    BootupDefault = 0,
    Fullscreen3d = 1,
    PowerSaving = 2,
    Video = 3,
    Vr = 4,
    Compute = 5,
    Custom = 6,
    Window3d = 7,
    Capped = 8,
    Uncapped = 9,
}
/// `PP_SMC_POWER_PROFILE_COUNT`.
pub const PROFILE_COUNT: usize = 10;
/// Every profile in id order.
pub const PROFILES: [PowerProfile; PROFILE_COUNT] = [
    PowerProfile::BootupDefault,
    PowerProfile::Fullscreen3d,
    PowerProfile::PowerSaving,
    PowerProfile::Video,
    PowerProfile::Vr,
    PowerProfile::Compute,
    PowerProfile::Custom,
    PowerProfile::Window3d,
    PowerProfile::Capped,
    PowerProfile::Uncapped,
];
impl PowerProfile {
    /// `amdgpu_pp_profile_name` (`amdgpu_pm.c`).
    pub const fn name(self) -> &'static str {
        match self {
            Self::BootupDefault => "BOOTUP_DEFAULT",
            Self::Fullscreen3d => "3D_FULL_SCREEN",
            Self::PowerSaving => "POWER_SAVING",
            Self::Video => "VIDEO",
            Self::Vr => "VR",
            Self::Compute => "COMPUTE",
            Self::Custom => "CUSTOM",
            Self::Window3d => "WINDOW_3D",
            Self::Capped => "CAPPED",
            Self::Uncapped => "UNCAPPED",
        }
    }
    pub fn from_index(index: usize) -> Option<Self> {
        PROFILES.get(index).copied()
    }
    const fn bit(self) -> u32 {
        1 << self as u8
    }
}

/// A per-ASIC `workload_map`: `PP_SMC_POWER_PROFILE_*` to
/// `WORKLOAD_PPLIB_*_BIT`, `None` where the ASIC has no mapping.
pub type WorkloadMap = [Option<u8>; PROFILE_COUNT];
/// `sienna_cichlid_workload_map` (no WINDOW3D/CAPPED/UNCAPPED).
pub const SIENNA_CICHLID_WORKLOAD_MAP: WorkloadMap = [
    Some(0),
    Some(1),
    Some(2),
    Some(3),
    Some(4),
    Some(5),
    Some(6),
    None,
    None,
    None,
];
/// `smu_v13_0_0_workload_map` (WINDOW3D is `WORKLOAD_PPLIB_WINDOW_3D_BIT` 7).
pub const SMU_V13_0_0_WORKLOAD_MAP: WorkloadMap = [
    Some(0),
    Some(1),
    Some(2),
    Some(3),
    Some(4),
    Some(5),
    Some(6),
    Some(7),
    None,
    None,
];

/// `smu_cmn_get_backend_workload_mask`: the firmware bits of a profile
/// mask; profiles the ASIC does not map are dropped.
pub fn backend_mask(mask: u32, map: &WorkloadMap) -> u32 {
    PROFILES
        .iter()
        .filter(|p| mask & p.bit() != 0)
        .filter_map(|p| map[*p as usize])
        .fold(0, |bits, bit| bits | 1 << bit)
}

/// The firmware mask while GFX is busy under the boot profile:
/// `BOOTUP_DEFAULT|FULLSCREEN3D` through the Sienna Cichlid / SMU13 map.
pub const GFX_ACTIVE_MASK: u32 = 0x3;
/// The firmware mask once GFX has been idle: `BOOTUP_DEFAULT` alone. Linux
/// never sends an empty workload mask.
pub const GFX_IDLE_MASK: u32 = 0x1;

/// Linux's `workload_refcount[]`, `power_profile_mode` and `workload_mask`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProfileRefs {
    refcount: [u32; PROFILE_COUNT],
    user: PowerProfile,
    /// The profile mask PMFW last accepted (`smu->workload_mask`); zero
    /// until the first send, so the init bump always sends.
    applied: u32,
}
impl ProfileRefs {
    /// `smu_init_power_profile`: one reference on BOOTUP_DEFAULT.
    pub const fn new() -> Self {
        let mut refcount = [0; PROFILE_COUNT];
        refcount[PowerProfile::BootupDefault as usize] = 1;
        Self {
            refcount,
            user: PowerProfile::BootupDefault,
            applied: 0,
        }
    }
    /// `smu_power_profile_mode_get`.
    pub fn get(&mut self, profile: PowerProfile) {
        self.refcount[profile as usize] += 1;
    }
    /// `smu_power_profile_mode_put`: saturating, as Linux's.
    pub fn put(&mut self, profile: PowerProfile) {
        let count = &mut self.refcount[profile as usize];
        *count = count.saturating_sub(1);
    }
    /// The OR of every referenced profile (`smu_bump_power_profile_mode`).
    pub fn mask(&self) -> u32 {
        PROFILES
            .iter()
            .filter(|p| self.refcount[**p as usize] != 0)
            .fold(0, |mask, p| mask | p.bit())
    }
    /// The mask to send, when it differs from what PMFW accepted.
    pub fn pending(&self) -> Option<u32> {
        let mask = self.mask();
        (mask != self.applied).then_some(mask)
    }
    /// PMFW accepted `mask`.
    pub fn applied(&mut self, mask: u32) {
        self.applied = mask;
    }
    /// The mask PMFW last accepted.
    pub fn applied_mask(&self) -> u32 {
        self.applied
    }
    /// `smu->workload_mask = 0` before a CUSTOM write, so the custom
    /// coefficients always reach PMFW.
    pub fn forget_applied(&mut self) {
        self.applied = 0;
    }
    /// The user's profile (`smu->power_profile_mode`).
    pub fn user(&self) -> PowerProfile {
        self.user
    }
    /// `smu_set_power_profile_mode`'s reference swap: drop the old user
    /// profile, take `profile`. Returns the previous user profile for
    /// [`ProfileRefs::restore_user`].
    pub fn select_user(&mut self, profile: PowerProfile) -> PowerProfile {
        let old = self.user;
        self.put(old);
        self.get(profile);
        self.user = profile;
        old
    }
    /// Undo a failed [`ProfileRefs::select_user`]. Linux drops the new
    /// reference but does not retake the old one, which can leave the mask
    /// without the user's profile; NARF restores both.
    pub fn restore_user(&mut self, profile: PowerProfile, old: PowerProfile) {
        self.put(profile);
        self.get(old);
        self.user = old;
    }
}
impl Default for ProfileRefs {
    fn default() -> Self {
        Self::new()
    }
}

/// Linux `GFX_PROFILE_IDLE_TIMEOUT`: the GFX rings must be idle this long
/// before the FULLSCREEN_3D reference is dropped.
pub const IDLE_TIMEOUT_MS: u64 = 1000;
pub(crate) const IDLE_TIMEOUT_NS: u64 = IDLE_TIMEOUT_MS * 1_000_000;

/// What a GFX submission does to the profile.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BeginUse {
    /// The FULLSCREEN_3D reference is not held: the caller takes it
    /// (sending the new mask) and spawns the idle watch.
    SendAndWatch,
    /// The mask is already set: nothing to send.
    AlreadyActive,
}

/// What the idle watch does when it wakes with no outstanding GFX job.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ClearStep {
    /// The mask is not set; the watch exits.
    Done,
    /// Another GFX submission moved the idle deadline. Sleep for this many nanoseconds.
    Wait(u64),
    /// Drop the FULLSCREEN_3D reference under this generation; the caller
    /// reports back with [`WorkloadProfile::end_clear`].
    Send(u64),
}

/// What happened to a clear send.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ClearOutcome {
    /// No GFX submission arrived while the clear was in flight: the mask
    /// is clear and the watch exits.
    Cleared,
    /// A GFX submission arrived while the clear was in flight: the mask
    /// must be set again (the caller re-sends it) and the watch keeps
    /// running. This is Linux's `cancel_delayed_work_sync` in
    /// `begin_use`, without blocking the submit path on the watch.
    Resend,
}

/// The FULLSCREEN_3D profile state for one card's GFX rings.
///
/// Mirrors Linux's `adev->gfx.workload_profile_active` plus the
/// `total_submission_cnt` / idle-work generation the clear path needs.
/// Pure: no hardware access, no clock reads, no allocation. The submitter
/// owns one behind a spinlock; the idle watch task drives the clear side.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WorkloadProfile {
    /// The FULLSCREEN_3D reference is held (Linux
    /// `adev->gfx.workload_profile_active`).
    active: bool,
    /// An idle watch task is running for the current active period.
    watch_running: bool,
    /// Bumped on every GFX submission while active; the clear send is
    /// valid only if it is unchanged when the send completes.
    generation: u64,
    last_submit_ns: u64,
}

impl WorkloadProfile {
    /// A profile with no mask set and no watch running.
    pub const fn new() -> Self {
        Self {
            active: false,
            watch_running: false,
            generation: 0,
            last_submit_ns: 0,
        }
    }
    /// Whether the FULLSCREEN_3D mask is currently set.
    pub const fn is_active(self) -> bool {
        self.active
    }
    /// Whether an idle watch task is running for the current period.
    pub const fn watch_running(self) -> bool {
        self.watch_running
    }
    /// The current generation, for the watch's clear protocol.
    pub const fn generation(self) -> u64 {
        self.generation
    }
    /// A GFX job was submitted (Linux `amdgpu_gfx_profile_ring_begin_use`).
    /// The first submission of a period sets the mask and spawns the
    /// watch; later ones only bump the generation, so a clear send that
    /// is already in flight is recognised as stale.
    pub fn begin_use(&mut self, now_ns: u64) -> BeginUse {
        self.last_submit_ns = now_ns;
        self.generation = self.generation.wrapping_add(1);
        if !self.active {
            self.active = true;
            self.watch_running = true;
            BeginUse::SendAndWatch
        } else {
            BeginUse::AlreadyActive
        }
    }
    /// The idle watch woke with no outstanding GFX job and wants to clear
    /// the mask. Returns the generation the clear send runs under, or
    /// [`ClearStep::Done`] when there is nothing to clear.
    pub fn begin_clear(&mut self, now_ns: u64) -> ClearStep {
        if !self.active {
            self.watch_running = false;
            ClearStep::Done
        } else {
            let idle_ns = now_ns.saturating_sub(self.last_submit_ns);
            if idle_ns < IDLE_TIMEOUT_NS {
                ClearStep::Wait(IDLE_TIMEOUT_NS - idle_ns)
            } else {
                ClearStep::Send(self.generation)
            }
        }
    }
    /// A clear send finished. `Cleared` when no GFX submission arrived
    /// while it was in flight (the mask is clear, the watch exits);
    /// `Resend` when one did (the mask must be set again).
    pub fn end_clear(&mut self, generation: u64) -> ClearOutcome {
        if self.generation == generation {
            self.active = false;
            self.watch_running = false;
            ClearOutcome::Cleared
        } else {
            ClearOutcome::Resend
        }
    }
    /// A `SendAndWatch` send failed: PMFW never got the mask, so the
    /// period never started. The next GFX submission retries the send;
    /// no watch is running. The generation stays bumped — only
    /// equality against a clear's generation ever reads it.
    pub fn abort_begin_use(&mut self) {
        self.active = false;
        self.watch_running = false;
    }
}

impl Default for WorkloadProfile {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(feature = "kernel-test")]
#[path = "amdgpu_workload_profile_tests.rs"]
mod tests;
