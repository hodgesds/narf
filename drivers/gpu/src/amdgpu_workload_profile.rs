// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! FULLSCREEN_3D workload profile: the SMU hint Linux sends on GFX use.
//!
//! Linux sets the profile on every GFX submission and clears it once the
//! GFX rings have been idle for a second (`amdgpu_gfx_profile_ring_begin_use`
//! / `amdgpu_gfx_profile_ring_end_use` / `amdgpu_gfx_profile_idle_work_handler`
//! in `drivers/gpu/drm/amd/amdgpu/amdgpu_gfx.c`):
//!
//! * first GFX use switches the power profile to `PP_SMC_POWER_PROFILE_FULLSCREEN3D`
//!   (`amdgpu_dpm_switch_power_profile`, enable), which the SMU layer turns
//!   into a single-bit backend mask and sends as `PPSMC_MSG_SetWorkloadMask`
//!   (`sienna_cichlid_set_power_profile_mode` in
//!   `drivers/gpu/drm/amd/pm/swsmu/smu11/sienna_cichlid_ppt.c`,
//!   `smu_cmn_get_backend_workload_mask` in `swsmu/smu_cmn.c`);
//! * when the last GFX fence retires, a delayed work item fires after
//!   `GFX_PROFILE_IDLE_TIMEOUT` (1 s); if no GFX fence is still emitted and
//!   no submission arrived meanwhile, it switches the profile back off,
//!   which sends a zero workload mask (`smu_bump_power_profile_mode` in
//!   `swsmu/amdgpu_smu.c` builds the mask from the refcounts, all zero);
//!   otherwise it re-arms for another second.
//! * the mask is only ever sent when it changes (`smu_bump_power_profile_mode`
//!   returns early when the mask is unchanged), so a game submitting
//!   continuously costs one SMU message per busy period, not one per submit.
//!
//! The mask bits are the same on every generation that has the message:
//! `WORKLOAD_PPLIB_DEFAULT_BIT` 0, `WORKLOAD_PPLIB_FULL_SCREEN_3D_BIT` 1,
//! `POWER_SAVING` 2, `VIDEO` 3, `VR` 4, `COMPUTE` 5, `CUSTOM` 6,
//! `WINDOW_3D`/`W3D` 7 — `smu11_driver_if_sienna_cichlid.h`,
//! `smu13_driver_if_v13_0_0.h`, `smu13_driver_if_v13_0_7.h`.
//!
//! Per-ASIC `PPSMC_MSG_SetWorkloadMask` ids, all read from the matching
//! Linux header (never guessed) — the canonical constants live with their
//! ASIC's SMU module; this table is the census:
//!
//! | ASIC | SMU | Header | Id | Wired |
//! | ---- | --- | ------ | -- | ----- |
//! | Navi22 (Sienna Cichlid) | 11.0.7 | `smu_v11_0_7_ppsmc.h` | 0x22 | yes (`amdgpu_smu_navi22`) |
//! | Navi31 | 13.0.0 | `smu_v13_0_0_ppsmc.h` | 0x24 | yes (`amdgpu_smu_navi31`, GFX11 submitter hook) |
//! | Navi32 | 13.0.10 | (shares the 13.0.0 map; Linux `amdgpu_smu.c` routes 13.0.10 to `smu_v13_0_0_set_ppt_funcs`) | 0x24 | no — see below |
//! | Navi33 | 13.0.7 | `smu_v13_0_7_ppsmc.h` | 0x24 | no — see below |
//! | Navi48 | 13.0.6 | `smu_v13_0_6_ppsmc.h` | none (0x24 is `EnterGfxoff`) | skipped |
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
//! This module holds only the shared, hardware-free part: the mask values
//! and the [`WorkloadProfile`] state machine. The per-ASIC senders live
//! with their SMU owners; the submit hooks live with their submitters.

/// `PPSMC_MSG_SetWorkloadMask` argument for a fullscreen-3D GFX workload:
/// `1 << WORKLOAD_PPLIB_FULL_SCREEN_3D_BIT`.
pub const FULLSCREEN_3D_MASK: u32 = 0x2;
/// `PPSMC_MSG_SetWorkloadMask` argument that returns PMFW to its default
/// profile: Linux's idle path sends a zero workload mask.
pub const CLEAR_MASK: u32 = 0;
/// Linux `GFX_PROFILE_IDLE_TIMEOUT`: the GFX rings must be idle this long
/// before the profile is cleared.
pub const IDLE_TIMEOUT_MS: u64 = 1000;
pub(crate) const IDLE_TIMEOUT_NS: u64 = IDLE_TIMEOUT_MS * 1_000_000;

/// What a GFX submission does to the profile.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BeginUse {
    /// The mask is not set: the caller sends
    /// `SetWorkloadMask(FULLSCREEN_3D_MASK)` and spawns the idle watch.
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
    /// Send `SetWorkloadMask(CLEAR_MASK)` under this generation; the
    /// caller reports back with [`WorkloadProfile::end_clear`].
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
    /// `SetWorkloadMask(FULLSCREEN_3D_MASK)` has been sent and not cleared.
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
