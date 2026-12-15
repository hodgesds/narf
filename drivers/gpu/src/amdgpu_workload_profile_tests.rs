// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Fixture tests for the FULLSCREEN_3D workload-profile state machine
//! (`amdgpu_workload_profile`): first-submit sets, steady submits stay
//! set, idle clears, a submit racing the clear re-sets, and the mask
//! constants are the Linux workload bits.
use super::*;
use narf_kernel_test::{kernel_test_in, TestResult};

fn workload_profile_first_gfx_submit_sets_then_stays_set() -> TestResult {
    let mut profile = WorkloadProfile::new();
    if profile.is_active() || profile.watch_running() {
        return TestResult::Fail("fresh profile is inactive with no watch");
    }
    if profile.begin_use(0) != BeginUse::SendAndWatch {
        return TestResult::Fail("first GFX submit must send the mask and spawn the watch");
    }
    if !profile.is_active() || !profile.watch_running() {
        return TestResult::Fail("mask set must mark the profile active with a watch");
    }
    // A game submits every frame: no further message, just the generation.
    let generation = profile.generation();
    if profile.begin_use(0) != BeginUse::AlreadyActive {
        return TestResult::Fail("steady GFX submits must not re-send the mask");
    }
    if !profile.is_active() || profile.generation() == generation {
        return TestResult::Fail("steady submits bump the generation only");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/amdgpu/workload-profile",
    workload_profile_first_gfx_submit_sets_then_stays_set
);

fn workload_profile_failed_set_aborts_and_next_submit_retries() -> TestResult {
    let mut profile = WorkloadProfile::new();
    if profile.begin_use(0) != BeginUse::SendAndWatch {
        return TestResult::Fail("first submit sets");
    }
    // The SMU send failed: PMFW never got the mask, so the period never
    // started and no watch runs — the next submission retries the send.
    profile.abort_begin_use();
    if profile.is_active() || profile.watch_running() {
        return TestResult::Fail("aborted set leaves the profile inactive with no watch");
    }
    if profile.begin_use(0) != BeginUse::SendAndWatch {
        return TestResult::Fail("next submit after a failed set must send again");
    }
    if !profile.is_active() || !profile.watch_running() {
        return TestResult::Fail("retried set marks the profile active with a watch");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/amdgpu/workload-profile",
    workload_profile_failed_set_aborts_and_next_submit_retries
);

fn workload_profile_clear_after_idle_then_next_submit_sets_again() -> TestResult {
    let mut profile = WorkloadProfile::new();
    if profile.begin_use(0) != BeginUse::SendAndWatch {
        return TestResult::Fail("first submit sets");
    }
    let generation = profile.generation();
    if profile.begin_clear(IDLE_TIMEOUT_NS) != ClearStep::Send(generation) {
        return TestResult::Fail("idle watch must clear under the current generation");
    }
    if profile.end_clear(generation) != ClearOutcome::Cleared {
        return TestResult::Fail("uncontested clear must clear the mask");
    }
    if profile.is_active() || profile.watch_running() {
        return TestResult::Fail("cleared profile is inactive with no watch");
    }
    // The next busy period starts over: one more message, one more watch.
    if profile.begin_use(0) != BeginUse::SendAndWatch {
        return TestResult::Fail("next period's first submit must send again");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/amdgpu/workload-profile",
    workload_profile_clear_after_idle_then_next_submit_sets_again
);

fn workload_profile_submit_during_clear_resends() -> TestResult {
    let mut profile = WorkloadProfile::new();
    if profile.begin_use(0) != BeginUse::SendAndWatch {
        return TestResult::Fail("first submit sets");
    }
    let generation = profile.generation();
    if profile.begin_clear(IDLE_TIMEOUT_NS) != ClearStep::Send(generation) {
        return TestResult::Fail("idle watch must clear");
    }
    // A GFX job lands while the clear send is in flight: the submit path
    // sees the mask as still active, so it sends nothing itself — but the
    // generation bump tells the watch its clear is stale.
    if profile.begin_use(0) != BeginUse::AlreadyActive {
        return TestResult::Fail("submit during clear sees the mask active");
    }
    if profile.end_clear(generation) != ClearOutcome::Resend {
        return TestResult::Fail("clear raced by a submit must re-set, not clear");
    }
    if !profile.is_active() || !profile.watch_running() {
        return TestResult::Fail("raced clear leaves the profile active with its watch");
    }
    // The watch re-sends the mask and, once idle again, clears cleanly.
    let next = profile.generation();
    if next == generation || profile.begin_clear(IDLE_TIMEOUT_NS) != ClearStep::Send(next) {
        return TestResult::Fail("watch re-clears under the new generation");
    }
    if profile.end_clear(next) != ClearOutcome::Cleared {
        return TestResult::Fail("second clear must clear the mask");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/amdgpu/workload-profile",
    workload_profile_submit_during_clear_resends
);

fn workload_profile_waits_a_full_idle_period_after_the_latest_submit() -> TestResult {
    let mut profile = WorkloadProfile::new();
    profile.begin_use(0);
    // Simulate a busy client whose fences all happen to retire between ticks.
    for tick in 1..=4 {
        let now = tick * IDLE_TIMEOUT_NS;
        profile.begin_use(now - 10);
        if profile.begin_clear(now) != ClearStep::Wait(IDLE_TIMEOUT_NS - 10) {
            return TestResult::Fail("old timer cleared a recently used GFX profile");
        }
    }
    let deadline = 5 * IDLE_TIMEOUT_NS - 10;
    if profile.begin_clear(deadline - 1) != ClearStep::Wait(1)
        || profile.begin_clear(deadline) != ClearStep::Send(profile.generation())
    {
        return TestResult::Fail("last submission did not determine the idle deadline");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/amdgpu/workload-profile",
    workload_profile_waits_a_full_idle_period_after_the_latest_submit
);

fn workload_profile_clear_without_submit_is_done() -> TestResult {
    let mut profile = WorkloadProfile::new();
    if profile.begin_clear(IDLE_TIMEOUT_NS) != ClearStep::Done {
        return TestResult::Fail("nothing set means nothing to clear");
    }
    if profile.watch_running() {
        return TestResult::Fail("no watch runs without a set mask");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/amdgpu/workload-profile",
    workload_profile_clear_without_submit_is_done
);

fn workload_profile_mask_constants_are_the_linux_workload_bits() -> TestResult {
    // smu_bump_power_profile_mode with BOOTUP_DEFAULT referenced for life
    // and FULLSCREEN_3D taken while GFX is busy, through
    // smu_cmn_get_backend_workload_mask: DEFAULT_BIT 0 | FULL_SCREEN_3D_BIT 1.
    // Linux never sends an empty mask.
    for map in [&SIENNA_CICHLID_WORKLOAD_MAP, &SMU_V13_0_0_WORKLOAD_MAP] {
        if backend_mask(0b11, map) != GFX_ACTIVE_MASK || backend_mask(0b1, map) != GFX_IDLE_MASK {
            return TestResult::Fail("active mask is 0x3, idle mask is 0x1");
        }
    }
    // Linux GFX_PROFILE_IDLE_TIMEOUT is 1 s.
    if IDLE_TIMEOUT_MS != 1000 {
        return TestResult::Fail("idle timeout is 1000 ms");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/amdgpu/workload-profile",
    workload_profile_mask_constants_are_the_linux_workload_bits
);

/// smu_init_power_profile / smu_switch_power_profile /
/// smu_set_power_profile_mode refcounts: the mask always carries the user
/// profile, FULLSCREEN_3D comes and goes with GFX use, and a send happens
/// only on a change.
fn workload_profile_refcounts_follow_smu_bump_power_profile_mode() -> TestResult {
    let mut refs = ProfileRefs::new();
    // Init bump: BOOTUP_DEFAULT, never sent yet.
    if refs.user() != PowerProfile::BootupDefault || refs.pending() != Some(0b1) {
        return TestResult::Fail("init mask");
    }
    refs.applied(0b1);
    if refs.pending().is_some() {
        return TestResult::Fail("unchanged mask re-sent");
    }
    // GFX busy: DEFAULT|3D, idle: back to DEFAULT, never empty.
    refs.get(PowerProfile::Fullscreen3d);
    if refs.pending() != Some(0b11)
        || backend_mask(0b11, &SIENNA_CICHLID_WORKLOAD_MAP) != GFX_ACTIVE_MASK
    {
        return TestResult::Fail("busy mask");
    }
    refs.applied(0b11);
    refs.put(PowerProfile::Fullscreen3d);
    if refs.pending() != Some(0b1) {
        return TestResult::Fail("idle mask");
    }
    refs.applied(0b1);
    // Saturating put (Linux checks the refcount before decrementing).
    refs.put(PowerProfile::Fullscreen3d);
    if refs.mask() != 0b1 {
        return TestResult::Fail("put below zero");
    }
    // A user profile replaces BOOTUP_DEFAULT; GFX use still adds 3D.
    let old = refs.select_user(PowerProfile::Compute);
    refs.get(PowerProfile::Fullscreen3d);
    if old != PowerProfile::BootupDefault
        || refs.mask() != (1 << 5 | 1 << 1)
        || backend_mask(refs.mask(), &SIENNA_CICHLID_WORKLOAD_MAP) != 0b10_0010
    {
        return TestResult::Fail("user profile plus GFX hint");
    }
    // A failed selection restores the previous user profile's reference.
    let old = refs.select_user(PowerProfile::Vr);
    refs.restore_user(PowerProfile::Vr, old);
    if refs.user() != PowerProfile::Compute || refs.mask() != (1 << 5 | 1 << 1) {
        return TestResult::Fail("failed selection rollback");
    }
    // CUSTOM forces a send even when the mask is unchanged.
    refs.applied(refs.mask());
    refs.forget_applied();
    if refs.pending() != Some(refs.mask()) {
        return TestResult::Fail("custom re-send");
    }
    // Profiles a map lacks are dropped (Sienna has no WINDOW3D).
    if backend_mask(1 << 7 | 1, &SIENNA_CICHLID_WORKLOAD_MAP) != 1
        || backend_mask(1 << 7 | 1, &SMU_V13_0_0_WORKLOAD_MAP) != 0x81
    {
        return TestResult::Fail("unmapped profile");
    }
    if PowerProfile::from_index(6) != Some(PowerProfile::Custom)
        || PowerProfile::from_index(10).is_some()
        || PowerProfile::Fullscreen3d.name() != "3D_FULL_SCREEN"
    {
        return TestResult::Fail("profile ids and names");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/amdgpu/workload-profile",
    workload_profile_refcounts_follow_smu_bump_power_profile_mode
);
