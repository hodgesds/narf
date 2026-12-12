// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Navi31 runtime-PM policy fixtures: Linux mode selection, the
//! display idle check, suspend/resume ordering with rollback, and
//! wakeup accounting. No hardware is touched.

use super::*;
use narf_kernel_test::{kernel_test_in, TestResult};

const DESKTOP: Platform = Platform {
    external: false,
    passthrough: false,
};

fn navi31_runpm_mode_selection_matches_linux() -> TestResult {
    let both = BACO_SUPPORT | MACO_SUPPORT;
    let cases = [
        // Auto: BAMACO when the board supports MACO, else BACO.
        (-1, both, DESKTOP, Mode::Bamaco),
        (-2, BACO_SUPPORT, DESKTOP, Mode::Baco),
        (-1, 0, DESKTOP, Mode::None),
        // MACO without BACO is no support at all.
        (-1, MACO_SUPPORT, DESKTOP, Mode::None),
        (2, MACO_SUPPORT, DESKTOP, Mode::None),
        // Forced modes.
        (2, both, DESKTOP, Mode::Bamaco),
        (2, BACO_SUPPORT, DESKTOP, Mode::Baco),
        (1, both, DESKTOP, Mode::Baco),
        (1, 0, DESKTOP, Mode::None),
        (0, both, DESKTOP, Mode::None),
        (3, both, DESKTOP, Mode::None),
        // External and passthrough cards never runtime-suspend in auto.
        (
            -1,
            both,
            Platform {
                external: true,
                passthrough: false,
            },
            Mode::None,
        ),
        (
            2,
            both,
            Platform {
                external: true,
                passthrough: false,
            },
            Mode::None,
        ),
        (
            -1,
            both,
            Platform {
                external: false,
                passthrough: true,
            },
            Mode::None,
        ),
    ];
    for (runpm, support, platform, want) in cases {
        if detect_mode(runpm, support, platform) != want {
            return TestResult::Fail("navi31 runpm mode selection diverges from Linux");
        }
    }
    if describe(2, BACO_SUPPORT, Mode::Baco, DESKTOP)
        != "Requested mode BAMACO not available,fallback to use BACO"
        || describe(0, both, Mode::None, DESKTOP) != "runtime pm is manually disabled"
        || parse_runpm(None) != -1
        || parse_runpm(Some(" -2\n")) != -2
        || parse_runpm(Some("junk")) != -1
        || AUTOSUSPEND_MS != 5000
    {
        return TestResult::Fail("navi31 runpm describe/parse/autosuspend diverges");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/navi31-runtime-pm",
    navi31_runpm_mode_selection_matches_linux
);

fn navi31_runtime_idle_refuses_visible_displays() -> TestResult {
    if check_idle(-1, 1, false, false) != Err(IdleRefusal::DisplayLit)
        || check_idle(-2, 1, false, false) != Err(IdleRefusal::DisplayLit)
        || check_idle(-1, 0, false, true) != Err(IdleRefusal::ConsoleOnGpu)
        || check_idle(-1, 0, true, false) != Err(IdleRefusal::ConnectorConnected)
        || check_idle(-2, 0, true, false) != Ok(())
        || check_idle(-1, 0, false, false) != Ok(())
    {
        return TestResult::Fail(
            "navi31 idle check diverges from amdgpu_runtime_idle_check_display",
        );
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/navi31-runtime-pm",
    navi31_runtime_idle_refuses_visible_displays
);

fn navi31_suspend_resume_ordering_and_rollback() -> TestResult {
    if !suspend_sequence(Mode::None).is_empty()
        || !resume_sequence(Mode::None).is_empty()
        || suspend_sequence(Mode::Bamaco)
            != [
                SuspendStep::QuiesceClients,
                SuspendStep::EvictVram,
                SuspendStep::SuspendIps,
                SuspendStep::EnterLowPower,
            ]
        || resume_sequence(Mode::Baco)
            != [
                ResumeStep::ExitLowPower,
                ResumeStep::ResumeIpsReloadFirmware,
                ResumeStep::RestoreVram,
                ResumeStep::RestoreClients,
            ]
        || !rollback(SuspendStep::QuiesceClients).is_empty()
        || rollback(SuspendStep::EnterLowPower)
            != [
                ResumeStep::ResumeIpsReloadFirmware,
                ResumeStep::RestoreVram,
                ResumeStep::RestoreClients,
            ]
        || execution_ready()
    {
        return TestResult::Fail("navi31 suspend/resume ordering or rollback diverges");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/navi31-runtime-pm",
    navi31_suspend_resume_ordering_and_rollback
);

fn navi31_wakeup_accounting_counts_only_suspended_wakes() -> TestResult {
    let mut wake = WakeupAccounting::default();
    // Sequential checks: wake_event mutates the accounting, so each
    // assertion must observe the state left by the preceding event.
    if wake.wake_event(CardState::Active) {
        return TestResult::Fail("navi31 wakeup accounting diverges");
    }
    if wake.wakeup_count != 0 {
        return TestResult::Fail("navi31 wakeup accounting diverges");
    }
    if !wake.wake_event(CardState::Suspending) {
        return TestResult::Fail("navi31 wakeup accounting diverges");
    }
    if wake.aborted_suspends != 1 {
        return TestResult::Fail("navi31 wakeup accounting diverges");
    }
    if wake.wakeup_count != 0 {
        return TestResult::Fail("navi31 wakeup accounting diverges");
    }
    if !wake.wake_event(CardState::RuntimeSuspended) {
        return TestResult::Fail("navi31 wakeup accounting diverges");
    }
    if wake.wakeup_count != 1 {
        return TestResult::Fail("navi31 wakeup accounting diverges");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/navi31-runtime-pm",
    navi31_wakeup_accounting_counts_only_suspended_wakes
);
