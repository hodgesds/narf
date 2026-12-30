// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Battery / AC resume hook — re-read on `PM_POST_SUSPEND`.
//!
//! Linux zeroes the battery `update_time` on resume and re-reads
//! info + state + alarm (`drivers/acpi/battery.c:1531-1545`,
//! `:1296-1331`), and `acpi_ac_resume` re-reads `_PSR`, compares,
//! and notifies only on change (`drivers/acpi/ac.c:243-256`).
//! NARF had neither: the only periodic re-read was the 5 s monitor
//! watcher, and the resume path (`power/src/suspend.rs`,
//! `suspend_service/resume.rs`,
//! `drivers/platform/src/power_service_sleep.rs`) mentioned no
//! battery or AC at all (Refs #2737).
//!
//! This module registers the tree's `PM_POST_SUSPEND` equivalent —
//! an [`crate::system_pm::AsyncSystemPm`] hook — whose resume runs
//! after the synchronous device fan-out has restored the transports
//! (the same phase Linux's resume notifiers run in). The hook
//! itself is a thin trampoline: the re-read lives in
//! [`crate::monitor::resume_refresh`], the AC cache resync in
//! [`crate::ac::resume`].
//!
//! Registration is idempotent by name: a second probe replaces the
//! hook instead of registering a duplicate resume pass.

use alloc::boxed::Box;
use core::fmt::Write as _;
use narf_lib::tcb_arena::TcbArc;

use crate::device_pm::DevicePmError;
use crate::system_pm::{AsyncSystemPm, SystemPmFuture};

/// The battery / AC resume hook. Unit struct — all state lives in
/// the `monitor` / `ac` modules it drives.
#[derive(Debug)]
pub struct BatteryAcResume;

impl AsyncSystemPm for BatteryAcResume {
    fn prepare_suspend(&self) -> SystemPmFuture<'_> {
        // Nothing to quiesce: battery / AC reads are pure AML
        // evaluations with no firmware exchange to park.
        Box::pin(async { Ok::<(), DevicePmError>(()) })
    }

    fn resume_from_suspend(&self) -> SystemPmFuture<'_> {
        Box::pin(async {
            let snap = crate::monitor::resume_refresh();
            let _ = writeln!(
                narf_console::Writer,
                "  power-resume: battery/AC re-read: ac={:?} battery={:?}",
                snap.ac_adapter,
                snap.battery_state,
            );
            Ok::<(), DevicePmError>(())
        })
    }
}

/// `random_nb`: the random pool hears of every sleep, and is seeded again after
/// it. Hibernation is one, for the machine that is restored too.
#[derive(Debug)]
struct RandomResume;

impl AsyncSystemPm for RandomResume {
    fn prepare_suspend(&self) -> SystemPmFuture<'_> {
        Box::pin(async {
            narf_filesystem::csprng::pm_notification(false);
            Ok::<(), DevicePmError>(())
        })
    }

    fn resume_from_suspend(&self) -> SystemPmFuture<'_> {
        Box::pin(async {
            narf_filesystem::csprng::pm_notification(true);
            Ok::<(), DevicePmError>(())
        })
    }
}

/// `register_pm_notifier(&random_nb)`.
pub fn install_random_hook() {
    crate::system_pm::register_async_system_pm("random", TcbArc::new(RandomResume));
}

/// Register (or replace, by name) the battery / AC resume hook.
/// Called once from the `Stage::Late` `power-battery-ac-resume`
/// initcall; the hook runs on every S3 and s2idle resume after
/// that, via `suspend_async` / `suspend_to_idle_async`.
pub fn install_resume_hook() {
    crate::system_pm::register_async_system_pm(
        "power-battery-ac-resume",
        TcbArc::new(BatteryAcResume),
    );
}
