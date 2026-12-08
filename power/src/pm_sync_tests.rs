// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! `kernel/power/main.c`'s `sync_on_suspend_enabled` and `pm_async_enabled`.

use narf_kernel_test::{kernel_test_in, TestResult};

use super::*;

/// The switches default as Linux's do (`!CONFIG_SUSPEND_SKIP_SYNC`;
/// `pm_async=off` clears async) and keep what is written.
fn pm_sync_switches_default_and_store() -> TestResult {
    let (sync, pm_async) = (sync_on_suspend_enabled(), PM_ASYNC.load(Ordering::Acquire));
    let r = (|| {
        PM_ASYNC.store(u32::MAX, Ordering::Release);
        let expected = u32::from(narf_boot::args().value("pm_async") != Some("off"));
        if pm_async_enabled() != expected {
            return Err("pm_async must default to 1 unless pm_async=off");
        }
        set_pm_async(0);
        if pm_async_enabled() != 0 {
            return Err("a written pm_async must stick");
        }
        set_sync_on_suspend(false);
        if sync_on_suspend_enabled() {
            return Err("a written sync_on_suspend must stick");
        }
        set_sync_on_suspend(true);
        if !sync_on_suspend_enabled() {
            return Err("sync_on_suspend must turn back on");
        }
        Ok(())
    })();
    set_sync_on_suspend(sync);
    PM_ASYNC.store(pm_async, Ordering::Release);
    match r {
        Ok(()) => TestResult::Pass,
        Err(e) => TestResult::Fail(e),
    }
}
kernel_test_in!("power/pm_sync", pm_sync_switches_default_and_store);
