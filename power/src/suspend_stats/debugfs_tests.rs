// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! `suspend_stats_show`'s text, against Linux 7.4-rc6
//! `kernel/power/main.c`.

use narf_kernel_test::{kernel_test_in, TestResult};

use super::super::{
    __reset_for_test, __restore_for_test, dpm_save_errno, dpm_save_failed_dev,
    dpm_save_failed_step, snapshot, SuspendStep,
};

fn smoke_debugfs_suspend_stats_text() -> TestResult {
    let saved = snapshot();
    __reset_for_test();
    let empty = "success: 0\nfail: 0\nfailed_freeze: 0\nfailed_prepare: 0\n\
                 failed_suspend: 0\nfailed_suspend_late: 0\nfailed_suspend_noirq: 0\n\
                 failed_resume_noirq: 0\nfailed_resume_early: 0\nfailed_resume: 0\n\
                 failures:\n  last_failed_dev:\t\n\t\t\t\n  last_failed_errno:\t0\n\t\t\t0\n\
                 \x20 last_failed_step:\t\n\t\t\t\n";
    let ok_empty = snapshot().debugfs_text() == empty;
    dpm_save_failed_dev("0000:00:14.0");
    dpm_save_failed_dev("serial8250");
    dpm_save_errno(-16);
    dpm_save_failed_step(SuspendStep::SuspendLate);
    let text = snapshot().debugfs_text();
    __restore_for_test(saved);
    if !ok_empty {
        return TestResult::Fail("empty stats text");
    }
    let tail = "failures:\n  last_failed_dev:\tserial8250\n\t\t\t0000:00:14.0\n\
                \x20 last_failed_errno:\t-16\n\t\t\t0\n\
                \x20 last_failed_step:\tsuspend_late\n\t\t\t\n";
    if !text.ends_with(tail) {
        return TestResult::Fail("failure rings");
    }
    TestResult::Pass
}
kernel_test_in!(
    "power/suspend_stats_debugfs",
    smoke_debugfs_suspend_stats_text
);
