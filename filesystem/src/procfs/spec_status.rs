// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 1992 by Linus Torvalds
// Linux sources for portions of this file:
// - fs/proc/array.c (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.1-rc5/fs/proc/array.c
//   Original authors: Linus Torvalds, based on ideas by Darren Senn
// Modified for NARF, 2026-12-08.

//! The speculation lines of `/proc/<pid>/status`: the second half of Linux's
//! `task_seccomp` (`fs/proc/array.c`).
//!
//! Linux prints, after `Seccomp_filters:`, what
//! `arch_prctl_spec_ctrl_get(task, PR_SPEC_STORE_BYPASS)` and
//! `arch_prctl_spec_ctrl_get(task, PR_SPEC_INDIRECT_BRANCH)` return for the
//! task, as text. The values here are those return values: a
//! `PR_SPEC_*` mask (`include/uapi/linux/prctl.h`) or a negative errno.

const PR_SPEC_NOT_AFFECTED: i64 = 0;
const PR_SPEC_PRCTL: i64 = 1 << 0;
const PR_SPEC_ENABLE: i64 = 1 << 1;
const PR_SPEC_DISABLE: i64 = 1 << 2;
const PR_SPEC_FORCE_DISABLE: i64 = 1 << 3;
const EINVAL: i64 = 22;

/// The text after `Speculation_Store_Bypass:\t`. `PR_SPEC_PRCTL |
/// PR_SPEC_DISABLE_NOEXEC` has no case of its own in Linux and reads
/// `vulnerable`, as does an errno other than `EINVAL`.
pub(super) fn store_bypass(state: i64) -> &'static str {
    const FORCE_MITIGATED: i64 = PR_SPEC_PRCTL | PR_SPEC_FORCE_DISABLE;
    const MITIGATED: i64 = PR_SPEC_PRCTL | PR_SPEC_DISABLE;
    const VULNERABLE: i64 = PR_SPEC_PRCTL | PR_SPEC_ENABLE;
    match state {
        s if s == -EINVAL => "unknown",
        PR_SPEC_NOT_AFFECTED => "not vulnerable",
        FORCE_MITIGATED => "thread force mitigated",
        MITIGATED => "thread mitigated",
        VULNERABLE => "thread vulnerable",
        PR_SPEC_DISABLE => "globally mitigated",
        _ => "vulnerable",
    }
}

/// The text after `SpeculationIndirectBranch:\t`.
pub(super) fn indirect_branch(state: i64) -> &'static str {
    const FORCE_DISABLED: i64 = PR_SPEC_PRCTL | PR_SPEC_FORCE_DISABLE;
    const DISABLED: i64 = PR_SPEC_PRCTL | PR_SPEC_DISABLE;
    const ENABLED: i64 = PR_SPEC_PRCTL | PR_SPEC_ENABLE;
    match state {
        s if s == -EINVAL => "unsupported",
        PR_SPEC_NOT_AFFECTED => "not affected",
        FORCE_DISABLED => "conditional force disabled",
        DISABLED => "conditional disabled",
        ENABLED => "conditional enabled",
        PR_SPEC_ENABLE => "always enabled",
        PR_SPEC_DISABLE => "always disabled",
        _ => "unknown",
    }
}
