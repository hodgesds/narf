// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! What `perf_event_open` decides from the attribute and the caller alone:
//! `perf_copy_attr`, the paranoid levels and `perf_check_permission`.
//!
//! # Linux references (GPL-2.0-or-later), `kernel/events/core.c`
//!
//! - `perf_copy_attr`, `perf_check_permission`, the checks of
//!   `perf_event_open` before `get_unused_fd_flags` and those of
//!   `perf_event_alloc` before `perf_init_event`

use super::branches::pmu_has;
use super::{max_sample_rate, PERF_FORMAT_SUPPORTED};
use crate::errno::*;
use crate::handlers::{capable, capable_over_task, copy_from_user, copy_to_user};
use narf_filesystem::procfs::sys_kernel::{perf_event_max_stack, perf_event_paranoid};
use narf_linux_perf_uapi::{
    PerfEventAttr, PERF_ATTR_FLAG_ENABLE_ON_EXEC, PERF_ATTR_FLAG_EXCLUDE_CALLCHAIN_KERNEL,
    PERF_ATTR_FLAG_EXCLUDE_HV, PERF_ATTR_FLAG_EXCLUDE_KERNEL, PERF_ATTR_FLAG_EXCLUDE_USER,
    PERF_ATTR_FLAG_FREQ, PERF_ATTR_FLAG_INHERIT, PERF_ATTR_FLAG_INHERIT_THREAD,
    PERF_ATTR_FLAG_NAMESPACES, PERF_ATTR_FLAG_REMOVE_ON_EXEC, PERF_ATTR_FLAG_SIGTRAP,
    PERF_ATTR_FLAG_TEXT_POKE, PERF_ATTR_RESERVED_1, PERF_ATTR_SIZE_VER0, PERF_AUX_ACTION_PAUSE,
    PERF_AUX_ACTION_RESUME, PERF_AUX_ACTION_START_PAUSED, PERF_SAMPLE_BRANCH_HV,
    PERF_SAMPLE_BRANCH_KERNEL, PERF_SAMPLE_BRANCH_MAX, PERF_SAMPLE_BRANCH_PLM_ALL,
    PERF_SAMPLE_BRANCH_STACK, PERF_SAMPLE_BRANCH_USER, PERF_SAMPLE_CALLCHAIN, PERF_SAMPLE_MAX,
    PERF_SAMPLE_PHYS_ADDR, PERF_SAMPLE_READ, PERF_SAMPLE_REGS_INTR, PERF_SAMPLE_REGS_USER,
    PERF_SAMPLE_STACK_USER, PERF_SAMPLE_TID, PERF_SAMPLE_WEIGHT, PERF_SAMPLE_WEIGHT_STRUCT,
};

/// `include/uapi/linux/capability.h`. `CAP_PERFMON` was split out of
/// `CAP_SYS_ADMIN` in Linux 5.8; `perfmon_capable()` accepts either.
const CAP_KILL: u32 = 5;
const CAP_SYS_ADMIN: u32 = 21;
const CAP_PERFMON: u32 = 38;

/// `offsetof(struct perf_event_attr, size)`.
const ATTR_SIZE_OFFSET: u64 = 4;
/// `size > PAGE_SIZE` in `perf_copy_attr`.
const ATTR_SIZE_MAX: u32 = 4096;

/// `perfmon_capable()`.
pub(super) fn perfmon_capable() -> bool {
    capable(CAP_PERFMON) || capable(CAP_SYS_ADMIN)
}

/// The levels of `/proc/sys/kernel/perf_event_paranoid` that each keep
/// something for `perfmon_capable()` callers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Guarded {
    /// `perf_allow_kernel`: what the kernel does, above level 1.
    Kernel,
    /// `perf_allow_cpu`: events of a CPU, above level 0.
    Cpu,
    /// `perf_allow_tracepoint`: the records of tracepoints, above level -1.
    Tracepoint,
}

/// `perf_allow_kernel`, `perf_allow_cpu` and `perf_allow_tracepoint` for one
/// level and caller: 0 or the errno.
pub(super) fn paranoid_verdict(what: Guarded, paranoid: i32, perfmon: bool) -> Result<(), i64> {
    let (free_up_to, errno) = match what {
        Guarded::Kernel => (1, EACCES),
        Guarded::Cpu => (0, EACCES),
        Guarded::Tracepoint => (-1, EPERM),
    };
    if paranoid > free_up_to && !perfmon {
        Err(errno)
    } else {
        Ok(())
    }
}

/// [`paranoid_verdict`] for the caller, now.
pub(super) fn allow(what: Guarded) -> Result<(), i64> {
    paranoid_verdict(what, perf_event_paranoid(), perfmon_capable())
}

/// `perf_copy_attr`: the attribute at `uattr`, checked. A structure of a size
/// that this kernel does not know is `E2BIG`, and the caller finds the size it
/// does know in `uattr->size`.
pub(super) fn copy_attr(uattr: u64) -> Result<PerfEventAttr, i64> {
    const KNOWN: usize = core::mem::size_of::<PerfEventAttr>();
    let too_big = || {
        // SAFETY: `uattr` is the user's pointer; the helper checks the range,
        // and a fault is not reported, as `put_user`'s result is not.
        let _ = unsafe {
            copy_to_user(
                uattr.wrapping_add(ATTR_SIZE_OFFSET),
                &(KNOWN as u32).to_ne_bytes(),
            )
        };
        E2BIG
    };
    if uattr == 0 {
        return Err(EFAULT);
    }
    let mut word = [0u8; 4];
    // SAFETY: `uattr` is the user's pointer; the helper checks the range.
    if unsafe { copy_from_user(&mut word, uattr.wrapping_add(ATTR_SIZE_OFFSET)) }.is_err() {
        return Err(EFAULT);
    }
    // "ABI compatibility quirk"
    let size = match u32::from_ne_bytes(word) {
        0 => PERF_ATTR_SIZE_VER0,
        size => size,
    };
    if !(PERF_ATTR_SIZE_VER0..=ATTR_SIZE_MAX).contains(&size) {
        return Err(too_big());
    }

    // copy_struct_from_user: what is past the known structure has to be zero.
    let mut at = KNOWN;
    while at < size as usize {
        let mut chunk = [0u8; 64];
        let len = chunk.len().min(size as usize - at);
        // SAFETY: the chunk lies in the `size` bytes the user declared; the
        // helper checks the range.
        if unsafe { copy_from_user(&mut chunk[..len], uattr + at as u64) }.is_err() {
            return Err(EFAULT);
        }
        if chunk.iter().any(|&byte| byte != 0) {
            return Err(too_big());
        }
        at += len;
    }
    let mut attr = PerfEventAttr::default();
    // SAFETY: `attr` is a live local of integers without padding, for which
    // every byte pattern is valid; the slice covers exactly it.
    let bytes = unsafe {
        core::slice::from_raw_parts_mut(core::ptr::from_mut(&mut attr).cast::<u8>(), KNOWN)
    };
    // SAFETY: the bytes lie in what the user declared; the helper checks the
    // range.
    if unsafe { copy_from_user(&mut bytes[..KNOWN.min(size as usize)], uattr) }.is_err() {
        return Err(EFAULT);
    }
    attr.size = size;
    check_attr(&mut attr, allow(Guarded::Kernel))?;
    if attr.sample_max_stack == 0 {
        // The field has 16 bits; so has Linux's, which takes the limit as
        // this does.
        attr.sample_max_stack = perf_event_max_stack() as u16;
    }
    Ok(attr)
}

/// `perf_reg_validate`: a set of registers to sample.
#[cfg(target_arch = "x86_64")]
fn check_regs(mask: u64) -> Result<(), i64> {
    // DS, ES, FS and GS (REG_NOSUPPORT), and what lies between R15 and the
    // XMM registers (PERF_REG_X86_RESERVED).
    const REFUSED: u64 = 0xff00_f000;
    if mask == 0 || mask & REFUSED != 0 {
        Err(EINVAL)
    } else {
        Ok(())
    }
}

/// `perf_reg_validate`: a set of registers to sample. NARF gives no SVE state
/// to user space, so there is no vector granule to sample either.
#[cfg(target_arch = "aarch64")]
fn check_regs(mask: u64) -> Result<(), i64> {
    const PERF_REG_ARM64_MAX: u32 = 33;
    if mask == 0 || mask >> PERF_REG_ARM64_MAX != 0 {
        Err(EINVAL)
    } else {
        Ok(())
    }
}

/// The part of `perf_copy_attr` after the copy. `allow_kernel` is the caller's
/// `perf_allow_kernel()`.
pub(super) fn check_attr(
    attr: &mut PerfEventAttr,
    allow_kernel: Result<(), i64>,
) -> Result<(), i64> {
    const AUX_ACTIONS: u32 =
        PERF_AUX_ACTION_START_PAUSED | PERF_AUX_ACTION_PAUSE | PERF_AUX_ACTION_RESUME;
    let flag = |flag: u64| attr.flags & flag != 0;
    // `__reserved_1`, `__reserved_2` and `__reserved_3`; the word that holds
    // the last is `aux_action`.
    if flag(PERF_ATTR_RESERVED_1)
        || attr.__reserved_2 != 0
        || attr.__reserved_3 & !AUX_ACTIONS != 0
        || attr.sample_type & !(PERF_SAMPLE_MAX - 1) != 0
        || attr.read_format & !PERF_FORMAT_SUPPORTED != 0
    {
        return Err(EINVAL);
    }
    let sampled = attr.sample_type;
    if sampled & PERF_SAMPLE_BRANCH_STACK != 0 {
        let mut mask = attr.branch_sample_type;
        // "only using defined bits", "at least one branch bit must be set"
        if mask & !(PERF_SAMPLE_BRANCH_MAX - 1) != 0 || mask & !PERF_SAMPLE_BRANCH_PLM_ALL == 0 {
            return Err(EINVAL);
        }
        // "propagate priv level, when not set for branch"
        if mask & PERF_SAMPLE_BRANCH_PLM_ALL == 0 {
            for (excluded, level) in [
                (PERF_ATTR_FLAG_EXCLUDE_KERNEL, PERF_SAMPLE_BRANCH_KERNEL),
                (PERF_ATTR_FLAG_EXCLUDE_USER, PERF_SAMPLE_BRANCH_USER),
                (PERF_ATTR_FLAG_EXCLUDE_HV, PERF_SAMPLE_BRANCH_HV),
            ] {
                if !flag(excluded) {
                    mask |= level;
                }
            }
        }
        // "privileged levels capture (kernel, hv): check permissions"
        if mask & (PERF_SAMPLE_BRANCH_KERNEL | PERF_SAMPLE_BRANCH_HV) != 0 {
            allow_kernel?;
        }
        attr.branch_sample_type = mask;
    }
    if sampled & PERF_SAMPLE_REGS_USER != 0 {
        check_regs(attr.sample_regs_user)?;
    }
    // "We have __u32 type for the size, but so far we can only use __u16 as
    // maximum due to the __u16 sample size limit."
    if sampled & PERF_SAMPLE_STACK_USER != 0
        && (attr.sample_stack_user >= u32::from(u16::MAX) || attr.sample_stack_user & 7 != 0)
    {
        return Err(EINVAL);
    }
    if sampled & PERF_SAMPLE_REGS_INTR != 0 {
        check_regs(attr.sample_regs_intr)?;
    }
    #[cfg(not(feature = "cgroup"))]
    if sampled & narf_linux_perf_uapi::PERF_SAMPLE_CGROUP != 0 {
        return Err(EINVAL);
    }
    let flag = |flag: u64| attr.flags & flag != 0;
    if (sampled & PERF_SAMPLE_WEIGHT != 0 && sampled & PERF_SAMPLE_WEIGHT_STRUCT != 0)
        || (!flag(PERF_ATTR_FLAG_INHERIT) && flag(PERF_ATTR_FLAG_INHERIT_THREAD))
        || (flag(PERF_ATTR_FLAG_REMOVE_ON_EXEC) && flag(PERF_ATTR_FLAG_ENABLE_ON_EXEC))
        || (flag(PERF_ATTR_FLAG_SIGTRAP) && !flag(PERF_ATTR_FLAG_REMOVE_ON_EXEC))
    {
        return Err(EINVAL);
    }
    Ok(())
}

/// What `perf_event_open` checks between `perf_copy_attr` and the cgroup mode:
/// who may ask for this, and the rate or period.
pub(super) fn check_open(
    attr: &PerfEventAttr,
    allow_kernel: Result<(), i64>,
    perfmon: bool,
    max_rate: u64,
) -> Result<(), i64> {
    let flag = |flag: u64| attr.flags & flag != 0;
    if !flag(PERF_ATTR_FLAG_EXCLUDE_KERNEL)
        || flag(PERF_ATTR_FLAG_TEXT_POKE)
        || (attr.sample_type & PERF_SAMPLE_CALLCHAIN != 0
            && !flag(PERF_ATTR_FLAG_EXCLUDE_CALLCHAIN_KERNEL))
    {
        allow_kernel?;
    }
    if flag(PERF_ATTR_FLAG_NAMESPACES) && !perfmon {
        return Err(EACCES);
    }
    if flag(PERF_ATTR_FLAG_FREQ) {
        if attr.sample_period_or_freq > max_rate {
            return Err(EINVAL);
        }
    } else if attr.sample_period_or_freq & (1 << 63) != 0 {
        return Err(EINVAL);
    }
    // "Only privileged users can get physical addresses"
    if attr.sample_type & PERF_SAMPLE_PHYS_ADDR != 0 {
        allow_kernel?;
    }
    Ok(())
}

/// [`check_open`] for the caller, now.
pub(super) fn caller_may_open(attr: &PerfEventAttr) -> Result<(), i64> {
    check_open(
        attr,
        allow(Guarded::Kernel),
        perfmon_capable(),
        max_sample_rate(),
    )
}

/// `perf_check_permission`: whether `task` may have an event on `target`. A
/// caller that may not signal and profile every task has to pass the checks
/// of ptrace. The mode, `PTRACE_MODE_READ` or for `sigtrap`
/// `PTRACE_MODE_ATTACH`, makes no difference without a security module.
pub(super) fn may_profile(attr: &PerfEventAttr, task: u64, target: u64) -> bool {
    let mut privileged = perfmon_capable();
    if attr.flags & PERF_ATTR_FLAG_SIGTRAP != 0 {
        privileged = privileged && capable_over_task(target, CAP_KILL);
    }
    privileged || crate::handlers::ptrace_may_access(task, target)
}

/// What `perf_event_alloc` checks before it looks for a PMU: `cpu` and the
/// combinations of attributes that no PMU can have. `cpus` is `nr_cpu_ids`.
pub(super) fn check_alloc(
    attr: &PerfEventAttr,
    cpu: i32,
    has_task: bool,
    cpus: usize,
) -> Result<(), i64> {
    let known = usize::try_from(cpu).is_ok_and(|cpu| cpu < cpus);
    if !known && (!has_task || cpu != -1) {
        return Err(EINVAL);
    }
    // "Requires a task: avoid signalling random tasks."
    if attr.flags & PERF_ATTR_FLAG_SIGTRAP != 0 && !has_task {
        return Err(EINVAL);
    }
    // "We do not support PERF_SAMPLE_READ on inherited events unless
    // PERF_SAMPLE_TID is also selected".
    if attr.flags & PERF_ATTR_FLAG_INHERIT != 0
        && attr.sample_type & PERF_SAMPLE_READ != 0
        && attr.sample_type & PERF_SAMPLE_TID == 0
    {
        return Err(EINVAL);
    }
    Ok(())
}

/// What `event_init` of the PMUs that are not of the CPU's counters begins with:
/// only a CPU's own PMU can record branches.
pub(super) fn check_branches(attr: &PerfEventAttr) -> Result<(), i64> {
    if pmu_has(attr) {
        Ok(())
    } else {
        Err(EOPNOTSUPP)
    }
}

/// `has_extended_regs`: whether `attr` names registers past the 32 ordinary
/// ones, sampled or not. arm64 has no such mask. No x86 PMU here samples them
/// (`PERF_PMU_CAP_EXTENDED_REGS`).
pub(super) fn has_extended_regs(attr: &PerfEventAttr) -> bool {
    // PERF_REG_EXTENDED_MASK
    const EXTENDED: u64 = if cfg!(target_arch = "x86_64") {
        0xffff_ffff_0000_0000
    } else {
        0
    };
    (attr.sample_regs_user | attr.sample_regs_intr) & EXTENDED != 0
}

/// What `perf_try_init_event` refuses once `event_init` has taken the event.
pub(super) fn check_extended_regs(attr: &PerfEventAttr) -> Result<(), i64> {
    if has_extended_regs(attr) {
        Err(EOPNOTSUPP)
    } else {
        Ok(())
    }
}

/// The rules above, for attributes and callers that the syscall's own tests
/// would need other credentials or another CPU for.
fn smoke_perf_attr_rules_match_linux() -> narf_kernel_test::TestResult {
    use narf_kernel_test::TestResult;
    use narf_linux_perf_uapi::PERF_SAMPLE_BRANCH_ANY;
    let base = PerfEventAttr {
        flags: PERF_ATTR_FLAG_EXCLUDE_KERNEL | PERF_ATTR_FLAG_EXCLUDE_HV,
        ..PerfEventAttr::default()
    };
    let check = |edit: &dyn Fn(&mut PerfEventAttr)| {
        let mut attr = base;
        edit(&mut attr);
        check_attr(&mut attr, Err(EACCES)).map(|()| attr.branch_sample_type)
    };
    type Edit = fn(&mut PerfEventAttr);
    let invalid: [(Edit, &'static str); 14] = [
        (|a| a.flags |= 1 << 40, "a reserved attribute bit"),
        (|a| a.__reserved_2 = 1, "__reserved_2"),
        (|a| a.__reserved_3 = 8, "__reserved_3"),
        (|a| a.sample_type = PERF_SAMPLE_MAX, "a sample bit"),
        (|a| a.read_format = 1 << 5, "a read format bit"),
        (
            |a| {
                a.sample_type = PERF_SAMPLE_BRANCH_STACK;
                a.branch_sample_type = PERF_SAMPLE_BRANCH_USER;
            },
            "a branch stack of no branches",
        ),
        (
            |a| {
                a.sample_type = PERF_SAMPLE_BRANCH_STACK;
                a.branch_sample_type = PERF_SAMPLE_BRANCH_MAX;
            },
            "an unknown branch type",
        ),
        (
            |a| a.sample_type = PERF_SAMPLE_REGS_USER,
            "no user registers",
        ),
        (
            |a| {
                a.sample_type = PERF_SAMPLE_REGS_INTR;
                a.sample_regs_intr = 1 << 40;
                // PERF_REG_X86_DS: x86's bit 40 is an XMM register.
                #[cfg(target_arch = "x86_64")]
                {
                    a.sample_regs_intr = 1 << 12;
                }
            },
            "a register that cannot be sampled",
        ),
        (
            |a| {
                a.sample_type = PERF_SAMPLE_STACK_USER;
                a.sample_stack_user = 12;
            },
            "an unaligned stack size",
        ),
        (
            |a| a.sample_type = PERF_SAMPLE_WEIGHT | PERF_SAMPLE_WEIGHT_STRUCT,
            "both weights",
        ),
        (
            |a| a.flags |= PERF_ATTR_FLAG_INHERIT_THREAD,
            "inherit_thread alone",
        ),
        (
            |a| a.flags |= PERF_ATTR_FLAG_REMOVE_ON_EXEC | PERF_ATTR_FLAG_ENABLE_ON_EXEC,
            "removed and enabled by exec",
        ),
        (
            |a| a.flags |= PERF_ATTR_FLAG_SIGTRAP,
            "sigtrap past an exec",
        ),
    ];
    for (edit, what) in invalid {
        if check(&edit) != Err(EINVAL) {
            return TestResult::Fail(what);
        }
    }
    let branches = |a: &mut PerfEventAttr| {
        a.sample_type = PERF_SAMPLE_BRANCH_STACK;
        a.branch_sample_type = PERF_SAMPLE_BRANCH_ANY;
    };
    if check(&branches) != Ok(PERF_SAMPLE_BRANCH_ANY | PERF_SAMPLE_BRANCH_USER)
        || check(&|a| {
            branches(a);
            a.branch_sample_type |= PERF_SAMPLE_BRANCH_KERNEL;
        }) != Err(EACCES)
        || check(&|_| {}) != Ok(0)
    {
        return TestResult::Fail("wrong privilege level of a branch stack");
    }

    // The levels of perf_event_paranoid.
    for (what, level, verdict) in [
        (Guarded::Kernel, 1, Ok(())),
        (Guarded::Kernel, 2, Err(EACCES)),
        (Guarded::Cpu, 0, Ok(())),
        (Guarded::Cpu, 1, Err(EACCES)),
        (Guarded::Tracepoint, -1, Ok(())),
        (Guarded::Tracepoint, 0, Err(EPERM)),
    ] {
        if paranoid_verdict(what, level, false) != verdict
            || paranoid_verdict(what, level, true) != Ok(())
        {
            return TestResult::Fail("wrong perf_event_paranoid level");
        }
    }

    // Permission comes before the rate, the rate before physical addresses.
    let open = |flags: u64, sample_type: u64, value: u64| {
        let attr = PerfEventAttr {
            flags,
            sample_type,
            sample_period_or_freq: value,
            ..PerfEventAttr::default()
        };
        check_open(&attr, Err(EACCES), false, 1000)
    };
    let user = PERF_ATTR_FLAG_EXCLUDE_KERNEL;
    if open(PERF_ATTR_FLAG_FREQ, 0, 2000) != Err(EACCES)
        || open(user | PERF_ATTR_FLAG_FREQ, 0, 2000) != Err(EINVAL)
        || open(user | PERF_ATTR_FLAG_FREQ, 0, 1000) != Ok(())
        || open(user, PERF_SAMPLE_PHYS_ADDR, 1 << 63) != Err(EINVAL)
        || open(user, PERF_SAMPLE_PHYS_ADDR, 1) != Err(EACCES)
        || open(user, PERF_SAMPLE_CALLCHAIN, 1) != Err(EACCES)
        || open(
            user | PERF_ATTR_FLAG_EXCLUDE_CALLCHAIN_KERNEL,
            PERF_SAMPLE_CALLCHAIN,
            1,
        ) != Ok(())
        || open(user | PERF_ATTR_FLAG_NAMESPACES, 0, 1) != Err(EACCES)
        || open(user | PERF_ATTR_FLAG_TEXT_POKE, 0, 1) != Err(EACCES)
    {
        return TestResult::Fail("wrong order of the checks before an event is looked for");
    }

    // perf_event_alloc.
    let inherited_read = PerfEventAttr {
        flags: PERF_ATTR_FLAG_INHERIT,
        sample_type: PERF_SAMPLE_READ,
        ..PerfEventAttr::default()
    };
    let with_tid = PerfEventAttr {
        sample_type: PERF_SAMPLE_READ | PERF_SAMPLE_TID,
        ..inherited_read
    };
    if check_alloc(&base, -1, true, 4) != Ok(())
        || check_alloc(&base, -1, false, 4) != Err(EINVAL)
        || check_alloc(&base, 3, false, 4) != Ok(())
        || check_alloc(&base, 4, true, 4) != Err(EINVAL)
        || check_alloc(&base, -2, true, 4) != Err(EINVAL)
        || check_alloc(&inherited_read, -1, true, 4) != Err(EINVAL)
        || check_alloc(&with_tid, -1, true, 4) != Ok(())
    {
        return TestResult::Fail("wrong CPU or combination taken for an event");
    }
    TestResult::Pass
}
narf_kernel_test::kernel_test_in!("syscall_abi/perf_attr", smoke_perf_attr_rules_match_linux);
