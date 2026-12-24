// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: NARF contributors
// Linux sources for portions of this file:
// - kernel/events/core.c (GPL-2.0)
// - arch/x86/events/utils.c (GPL-2.0)
//   Derived work from Linux v7.3
// Modified for NARF, 2026-12-24. The checks of branch_sample_type
// (perf_copy_attr) and the branch stack of a record (perf_output_sample) are
// adapted from core.c, where the code of a branch is read from (get_branch_type)
// from utils.c.

//! Branch stacks (`PERF_SAMPLE_BRANCH_STACK`): what an event may ask for, and
//! how a sample's branches get into its record. Which branches there are is up
//! to the PMU: on x86 AMD's branch records
//! (`narf_arch::x86_64::pmu_lbr`), and nothing yet elsewhere.

use super::*;

/// `PERF_SAMPLE_BRANCH_*`.
const BRANCH_USER: u64 = 1 << 0;
const BRANCH_KERNEL: u64 = 1 << 1;
const BRANCH_HV: u64 = 1 << 2;
const BRANCH_HW_INDEX: u64 = 1 << 17;
const BRANCH_MAX: u64 = 1 << 20;
const BRANCH_PLM_ALL: u64 = BRANCH_USER | BRANCH_KERNEL | BRANCH_HV;

/// `perf_copy_attr` for `branch_sample_type`: the filter is checked, and gets
/// the event's privilege levels if it has none. Without
/// `PERF_SAMPLE_BRANCH_STACK` there is no filter (`perf_event_alloc`).
/// `may_see_kernel` is `perf_allow_kernel`.
pub(super) fn check_attr(
    attr: &mut PerfEventAttr,
    may_see_kernel: impl FnOnce() -> bool,
) -> Result<(), i64> {
    if attr.sample_type & PERF_SAMPLE_BRANCH_STACK == 0 {
        attr.branch_sample_type = 0;
        return Ok(());
    }
    let mut mask = attr.branch_sample_type;
    // "only using defined bits", "at least one branch bit must be set"
    if mask & !(BRANCH_MAX - 1) != 0 || mask & !BRANCH_PLM_ALL == 0 {
        return Err(EINVAL);
    }
    if mask & BRANCH_PLM_ALL == 0 {
        for (excluded, level) in [
            (PERF_ATTR_FLAG_EXCLUDE_KERNEL, BRANCH_KERNEL),
            (PERF_ATTR_FLAG_EXCLUDE_USER, BRANCH_USER),
            (PERF_ATTR_FLAG_EXCLUDE_HV, BRANCH_HV),
        ] {
            if attr.flags & excluded == 0 {
                mask |= level;
            }
        }
        attr.branch_sample_type = mask;
    }
    if mask & (BRANCH_KERNEL | BRANCH_HV) != 0 && !may_see_kernel() {
        return Err(EACCES);
    }
    Ok(())
}

/// Whether the PMU of `attr`, which is not a registered one, can have events
/// with this branch stack at all. Only a CPU's own PMU can; whether it does is
/// for `filter_of` to say.
pub(super) fn pmu_has(attr: &PerfEventAttr) -> bool {
    attr.branch_sample_type == 0
        || cfg!(target_arch = "x86_64")
            && !matches!(
                attr.type_,
                PERF_TYPE_SOFTWARE | PERF_TYPE_TRACEPOINT | PERF_TYPE_BREAKPOINT
            )
}

/// `amd_pmu_lbr_hw_config`: the branches that an event of the core PMU wants,
/// `EOPNOTSUPP` where the CPU does not record them.
#[cfg(target_arch = "x86_64")]
pub(super) fn filter_of(attr: &PerfEventAttr) -> Result<Option<BranchFilter>, i64> {
    if attr.branch_sample_type == 0 {
        return Ok(None);
    }
    BranchFilter::new(attr.branch_sample_type)
        .map(Some)
        .map_err(|_| EOPNOTSUPP)
}

/// The branches of this CPU up to the overflow that is being served. NMI-safe:
/// code that cannot be read at once counts as not there.
#[cfg(target_arch = "x86_64")]
pub(super) fn read_stack() -> narf_arch::x86_64::pmu_lbr::BranchStack {
    use narf_memory::AddressSpace;
    // The space is the running task's, which cannot go meanwhile, so the
    // reference is not the last one.
    let space = narf_scheduler::try_current_address_space();
    let mut user = space.as_deref().and_then(AddressSpace::nofault_reader);
    narf_arch::x86_64::pmu_lbr::read_stack(|address, code| {
        if address >> 63 != 0 {
            return narf_scheduler::unwind::read_kernel_text(address, code);
        }
        (user.as_mut()).map_or(0, |reader| reader.read(address, code))
    })
}

/// What of the branches in `pmu` a record for `attr` has: the first
/// `sample_max_stack`. `None` if the PMU says nothing of them.
fn reported<'a>(attr: &PerfEventAttr, pmu: &'a PmuSample) -> Option<&'a [[u64; 3]]> {
    let entries = pmu.branches()?;
    Some(&entries[..entries.len().min(usize::from(attr.sample_max_stack))])
}

const fn has_index(attr: &PerfEventAttr) -> bool {
    attr.branch_sample_type & BRANCH_HW_INDEX != 0
}

/// How many words the branch stack of a record has after its first.
pub(super) fn extra_words(attr: &PerfEventAttr, pmu: &PmuSample) -> u32 {
    if attr.sample_type & PERF_SAMPLE_BRANCH_STACK == 0 {
        return 0;
    }
    reported(attr, pmu).map_or(0, |entries| {
        3 * entries.len() as u32 + u32::from(has_index(attr))
    })
}

/// `perf_output_sample` for `PERF_SAMPLE_BRANCH_STACK`: how many branches, the
/// index of the last one's register pair if the event asks for it, and the
/// branches. "We always store at least the value of nr."
pub(super) fn append(record: &mut Vec<u8>, attr: &PerfEventAttr, pmu: &PmuSample) {
    let mut push = |word: u64| record.extend_from_slice(&word.to_ne_bytes());
    let Some(entries) = reported(attr, pmu) else {
        push(0);
        return;
    };
    push(entries.len() as u64);
    if has_index(attr) {
        // "Internal register renaming always ensures that LBR From[0] and LBR
        // To[0] always represent the TOS."
        push(0);
    }
    for word in entries.iter().flatten() {
        push(*word);
    }
}

#[cfg(feature = "kernel-test")]
mod tests {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    const BRANCH_ANY: u64 = 1 << 3;

    fn attr(filter: u64, flags: u64) -> PerfEventAttr {
        PerfEventAttr {
            sample_type: PERF_SAMPLE_BRANCH_STACK,
            branch_sample_type: filter,
            flags,
            sample_max_stack: 127,
            ..PerfEventAttr::default()
        }
    }

    /// perf_copy_attr's checks of branch_sample_type.
    fn smoke_perf_branch_filter_checks() -> TestResult {
        let check = |filter, flags, kernel| {
            let mut attr = attr(filter, flags);
            check_attr(&mut attr, || kernel).map(|()| attr.branch_sample_type)
        };
        let user_only = PERF_ATTR_FLAG_EXCLUDE_KERNEL | PERF_ATTR_FLAG_EXCLUDE_HV;
        for (filter, flags, kernel, expected) in [
            (BRANCH_MAX | BRANCH_ANY, 0, true, Err(EINVAL)),
            (BRANCH_USER, 0, true, Err(EINVAL)),
            (0, 0, true, Err(EINVAL)),
            (BRANCH_ANY, user_only, false, Ok(BRANCH_ANY | BRANCH_USER)),
            (BRANCH_ANY, 0, true, Ok(BRANCH_ANY | BRANCH_PLM_ALL)),
            (BRANCH_ANY, 0, false, Err(EACCES)),
            (BRANCH_ANY | BRANCH_KERNEL, user_only, false, Err(EACCES)),
            (
                BRANCH_ANY | BRANCH_USER,
                0,
                false,
                Ok(BRANCH_ANY | BRANCH_USER),
            ),
        ] {
            if check(filter, flags, kernel) != expected {
                return TestResult::Fail("a branch filter differs from perf_copy_attr");
            }
        }
        // Without the sample bit the field says nothing.
        let mut unused = attr(u64::MAX, 0);
        unused.sample_type = 0;
        if check_attr(&mut unused, || false).is_err() || unused.branch_sample_type != 0 {
            return TestResult::Fail("a branch filter without a branch stack");
        }
        let mut software = attr(BRANCH_ANY, 0);
        software.type_ = PERF_TYPE_SOFTWARE;
        if pmu_has(&software) || !pmu_has(&unused) {
            return TestResult::Fail("the branch stack of a software event");
        }
        TestResult::Pass
    }
    kernel_test_in!("userspace/perf_pmus", smoke_perf_branch_filter_checks);

    /// The branch stack of a record whose PMU recorded no branches.
    fn smoke_perf_branch_stack_without_records() -> TestResult {
        let attr = attr(BRANCH_ANY | BRANCH_HW_INDEX, 0);
        let mut record = Vec::new();
        append(&mut record, &attr, &PmuSample::NONE);
        if record != [0u8; 8] || extra_words(&attr, &PmuSample::NONE) != 0 {
            return TestResult::Fail("an empty branch stack is not its count alone");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "userspace/perf_pmus",
        smoke_perf_branch_stack_without_records
    );
}
