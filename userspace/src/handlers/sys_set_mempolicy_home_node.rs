// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

#[allow(unused_imports)]
use super::*;

/// `set_mempolicy_home_node(addr, len, home_node, flags)` — update the
/// distance anchor of existing MPOL_BIND or MPOL_PREFERRED_MANY policies
/// overlapping the range.
pub(crate) fn sys_set_mempolicy_home_node(ctx: &mut dyn TrapContext) {
    let a = *ctx.args();
    if a.arg3 != 0 || a.arg0 & 0xFFF != 0 || a.arg2 >= numa_node_count() as u64 {
        ctx.set_return(errno_ret(EINVAL));
        return;
    }
    let len = match a.arg1.checked_add(4095) {
        Some(v) => v & !4095,
        None => {
            ctx.set_return(errno_ret(EINVAL));
            return;
        }
    };
    if len == 0 {
        ctx.set_return(SyscallReturn::ok(0));
        return;
    }
    let Some(end) = a.arg0.checked_add(len) else {
        ctx.set_return(errno_ret(EINVAL));
        return;
    };
    // Home-node anchors live on the same range policies `mbind` installed,
    // which are keyed by address space rather than by the calling thread.
    // Asked and changed under the VMA transaction, as Linux's walk runs
    // under `mmap_write_lock`.
    let scope = mbind_scope();
    let start = a.arg0;
    let home_node = a.arg2 as u32;
    let space = current_address_space();
    let walk = || {
        let (walk_end, refused) = match space.as_ref() {
            Some(space) => {
                // SAFETY: the VMA transaction is held (`walk` runs under it).
                match unsafe { split_for_home_node(space, scope, start, end, home_node) } {
                    Ok(split) => split,
                    Err(errno) => return errno,
                }
            }
            None => (end, false),
        };
        let errno = match set_home_node(scope, start, walk_end, home_node) {
            EOPNOTSUPP => EOPNOTSUPP,
            _ if refused => EINVAL,
            errno => errno,
        };
        // `mbind_range` → `vma_modify_policy` merges what the walk changed
        // with its neighbours where the policies are now equal.
        if let Some(space) = space.as_ref() {
            // SAFETY: the VMA transaction is held (`walk` runs under it), and
            // MBIND_TABLE, which the merge hook takes, is not.
            unsafe { space.merge_vmas_locked(start, walk_end) };
        }
        errno
    };
    let errno = match space.as_ref() {
        Some(space) => space.with_vma_transaction(walk),
        None => walk(),
    };
    ctx.set_return(match errno {
        0 => SyscallReturn::ok(0),
        errno => errno_ret(errno),
    });
}

/// `mbind_range` → `vma_modify_policy` splits the first and the last VMA of
/// the walk where the home node changes their policy. Returns where the walk
/// ends and whether a split was refused: a hugetlb VMA refuses one off its
/// huge page boundary (`hugetlb_vm_op_split`), EINVAL, the walk ending
/// before it. The last VMA is split only if the walk reaches it, which a
/// policy that takes no home node stops (`EOPNOTSUPP`).
///
/// # Safety
/// The caller holds `space`'s VMA transaction.
unsafe fn split_for_home_node(
    space: &narf_memory::AddressSpace,
    scope: u64,
    start: u64,
    end: u64,
    home_node: u32,
) -> Result<(u64, bool), i64> {
    let policy_at = |at: u64| {
        MBIND_TABLE
            .lock()
            .as_ref()
            .and_then(|m| m.get(&scope))
            .and_then(|ranges| mbind_policy_at(ranges, at))
    };
    let changes = |at: u64| {
        policy_at(at)
            .is_some_and(|policy| takes_home_node(&policy) && policy.home_node != home_node)
    };
    let split = |at: u64| -> Result<bool, i64> {
        // SAFETY: the caller holds the VMA transaction.
        match unsafe { space.split_vma_locked(at) } {
            Ok(()) => Ok(true),
            Err(narf_memory::AddressSpaceError::OutOfRange) => Ok(false),
            Err(_) => Err(ENOMEM),
        }
    };
    if changes(start) && !split(start)? {
        return Ok((start, true));
    }
    let stopped = MBIND_TABLE
        .lock()
        .as_ref()
        .and_then(|m| m.get(&scope))
        .is_some_and(|ranges| {
            ranges.iter().any(|&(range_start, range_len, policy)| {
                range_start < end
                    && start < range_start.saturating_add(range_len)
                    && !takes_home_node(&policy)
            })
        });
    let last = end - 1;
    if !stopped && changes(last) && !split(end)? {
        return Ok((space.vma_start(last).unwrap_or(start).max(start), true));
    }
    Ok((end, false))
}

/// `MPOL_BIND` and `MPOL_PREFERRED_MANY` take a home node.
fn takes_home_node(policy: &StoredPolicy) -> bool {
    matches!(
        policy.mode & !MPOL_MODE_FLAGS,
        narf_memory::MPOL_BIND | narf_memory::MPOL_PREFERRED_MANY
    )
}

/// Linux's VMA walk: a VMA without a policy is passed over; one whose
/// policy is not `MPOL_BIND` or `MPOL_PREFERRED_MANY` stops the walk with
/// `EOPNOTSUPP`, those before it changed; any other takes the home node
/// through `mbind_range`, which splits it at the range's ends unless the
/// policy is already that one (`mpol_equal`). A mapping whose
/// `vm_ops->may_split` refuses (`perf_mmap_may_split`) stops the walk there
/// with `EINVAL`. `ENOENT` if nothing had a policy; 0 otherwise.
fn set_home_node(scope: u64, start: u64, end: u64, home_node: u32) -> i64 {
    let takes_home = takes_home_node;
    // The first unsplittable mapping the range cuts whose policy the walk
    // would change: the walk ends at it.
    let refused = crate::mapped_file::unsplittable_cuts(scope, start, end)
        .into_iter()
        .flatten()
        .map(|cut| cut.base.max(start))
        .find(|&at| {
            MBIND_TABLE
                .lock()
                .as_ref()
                .and_then(|m| m.get(&scope))
                .and_then(|ranges| mbind_policy_at(ranges, at))
                .is_some_and(|policy| takes_home(&policy) && policy.home_node != home_node)
        });
    let walk_end = refused.unwrap_or(end);
    let mut changed = false;
    let mut table = MBIND_TABLE.lock();
    if let Some(ranges) = table.as_mut().and_then(|m| m.get_mut(&scope)) {
        let old = core::mem::take(ranges);
        let mut updated = alloc::vec::Vec::with_capacity(old.len() + 2);
        let mut iter = old.into_iter();
        while let Some((range_start, range_len, policy)) = iter.next() {
            let range_end = range_start.saturating_add(range_len);
            if range_start >= walk_end || range_end <= start {
                updated.push((range_start, range_len, policy));
                continue;
            }
            if !takes_home(&policy) {
                updated.push((range_start, range_len, policy));
                updated.extend(iter);
                *ranges = updated;
                return EOPNOTSUPP;
            }
            let overlap_start = range_start.max(start);
            let overlap_end = range_end.min(walk_end);
            if range_start < overlap_start {
                updated.push((range_start, overlap_start - range_start, policy));
            }
            let mut home_policy = policy;
            home_policy.home_node = home_node;
            updated.push((overlap_start, overlap_end - overlap_start, home_policy));
            if overlap_end < range_end {
                updated.push((overlap_end, range_end - overlap_end, policy));
            }
            changed = true;
        }
        *ranges = updated;
    }
    if refused.is_some() {
        EINVAL
    } else if changed {
        0
    } else {
        ENOENT
    }
}
