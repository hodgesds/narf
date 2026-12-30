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
    // `mbind_range` cuts the first and last mapping, which counts for a System V segment.
    let modify = (space.as_deref()).and_then(|space| ShmModify::begin(space, start, end));
    let (errno, shared) = in_vma_transaction(space.as_deref(), || {
        let mut changed = alloc::vec::Vec::new();
        let errno = set_home_node(scope, start, end, home_node, &mut changed);
        (errno, changed_files(scope, &changed))
    });
    if let Some((space, modify)) = space.as_deref().zip(modify) {
        modify.finish(space);
    }
    // `mbind_range` also hands the changed policy to `vm_ops->set_policy`,
    // which can run out of memory. With the transaction let go, as in `mbind`.
    let done = shared.map(|shared| {
        shared.iter().all(|(files, policy)| {
            crate::mapped_file::set_shared_policy(files, Some(policy.to_range())).is_ok()
        })
    });
    ctx.set_return(match errno {
        _ if done != Ok(true) => errno_ret(ENOMEM),
        0 => SyscallReturn::ok(0),
        errno => errno_ret(errno),
    });
}

/// Files of shared memory, and the policy each of them gets.
type SharedChanges = alloc::vec::Vec<(
    alloc::vec::Vec<crate::mapped_file::PolicyFile>,
    StoredPolicy,
)>;

/// The files of shared memory in the ranges that `changed` gives a policy.
fn changed_files(
    scope: u64,
    changed: &[(u64, u64, StoredPolicy)],
) -> Result<SharedChanges, narf_memory::SharedPolicyFull> {
    let mut shared = SharedChanges::new();
    for &(start, end, policy) in changed {
        let files = crate::mapped_file::shared_policy_files(scope, start, end)?;
        if !files.is_empty() {
            shared.push((files, policy));
        }
    }
    Ok(shared)
}

/// Linux's VMA walk: a VMA without a policy is passed over; one whose
/// policy is not `MPOL_BIND` or `MPOL_PREFERRED_MANY` stops the walk with
/// `EOPNOTSUPP`, those before it changed; any other takes the home node
/// through `mbind_range`, which splits it at the range's ends unless the
/// policy is already that one (`mpol_equal`). A mapping whose
/// `vm_ops->may_split` refuses (`perf_mmap_may_split`) stops the walk there
/// with `EINVAL`. `ENOENT` if nothing had a policy; 0 otherwise. `shared` gets
/// the ranges it changed, whose files are to change too if they have policies.
fn set_home_node(
    scope: u64,
    start: u64,
    end: u64,
    home_node: u32,
    shared: &mut alloc::vec::Vec<(u64, u64, StoredPolicy)>,
) -> i64 {
    let takes_home = |policy: &StoredPolicy| {
        matches!(
            policy.mode & !MPOL_MODE_FLAGS,
            narf_memory::MPOL_BIND | narf_memory::MPOL_PREFERRED_MANY
        )
    };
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
                .and_then(|ranges| ranges.at(at))
                .is_some_and(|policy| takes_home(&policy) && policy.home_node != home_node)
        });
    let walk_end = refused.unwrap_or(end);
    let mut changed = false;
    // The first policy without a home node, where the walk ends.
    let mut other = None;
    let mut table = MBIND_TABLE.lock();
    if let Some(ranges) = table.as_mut().and_then(|m| m.get_mut(&scope)) {
        // The first and last policy are cut where the range ends inside them.
        let mut cuts = [None; 2];
        for &(from, to, mut policy) in ranges.overlapping(start, walk_end) {
            if !takes_home(&policy) {
                other = Some(from.max(start));
                break;
            }
            changed = true;
            let cut = policy.home_node != home_node && (from < start || walk_end < to);
            policy.home_node = home_node;
            let part = (from.max(start), to.min(walk_end), policy);
            shared.push(part);
            if cut {
                cuts[usize::from(cuts[0].is_some())] = Some(part);
            }
        }
        let walk_end = other.unwrap_or(walk_end);
        ranges.update_inside(start, walk_end, |policy| policy.home_node = home_node);
        for (from, to, policy) in cuts.into_iter().flatten() {
            if ranges.set(from, to, policy).is_err() {
                return ENOMEM;
            }
        }
    }
    if other.is_some() {
        return EOPNOTSUPP;
    }
    drop(table);
    if refused.is_some() {
        EINVAL
    } else if changed {
        0
    } else {
        ENOENT
    }
}
