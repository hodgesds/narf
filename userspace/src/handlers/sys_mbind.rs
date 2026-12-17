// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

#[allow(unused_imports)]
use super::*;

/// `mbind(addr, len, mode, nodemask, maxnode, flags)` — bind a range to
/// a NUMA policy. Stored per (address space, range); the fault path
/// consults it via `resolve_policy` so the binding is enforced on
/// demand-fault. Linux stores it in `vma->vm_policy`, which CLONE_VM
/// threads share, so the range table is keyed by address space, not task.
///
/// `mm/mempolicy.c::kernel_mbind` runs the mode check, then reads the node
/// mask, and only then enters `do_mbind` where the flag word is judged:
///
/// ```text
///     err = sanitize_mpol_flags(&lmode, &mode_flags);   /* -EINVAL */
///     if (err) return err;
///     err = get_nodes(&nodes, nmask, maxnode);          /* -EINVAL / -EFAULT */
///     if (err) return err;
///     return do_mbind(...):
///         if (flags & ~(unsigned long)MPOL_MF_VALID)          return -EINVAL;
///         if ((flags & MPOL_MF_MOVE_ALL) && !capable(CAP_SYS_NICE)) return -EPERM;
///         if (start & ~PAGE_MASK)                             return -EINVAL;
///         len = PAGE_ALIGN(len); end = start + len;
///         if (end < start)                                    return -EINVAL;
///         if (end == start)                                   return 0;
/// ```
///
/// So a bad `nodemask` **pointer** beats a bad flag word: `mbind` with an
/// unreadable mask reports EFAULT even when `flags` is also junk. A caller
/// that gets EINVAL where Linux gives EFAULT concludes its *policy* is
/// unsupported and permanently disables NUMA binding, rather than fixing the
/// pointer it passed. Reading the mask before judging `flags` restores that.
pub(crate) fn sys_mbind(ctx: &mut dyn TrapContext) {
    let a = *ctx.args();
    let addr = a.arg0;
    let len = a.arg1;
    let mode = a.arg2 as u32;
    const MPOL_MF_STRICT: u64 = 1 << 0;
    const MPOL_MF_MOVE: u64 = 1 << 1;
    const MPOL_MF_MOVE_ALL: u64 = 1 << 2;
    const MPOL_MF_VALID: u64 = MPOL_MF_STRICT | MPOL_MF_MOVE | MPOL_MF_MOVE_ALL;
    if !mpol_mode_valid(mode) {
        ctx.set_return(errno_ret(EINVAL));
        return;
    }
    // get_nodes() — before do_mbind's flag validation, so EFAULT wins.
    let nodemask = if a.arg3 != 0 {
        let mut bytes = [0u8; 8];
        // SAFETY: copy_from_user validates the one-word nodemask.
        if unsafe { copy_from_user(&mut bytes, a.arg3) }.is_err() {
            ctx.set_return(errno_ret(EFAULT));
            return;
        }
        u64::from_ne_bytes(bytes)
    } else {
        0
    };
    if a.arg5 & !MPOL_MF_VALID != 0 {
        ctx.set_return(errno_ret(EINVAL));
        return;
    }
    if a.arg5 & MPOL_MF_MOVE_ALL != 0 && !capable(CAP_SYS_NICE) {
        ctx.set_return(errno_ret(EPERM));
        return;
    }
    if !mpol_policy_shape_valid(mode, nodemask) {
        ctx.set_return(errno_ret(EINVAL));
        return;
    }
    // Page-align the range like Linux (addr must be page-aligned;
    // EINVAL otherwise).
    if addr & 0xFFF != 0 || a.arg4 > 64 {
        ctx.set_return(errno_ret(EINVAL));
        return;
    }
    let len = match len.checked_add(4095) {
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
    let Some(end) = addr.checked_add(len) else {
        ctx.set_return(errno_ret(EINVAL));
        return;
    };
    let maxnode_mask = if a.arg4 == 0 || a.arg4 == 64 {
        u64::MAX
    } else {
        (1u64 << a.arg4) - 1
    };
    let online = numa_node_count().min(64);
    let online_mask = if online == 64 {
        u64::MAX
    } else {
        (1u64 << online) - 1
    };
    if nodemask & !maxnode_mask != 0 || nodemask & !online_mask != 0 {
        ctx.set_return(errno_ret(EINVAL));
        return;
    }
    let task = current_task_id();
    if mode & MPOL_F_NUMA_BALANCING != 0 {
        start_numa_balance_range(task, addr);
    } else {
        ensure_numa_balance_state(task);
    }
    let allowed = narf_scheduler::task_mems_allowed(task) & online_mask;
    if !mpol_initial_nodemask_valid(mode, nodemask, allowed) {
        ctx.set_return(errno_ret(EINVAL));
        return;
    }
    let mut flags = a.arg5;
    if (mode & !MPOL_MODE_FLAGS) == 0 {
        flags &= !MPOL_MF_STRICT;
    }
    let mut strict_failed = false;
    if flags & (MPOL_MF_STRICT | MPOL_MF_MOVE | MPOL_MF_MOVE_ALL) != 0 {
        let policy_nodes = if nodemask == 0 {
            allowed
        } else {
            mpol_effective_nodemask(
                StoredPolicy {
                    mode,
                    nodemask,
                    home_node: u32::MAX,
                },
                allowed,
            )
        };
        if policy_nodes == 0 {
            ctx.set_return(errno_ret(EINVAL));
            return;
        }
        let Some(as_ref) = current_address_space() else {
            ctx.set_return(no_address_space());
            return;
        };
        let move_all = flags & MPOL_MF_MOVE_ALL != 0;
        // A page of shared memory moves for every mapping of it, as
        // move_pages(2) moves one.
        let mut move_shared = |va: VirtAddr, node: usize| {
            migrate_registry_shared_page(&as_ref, va.as_u64(), node, move_all)
        };
        // SAFETY: the current task owns/uses this live address space.
        match unsafe {
            as_ref.conform_range_to_nodes(
                VirtAddr::new(addr),
                len,
                policy_nodes,
                flags & (MPOL_MF_MOVE | MPOL_MF_MOVE_ALL) != 0,
                move_all,
                &mut move_shared,
            )
        } {
            Ok(failed) => strict_failed = failed != 0 && flags & MPOL_MF_STRICT != 0,
            Err(narf_memory::AddressSpaceError::Unmapped) => {
                ctx.set_return(errno_ret(EFAULT));
                return;
            }
            Err(_) => {
                ctx.set_return(errno_ret(ENOMEM));
                return;
            }
        }
    }
    // Range policies live in the address space (Linux: `vma->vm_policy`),
    // so a CLONE_VM sibling sees this binding and it survives this thread.
    let scope = mbind_scope();
    let new_policy = ((mode & !MPOL_MODE_FLAGS) != 0).then_some(StoredPolicy {
        mode,
        nodemask,
        home_node: u32::MAX,
    });
    let space = current_address_space();
    // memory asks this before it merges two VMAs (`is_mergeable_vma`).
    narf_memory::install_vma_merge_hook(mbind_vma_mergeable);
    // Asked and bound under the VMA transaction, as Linux's `do_mbind` does
    // both under `mmap_write_lock`: a CLONE_VM sibling cannot map a ring into
    // the range's ends in between. `Ok(true)`: a split was refused.
    let bind = || -> Result<bool, i64> {
        // `queue_pages_range`: a hole anywhere in the range is EFAULT before
        // any VMA is bound, whatever the flags.
        if let Some(space) = space.as_ref() {
            if space.next_mapped_span(addr, end) != Some((addr, end)) {
                return Err(EFAULT);
            }
        }
        let differs = |at: u64| {
            let current = MBIND_TABLE
                .lock()
                .as_ref()
                .and_then(|m| m.get(&scope))
                .and_then(|ranges| mbind_policy_at(ranges, at));
            !mpol_equal(current, new_policy, allowed)
        };
        // `mbind_range`, VMA by VMA in address order: one whose policy differs
        // (`mpol_equal`) takes the new one, split at the range's ends. A driver's
        // `vm_ops->may_split` can refuse (`perf_mmap_may_split` always does):
        // `do_mbind` stops there with EINVAL, the VMAs before it bound.
        let unsplittable = crate::mapped_file::unsplittable_cuts(scope, addr, end)
            .into_iter()
            .flatten()
            .find(|cut| differs(cut.base.max(addr)));
        let mut end = unsplittable.map_or(end, |cut| cut.base.max(addr));
        let mut refused = unsplittable.is_some();
        // `vma_modify_policy` splits the VMAs at the range's ends, so that
        // the policy is the VMA's (`split_vma`); a hugetlb VMA refuses a split
        // off its huge page boundary (`hugetlb_vm_op_split`), EINVAL.
        if let Some(space) = space.as_ref() {
            for at in [addr, end] {
                let inside = if at == addr { addr } else { at - 1 };
                if addr >= end || !differs(inside) {
                    continue;
                }
                // SAFETY: the VMA transaction is held (`bind` runs under it).
                match unsafe { space.split_vma_locked(at) } {
                    Ok(()) => {}
                    Err(narf_memory::AddressSpaceError::OutOfRange) => {
                        end = space.vma_start(inside).unwrap_or(addr).max(addr);
                        refused = true;
                        break;
                    }
                    Err(_) => return Err(ENOMEM),
                }
            }
        }
        if addr < end {
            // Publish possibility before the table mutation. Readers may take the
            // slow path before this binding is visible, but cannot skip it after
            // mbind completes. The flag is intentionally never cleared.
            CUSTOM_MEMPOLICY_POSSIBLE.store(true, core::sync::atomic::Ordering::Release);
            let mut g = MBIND_TABLE.lock();
            let map = g.get_or_insert_with(alloc::collections::BTreeMap::new);
            let ranges = map.entry(scope).or_default();
            mbind_remove_range(ranges, addr, end);
            if let Some(policy) = new_policy {
                // MPOL_DEFAULT removes the range binding (Linux semantics).
                ranges.push((addr, end - addr, policy));
            }
            ranges.sort_by_key(|&(start, _, _)| start);
        }
        // `vma_modify_policy` merges the VMAs the range leaves with their
        // neighbours where the policies are now equal (`mpol_equal` in
        // `is_mergeable_vma`, asked through the merge hook).
        if let Some(space) = space.as_ref().filter(|_| addr < end) {
            // SAFETY: the VMA transaction is held (`bind` runs under it), and
            // MBIND_TABLE, which the hook takes, is not.
            unsafe { space.merge_vmas_locked(addr, end) };
        }
        Ok(refused)
    };
    let refused = match space.as_ref() {
        Some(space) => space.with_vma_transaction(bind),
        None => bind(),
    };
    let refused = match refused {
        Ok(refused) => refused,
        Err(errno) => {
            ctx.set_return(errno_ret(errno));
            return;
        }
    };
    // `if (nr_failed && (flags & MPOL_MF_STRICT)) err = -EIO;` comes last
    // and wins over the split's EINVAL.
    if refused && !strict_failed {
        ctx.set_return(errno_ret(EINVAL));
        return;
    }
    if strict_failed {
        ctx.set_return(errno_ret(EIO));
        return;
    }
    ctx.set_return(SyscallReturn::ok(0));
}
