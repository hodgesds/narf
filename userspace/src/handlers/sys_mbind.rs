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
    if a.arg5 & MPOL_MF_MOVE_ALL != 0 {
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
    if flags & (MPOL_MF_STRICT | MPOL_MF_MOVE) != 0 {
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
        // SAFETY: the current task owns/uses this live address space.
        match unsafe {
            as_ref.conform_range_to_nodes(
                VirtAddr::new(addr),
                len,
                policy_nodes,
                flags & MPOL_MF_MOVE != 0,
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
    // Asked and bound under the VMA transaction, as Linux's `do_mbind` does
    // both under `mmap_write_lock`: a CLONE_VM sibling cannot map a ring into
    // the range's ends in between.
    let bind = || {
        // `queue_pages_range`: EFAULT for a hole in the range, or, "if we are
        // using the default policy", for a range that is nothing but a hole.
        if let Some(space) = current_address_space() {
            let base = VirtAddr::new(addr);
            let mapped = if new_policy.is_some() {
                space.range_fully_mapped(base, len)
            } else {
                space.range_has_mapping(base, len)
            };
            if !mapped {
                return Err(EFAULT);
            }
        }
        // `mbind_range`, VMA by VMA in address order: one whose policy differs
        // (`mpol_equal`) takes the new one, split at the range's ends. A driver's
        // `vm_ops->may_split` can refuse (`perf_mmap_may_split` always does):
        // `do_mbind` stops there with EINVAL, the VMAs before it bound.
        let refused = crate::mapped_file::unsplittable_cuts(scope, addr, end)
            .into_iter()
            .flatten()
            .find(|cut| {
                let at = cut.base.max(addr);
                let current = MBIND_TABLE
                    .lock()
                    .as_ref()
                    .and_then(|m| m.get(&scope))
                    .and_then(|ranges| ranges.at(at));
                !mpol_equal(current, new_policy, allowed)
            });
        let end = refused.map_or(end, |cut| cut.base.max(addr));
        if addr < end {
            // Publish possibility before the table mutation. Readers may take the
            // slow path before this binding is visible, but cannot skip it after
            // mbind completes. The flag is intentionally never cleared.
            CUSTOM_MEMPOLICY_POSSIBLE.store(true, core::sync::atomic::Ordering::Release);
            let mut g = MBIND_TABLE.lock();
            let map = g.get_or_insert_with(alloc::collections::BTreeMap::new);
            let ranges = map.entry(scope).or_insert_with(MbindRanges::new);
            match new_policy {
                Some(policy) => ranges.set(addr, end, policy).map_err(|_| ENOMEM)?,
                // MPOL_DEFAULT removes the range binding (Linux semantics).
                None => ranges.remove(addr, end),
            }
        }
        Ok(refused)
    };
    let bound = match current_address_space() {
        Some(space) => space.with_vma_transaction(bind),
        None => bind(),
    };
    let refused = match bound {
        Ok(refused) => refused,
        Err(errno) => {
            ctx.set_return(errno_ret(errno));
            return;
        }
    };
    // `if (nr_failed && (flags & MPOL_MF_STRICT)) err = -EIO;` comes last
    // and wins over the split's EINVAL.
    if refused.is_some() && !strict_failed {
        ctx.set_return(errno_ret(EINVAL));
        return;
    }
    if strict_failed {
        ctx.set_return(errno_ret(EIO));
        return;
    }
    ctx.set_return(SyscallReturn::ok(0));
}
