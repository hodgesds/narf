// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

#[allow(unused_imports)]
use super::*;
use narf_memory::Conform;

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
    let nodemask = match mpol_get_nodes(a.arg3, a.arg4) {
        Ok(nodes) => nodes,
        Err(errno) => {
            ctx.set_return(errno_ret(errno));
            return;
        }
    };
    let mut flags = a.arg5;
    if flags & !MPOL_MF_VALID != 0 {
        ctx.set_return(errno_ret(EINVAL));
        return;
    }
    if flags & MPOL_MF_MOVE_ALL != 0 && !capable(CAP_SYS_NICE) {
        ctx.set_return(errno_ret(EPERM));
        return;
    }
    if addr & 0xFFF != 0 {
        ctx.set_return(errno_ret(EINVAL));
        return;
    }
    if (mode & !MPOL_MODE_FLAGS) == narf_memory::MPOL_DEFAULT {
        flags &= !MPOL_MF_STRICT;
    }
    // `PAGE_ALIGN` and the end wrap: a length that rounds to nothing is 0.
    let len = len.wrapping_add(4095) & !4095;
    let end = addr.wrapping_add(len);
    if end < addr {
        ctx.set_return(errno_ret(EINVAL));
        return;
    }
    if end == addr {
        ctx.set_return(SyscallReturn::ok(0));
        return;
    }
    let task = current_task_id();
    let allowed = online_mems_allowed(task);
    if !mpol_policy_shape_valid(mode, nodemask)
        || !mpol_initial_nodemask_valid(mode, nodemask, allowed)
    {
        ctx.set_return(errno_ret(EINVAL));
        return;
    }
    if mode & MPOL_F_NUMA_BALANCING != 0 {
        start_numa_balance_range(task, addr);
    } else {
        ensure_numa_balance_state(task);
    }
    // Range policies live in the address space (Linux: `vma->vm_policy`),
    // so a CLONE_VM sibling sees this binding and it survives this thread.
    let scope = mbind_scope();
    let new_policy = ((mode & !MPOL_MODE_FLAGS) != 0).then_some(StoredPolicy {
        mode,
        nodemask,
        home_node: u32::MAX,
    });
    if new_policy.is_some() {
        install_mempolicy_hooks();
    }
    let space = current_address_space();
    let moves = flags & (MPOL_MF_MOVE | MPOL_MF_MOVE_ALL) != 0;
    // What `do_mbind` asks first, and how far it then binds.
    let check = |strict: bool| -> Result<(u64, Option<i64>), i64> {
        // `queue_pages_test_walk`, whatever the flags: a hole in the range is
        // EFAULT, but a return to the default policy (`MPOL_MF_DISCONTIG_OK`)
        // only needs one mapping in it (`queue_pages_range`).
        if let Some(space) = &space {
            let base = VirtAddr::new(addr);
            let walked = if new_policy.is_some() {
                space.range_fully_mapped(base, len)
            } else {
                space.range_any_mapped(base, len)
            };
            if !walked {
                return Err(EFAULT);
            }
            // `strictly_unmovable`: without a MOVE flag one page outside the
            // mask ends the walk with EIO, and nothing is bound. It is asked
            // once. A page that a fault brings in between this and the binding
            // is placed by the old policy and not counted, as if the fault had
            // come after the call's walk; Linux's lock on the mappings keeps
            // this process's faults out, but not another's on a shared file.
            if strict && flags & MPOL_MF_STRICT != 0 && !moves {
                // SAFETY: the current task uses this live address space, and
                // an audit changes nothing.
                let misplaced =
                    unsafe { space.conform_range_to_nodes(base, len, nodemask, Conform::Audit) };
                if misplaced != 0 {
                    return Err(EIO);
                }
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
        Ok((end, refused.map(|_| EINVAL)))
    };
    let bind = |end: u64| -> Result<(), i64> {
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
        Ok(())
    };
    // `mbind_range` cuts the first and last mapping, which counts for a System V segment.
    let modify = (space.as_deref()).and_then(|space| ShmModify::begin(space, addr, end));
    // Asked and bound under the VMA transaction, as Linux does both under
    // `mmap_write_lock`: a CLONE_VM sibling cannot map a ring into the range's
    // ends in between, or unmap a part of it.
    let asked = in_vma_transaction(space.as_deref(), || -> Result<_, i64> {
        let (end, stopped) = check(true)?;
        let files =
            crate::mapped_file::shared_policy_files(scope, addr, end).map_err(|_| ENOMEM)?;
        if files.is_empty() {
            bind(end)?;
        }
        Ok((end, stopped, files))
    });
    let bound = asked.and_then(|(mut end, mut stopped, files)| {
        if files.is_empty() {
            return Ok(stopped);
        }
        // `vma_replace_policy` first hands it to `vm_ops->set_policy`: shared
        // memory keeps it for every process that maps the file. That can take
        // long, and the transaction keeps interrupts off, so it is let go, and
        // what is mapped is looked at again.
        let policy = new_policy.map(StoredPolicy::to_range);
        if let Err(at) = crate::mapped_file::set_shared_policy(&files, policy) {
            end = at;
            stopped = Some(ENOMEM);
        }
        in_vma_transaction(space.as_deref(), || -> Result<_, i64> {
            let (mapped, refused) = check(false)?;
            bind(end.min(mapped))?;
            Ok(stopped.or(refused))
        })
    });
    if let Some((space, modify)) = space.as_deref().zip(modify) {
        modify.finish(space);
    }
    let stopped = match bound {
        Ok(stopped) => stopped,
        Err(errno) => {
            ctx.set_return(errno_ret(errno));
            return;
        }
    };
    let mut nr_failed = 0usize;
    if moves {
        if let Some(space) = &space {
            // Going back to the default policy, pages go where the task's
            // own policy puts them.
            let target = new_policy.unwrap_or_else(|| task_policy(task));
            let place =
                |va: VirtAddr, index: Option<u64>| mpol_target_nodes(target, allowed, va, index);
            // `migrate_folio_add`: a page that others map too only moves with
            // MPOL_MF_MOVE_ALL. Pages of the shared-memory registry (System V)
            // can move at all; a tmpfs file keeps its pages.
            let all = flags & MPOL_MF_MOVE_ALL != 0;
            let shared = |va: VirtAddr, node: usize| {
                registry_page_mappings(space, va.as_u64()).is_some_and(|count| all || count == 1)
                    && migrate_registry_shared_page(space, va.as_u64(), node).is_ok()
            };
            // A range that was not bound to its end leaves the pages where they
            // are; those that could not have moved still count.
            let conform = if stopped.is_none() {
                Conform::Move(&place, &shared, all)
            } else {
                Conform::CountUnmovable
            };
            // SAFETY: the current task owns/uses this live address space.
            nr_failed = unsafe {
                space.conform_range_to_nodes(VirtAddr::new(addr), len, nodemask, conform)
            };
        }
    }
    // `if (nr_failed && (flags & MPOL_MF_STRICT)) err = -EIO;` comes last
    // and wins over what `mbind_range` stopped at.
    ctx.set_return(if nr_failed != 0 && flags & MPOL_MF_STRICT != 0 {
        errno_ret(EIO)
    } else {
        stopped.map_or(SyscallReturn::ok(0), errno_ret)
    });
}

/// Run `body` under the VMA transaction of `space`, if there is one.
pub(crate) fn in_vma_transaction<R>(space: Option<&AddressSpace>, body: impl FnOnce() -> R) -> R {
    match space {
        Some(space) => space.with_vma_transaction(body),
        None => body(),
    }
}

/// Where a page moved to `policy` goes (`alloc_migration_target_by_mpol`):
/// the node to try first, and the nodes to fall back on. An interleaved page
/// goes by its place in its mapping: `index` for a hugetlb page, else what
/// [`mapping_page_index`] makes of `va`.
fn mpol_target_nodes(
    policy: StoredPolicy,
    allowed: u64,
    va: VirtAddr,
    index: Option<u64>,
) -> (usize, u64) {
    let nodes = mpol_nodes(policy, allowed);
    let local = narf_memory::frame::local_node();
    let anchor = match policy.home_node {
        u32::MAX => local,
        home => home as usize,
    };
    // `numa_node_id()` in the mask is first; else the nearest one.
    let nearest = |mask: u64| narf_memory::nearest_node(mask, anchor).unwrap_or(local);
    match mpol_mode(policy) {
        mode @ (narf_memory::MPOL_INTERLEAVE | narf_memory::MPOL_WEIGHTED_INTERLEAVE) => {
            let index = index.unwrap_or_else(|| mapping_page_index(va.as_u64()));
            let weighted = mode == narf_memory::MPOL_WEIGHTED_INTERLEAVE;
            (
                narf_memory::interleave_node_at(nodes, weighted, index),
                // `policy_nodemask` has no mask for these modes.
                allowed,
            )
        }
        narf_memory::MPOL_BIND => (nearest(nodes), nodes),
        narf_memory::MPOL_PREFERRED | narf_memory::MPOL_PREFERRED_MANY => (nearest(nodes), allowed),
        _ => (nearest(allowed), allowed),
    }
}
