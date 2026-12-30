// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

use narf_memory::migrate::{migrate_shared_private_page, shared_private_page, MigrateError};

#[allow(unused_imports)]
use super::*;

/// How many mappings the page has that `current` maps at `va`, if it is one of
/// the shared-memory registry.
pub(crate) fn registry_page_mappings(current: &AddressSpace, va: u64) -> Option<usize> {
    let vtable = shmem_vtable()?;
    let phys = mapped_phys(current, va).filter(|&phys| (vtable.owns_frame)(phys))?;
    Some((vtable.frame_refs)(phys))
}

/// Move the page of the shared-memory registry that `current` maps at `va` to
/// `target`.
pub(crate) fn migrate_registry_shared_page(
    current: &Arc<AddressSpace>,
    va: u64,
    target: usize,
) -> Result<(), narf_memory::AddressSpaceError> {
    let vtable = shmem_vtable().ok_or(narf_memory::AddressSpaceError::SharedMapping)?;
    // Taken, and dropped again, outside the transaction, which the drop of an
    // address space's last reference takes. One that joins the list meanwhile
    // is a shortfall in the reference count below.
    let mut spaces = all_address_spaces();
    if !spaces.iter().any(|space| Arc::ptr_eq(space, current)) {
        spaces.push(current.clone());
    }

    narf_memory::with_shared_mapping_transaction(|| {
        let old = mapped_phys(current, va).ok_or(narf_memory::AddressSpaceError::Unmapped)?;
        if !(vtable.owns_frame)(old) {
            // Device/DMA frames require their owner's quiesce/remap protocol.
            return Err(narf_memory::AddressSpaceError::SharedMapping);
        }
        if (vtable.frame_locked)(old) {
            return Err(narf_memory::AddressSpaceError::LockFailed);
        }
        if numa_node_for_phys(old) as usize == target {
            return Ok(());
        }
        let new = narf_memory::frame::alloc_user_frame_on_strict(target)
            .map_err(|_| narf_memory::AddressSpaceError::OutOfRange)?;
        move_registry_frame(vtable, &spaces, old, new)
    })
}

/// Give the registry's page `old` the fresh frame `new`, in every one of
/// `spaces`, and free `old`. `Pinned` (`-EBUSY`) when someone else has the page
/// too: a mapping in an address space outside `spaces`, a fault that is about
/// to map it, or a pin. `new` is freed on failure.
///
/// The caller holds [`narf_memory::with_shared_mapping_transaction`], under
/// which every mapping reference changes.
pub(crate) fn move_registry_frame(
    vtable: &ShmemSyscallVtable,
    spaces: &[Arc<AddressSpace>],
    old: u64,
    new: narf_memory::PhysFrame,
) -> Result<(), narf_memory::AddressSpaceError> {
    let old_phys = narf_memory::PhysAddr::new(old);
    let new_phys = new.start_address();
    if !(vtable.begin_move)(old) {
        narf_memory::free_frame(new);
        return Err(narf_memory::AddressSpaceError::Pinned);
    }
    // SAFETY: the caller's transaction covers the reference count and the
    // hand-over below, the registry owns `old`, `new` is this call's own fresh
    // frame, and the snapshot's references keep the roots live.
    let moved = unsafe {
        narf_memory::address_space::migrate_shared_frame_locked(
            spaces,
            old_phys,
            new_phys,
            (vtable.frame_refs)(old),
        )
    };
    if let Err(error) = moved {
        (vtable.end_move)(old);
        narf_memory::free_frame(new);
        return Err(error);
    }
    assert!(
        (vtable.replace_frame)(old, new_phys.raw()),
        "a referenced shared-memory page lost its registry entry"
    );
    // The page keeps its memory cgroup (Linux `mem_cgroup_migrate`): the free
    // of `old` then uncharges nothing.
    narf_memory::frame::transfer_frame_memcg(old_phys, new_phys);
    narf_memory::free_frame(narf_memory::PhysFrame::new(old_phys));
    Ok(())
}

/// `move_pages(pid, count, pages, nodes, status, flags)` — query or move
/// pages across NUMA nodes. A null `nodes` array is the Linux query form:
/// each status entry reports the SRAT node backing that virtual page.
///
/// `mm/migrate.c::kernel_move_pages`, then `find_mm_struct`:
///
/// ```text
///     if (flags & ~(MPOL_MF_MOVE|MPOL_MF_MOVE_ALL))        return -EINVAL;
///     if ((flags & MPOL_MF_MOVE_ALL) && !capable(CAP_SYS_NICE)) return -EPERM;
///     mm = find_mm_struct(pid, &task_nodes);
///         if (!pid) return current->mm;
///         task = find_get_task_by_vpid(pid);
///         if (!task)                          return ERR_PTR(-ESRCH);
///         if (!ptrace_may_access(task, PTRACE_MODE_READ_REALCREDS))
///                                             mm = ERR_PTR(-EPERM);
///     ... then do_pages_move()/do_pages_stat() read `pages`/`status`  /* -EFAULT */
/// ```
///
/// Two things follow that this handler used to get wrong.
///
/// **ESRCH vs EPERM for an unresolvable pid.** `numactl`, `migratepages`, and
/// every NUMA autobalancer scanning `/proc` hit dead pids constantly; ESRCH is
/// "skip it", EPERM is "you lack CAP_SYS_NICE" and aborts the sweep.
///
/// **The target task is resolved before the page/status arrays are touched**,
/// so a stale pid beats a null `pages` pointer. Checking the pointers first
/// answered EFAULT for a request Linux answers ESRCH.
///
/// `do_pages_move` puts what it finds wrong with a page into that page's status
/// and goes on: no mapping (`-EFAULT`), no page (`-ENOENT`), a page that others
/// map too without `MPOL_MF_MOVE_ALL` (`-EACCES`), or one it cannot take
/// (`-EBUSY`). It stops at a node without memory (`-ENODEV`), at one outside the
/// target's cpuset (`-EACCES`), and at a page that could not be moved, for which
/// the result is how many pages are left. The statuses before that are written.
///
/// `flags` is an `int`: only the low 32 bits are the caller's request, so a
/// caller whose libc wrapper leaves junk in the high half of `r9` must not be
/// told its flags are invalid.
pub(crate) fn sys_move_pages(ctx: &mut dyn TrapContext) {
    let a = *ctx.args();
    let count = a.arg1 as usize;
    let pages_ptr = a.arg2;
    let nodes_ptr = a.arg3;
    let status_ptr = a.arg4;
    let flags = a.arg5 as u32;
    const MPOL_MF_MOVE: u32 = 1 << 1;
    const MPOL_MF_MOVE_ALL: u32 = 1 << 2;
    // LINUX-GAP: Linux has no cap on `count` (it chunks the arrays); NARF
    // bounds it so one call cannot ask for an unbounded kernel allocation.
    if count > (1 << 20) || flags & !(MPOL_MF_MOVE | MPOL_MF_MOVE_ALL) != 0 {
        ctx.set_return(errno_ret(EINVAL));
        return;
    }
    let all = flags & MPOL_MF_MOVE_ALL != 0;
    if all && !capable(CAP_SYS_NICE) {
        ctx.set_return(errno_ret(EPERM));
        return;
    }
    // `find_mm_struct` (mm/migrate.c:2534-2552): pid 0 is current->mm;
    // otherwise `find_get_task_by_vpid(pid)` in the CALLER's pid namespace —
    // any thread, a non-leader's tid included — else -ESRCH; then
    // ptrace_may_access, else -EPERM.
    if let Err(errno) = resolve_mm_target(current_task_id(), a.arg0 as i32) {
        ctx.set_return(errno_ret(errno));
        return;
    }
    if count == 0 {
        ctx.set_return(SyscallReturn::ok(0));
        return;
    }
    if pages_ptr == 0 || status_ptr == 0 {
        ctx.set_return(errno_ret(EFAULT));
        return;
    }
    let Some(as_ref) = current_address_space() else {
        ctx.set_return(no_address_space());
        return;
    };

    // SAFETY: range-validates the pointer array.
    let page_bytes = match unsafe { copy_from_user_vec(pages_ptr, count * 8) } {
        Ok(bytes) => bytes,
        Err(errno) => {
            ctx.set_return(errno_ret(errno as i64));
            return;
        }
    };
    let mut node_bytes = if nodes_ptr != 0 {
        // SAFETY: range-validates the target-node array.
        match unsafe { copy_from_user_vec(nodes_ptr, count * 4) } {
            Ok(bytes) => Some(bytes),
            Err(errno) => {
                ctx.set_return(errno_ret(errno as i64));
                return;
            }
        }
    } else {
        None
    };
    let mut statuses = match try_zeroed_staging(count * 4) {
        Ok(statuses) => statuses,
        Err(errno) => {
            ctx.set_return(errno_ret(errno));
            return;
        }
    };
    // `cpuset_mems_allowed(task)`: the target shares the caller's address space.
    let allowed = online_mems_allowed(current_task_id());
    // `vma_lookup`.
    let mapped = |va: u64| as_ref.range_any_mapped(VirtAddr::new(va & !0xFFF), 4096);
    // Where the page is, also one of a private mapping that has no leaf: `fork` copies none
    // here for a child, where Linux does (`copy_present_ptes`).
    let frame_of = |va: u64| {
        let leaf = mapped_phys(&as_ref, va).map(narf_memory::PhysAddr::new);
        leaf.or_else(|| {
            let (perms, phys) = as_ref.page_backing(VirtAddr::new(va & !0xFFF))?;
            let private = !perms.contains(narf_memory::RegionPerms::SHARED);
            (private && phys.raw() != 0).then_some(phys)
        })
    };
    let mut result = SyscallReturn::ok(0);
    // How many statuses there are to write.
    let mut done = count;
    for i in 0..count {
        let off = i * 8;
        let va = u64::from_ne_bytes(page_bytes[off..off + 8].try_into().unwrap());
        // A perf ring is `VM_IO | VM_PFNMAP`: `add_folio_for_migration`'s
        // `vma_migratable` refuses it (`-EFAULT`, not a page `migrate_pages`
        // failed), and `do_pages_stat_array`'s `folio_walk_start` finds no
        // normal folio in it (`-ENOENT`).
        let vm_flags = crate::mapped_file::vm_flags_at(as_ref.identity(), va);
        let status: i32 = if let Some(nodes) = node_bytes.as_mut() {
            let noff = i * 4;
            let target = i32::from_ne_bytes(nodes[noff..noff + 4].try_into().unwrap());
            if target < 0 || target as u32 >= numa_node_count() {
                (result, done) = (errno_ret(ENODEV), i);
                break;
            }
            if (allowed >> target) & 1 == 0 {
                (result, done) = (errno_ret(EACCES), i);
                break;
            }
            // A private page that others have too, after a fork or because KSM merged it.
            let shared = shared_private_page(&as_ref, VirtAddr::new(va));
            // The zero page belongs to nobody (`__add_folio_for_migration`).
            let zero = shared.is_some_and(narf_memory::ksm::is_zero_page);
            // Where it is not there already.
            let shared = shared.filter(|phys| numa_node_for_phys(phys.raw()) != target as u32);
            // For all of them. `None`: `migrate_pages` failed.
            let move_shared = |phys| {
                let at = VirtAddr::new(va);
                match migrate_shared_private_page(&as_ref, at, phys, target as usize) {
                    Ok(_) => Some(target),
                    Err(MigrateError::Pinned) => Some(-EBUSY as i32),
                    Err(_) => None,
                }
            };
            if vm_flags.refuses_gup() || zero {
                -EFAULT as i32
            } else if shared.is_some() && !all {
                -EACCES as i32
            } else if let Some(phys) = shared {
                let Some(status) = move_shared(phys) else {
                    // This page and the rest.
                    (result, done) = (SyscallReturn::ok((count - i) as u64), i);
                    break;
                };
                status
            } else {
                // SAFETY: the live current AS owns its root and backing list.
                match unsafe { as_ref.migrate_page_to_node(VirtAddr::new(va), target as usize) } {
                    Ok(_) => target,
                    Err(narf_memory::AddressSpaceError::Unmapped) if mapped(va) => -ENOENT as i32,
                    Err(narf_memory::AddressSpaceError::Unmapped) => -EFAULT as i32,
                    Err(narf_memory::AddressSpaceError::SharedMapping)
                        if shared_private_page(&as_ref, VirtAddr::new(va)).is_some() =>
                    {
                        // A fork in another thread shares it since the look above.
                        let phys = shared_private_page(&as_ref, VirtAddr::new(va)).filter(|_| all);
                        match phys.map(move_shared) {
                            None => -EACCES as i32,
                            Some(Some(status)) => status,
                            Some(None) => {
                                // This page and the rest.
                                (result, done) = (SyscallReturn::ok((count - i) as u64), i);
                                break;
                            }
                        }
                    }
                    Err(narf_memory::AddressSpaceError::SharedMapping) => {
                        // `__add_folio_for_migration`: where the page is comes
                        // first, then whether others map it (`-EACCES`).
                        let there = mapped_phys(&as_ref, va)
                            .is_some_and(|phys| numa_node_for_phys(phys) == target as u32);
                        let mappings = registry_page_mappings(&as_ref, va);
                        if there {
                            target
                        } else if !all && mappings.is_some_and(|count| count != 1) {
                            -EACCES as i32
                        } else {
                            match migrate_registry_shared_page(&as_ref, va, target as usize) {
                                Ok(()) => target,
                                Err(narf_memory::AddressSpaceError::Pinned) => -EBUSY as i32,
                                Err(narf_memory::AddressSpaceError::OutOfRange) => {
                                    // No memory on the node.
                                    (result, done) = (SyscallReturn::ok((count - i) as u64), i);
                                    break;
                                }
                                // LINUX-GAP: the page of a tmpfs file or a
                                // memfd stays, mapped once or not.
                                Err(_) => -EACCES as i32,
                            }
                        }
                    }
                    Err(narf_memory::AddressSpaceError::Pinned) => -EBUSY as i32,
                    Err(_) => {
                        // `migrate_pages` failed: this page and the rest.
                        (result, done) = (SyscallReturn::ok((count - i) as u64), i);
                        break;
                    }
                }
            }
        } else if vm_flags.pfn_map {
            -ENOENT as i32
        } else if !mapped(va) {
            -EFAULT as i32
        } else {
            match frame_of(va) {
                // `do_pages_stat_array` has the same answer as `__add_folio_for_migration`.
                Some(phys) if narf_memory::ksm::is_zero_page(phys) => -EFAULT as i32,
                Some(phys) => numa_node_for_phys(phys.raw()) as i32,
                None => -ENOENT as i32,
            }
        };
        statuses[i * 4..i * 4 + 4].copy_from_slice(&status.to_ne_bytes());
    }
    // SAFETY: copy_to_user range-validates the status array.
    if done != 0 && unsafe { copy_to_user(status_ptr, &statuses[..done * 4]) }.is_err() {
        ctx.set_return(errno_ret(EFAULT));
        return;
    }
    ctx.set_return(result);
}
