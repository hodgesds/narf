// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

#[allow(unused_imports)]
use super::*;

/// Move the page of shared memory at `va` to node `target`, for every mapping of
/// it. One that others map as well needs `move_all`.
fn migrate_registry_shared_page(
    current: &Arc<AddressSpace>,
    va: u64,
    target: usize,
    move_all: bool,
) -> Result<(), narf_memory::AddressSpaceError> {
    use narf_memory::AddressSpaceError;
    fn aliases(phys: u64) -> usize {
        shmem_vtable().map_or(0, |vtable| (vtable.frame_refs)(phys))
    }

    let vtable = shmem_vtable().ok_or(AddressSpaceError::SharedMapping)?;
    let old = mapped_phys(current, va).ok_or(AddressSpaceError::Unmapped)?;
    if !(vtable.owns_frame)(old) {
        // Device/DMA frames require their owner's quiesce/remap protocol.
        return Err(AddressSpaceError::SharedMapping);
    }
    if numa_node_for_phys(old) as usize == target {
        return Ok(());
    }
    if !move_all && aliases(old) > 1 {
        return Err(AddressSpaceError::CowShared);
    }
    let frame = narf_memory::alloc_frame_on_strict(target)
        .map_err(|_| AddressSpaceError::AllocationFailed)?;
    let mut spaces = all_address_spaces();
    if !spaces.iter().any(|space| Arc::ptr_eq(space, current)) {
        spaces.push(current.clone());
    }
    let old = narf_memory::PhysAddr::new(old);
    // SAFETY: `frame` is new, the `Arc`s hold live roots, and the registry's
    // functions take its own locks only. It counts a mapping until that is
    // gone from its region table.
    let moved = unsafe {
        narf_memory::address_space::migrate_shared_frame(
            &spaces,
            old,
            frame.start_address(),
            aliases,
            vtable.replace_frame,
        )
    };
    narf_memory::free_frame(match moved {
        Ok(()) => narf_memory::PhysFrame::new(old),
        Err(_) => frame,
    });
    moved
}

/// What `move_pages` reports for a page that `error` kept from moving.
fn move_status(error: narf_memory::AddressSpaceError) -> i32 {
    use narf_memory::AddressSpaceError;
    let errno = match error {
        AddressSpaceError::Unmapped => ENOENT,
        // `folio_maybe_mapped_shared` without `MPOL_MF_MOVE_ALL`, and backing
        // that only its owner can move.
        AddressSpaceError::CowShared | AddressSpaceError::SharedMapping => EACCES,
        AddressSpaceError::InvalidNode => EINVAL,
        AddressSpaceError::Pinned => EBUSY,
        _ => ENOMEM,
    };
    -errno as i32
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
    let move_all = flags & MPOL_MF_MOVE_ALL != 0;
    if move_all && !capable(CAP_SYS_NICE) {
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

    let mut page_bytes = alloc::vec![0u8; count * 8];
    // SAFETY: copy_from_user range-validates the pointer array.
    if unsafe { copy_from_user(&mut page_bytes, pages_ptr) }.is_err() {
        ctx.set_return(errno_ret(EFAULT));
        return;
    }
    let mut node_bytes = if nodes_ptr != 0 {
        let mut bytes = alloc::vec![0u8; count * 4];
        // SAFETY: copy_from_user range-validates the target-node array.
        if unsafe { copy_from_user(&mut bytes, nodes_ptr) }.is_err() {
            ctx.set_return(errno_ret(EFAULT));
            return;
        }
        Some(bytes)
    } else {
        None
    };
    let mut statuses = alloc::vec![0u8; count * 4];
    let mut not_moved = 0u64;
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
                not_moved += 1;
                -EINVAL as i32
            } else if vm_flags.refuses_gup() {
                -EFAULT as i32
            } else {
                let target = target as usize;
                // SAFETY: the live current AS owns its root and backing list.
                let moved = match unsafe {
                    as_ref.migrate_page_to_node(VirtAddr::new(va), target, move_all)
                } {
                    Err(narf_memory::AddressSpaceError::SharedMapping) => {
                        migrate_registry_shared_page(&as_ref, va, target, move_all)
                    }
                    moved => moved.map(|_| ()),
                };
                match moved {
                    Ok(()) => target as i32,
                    Err(error) => {
                        not_moved += 1;
                        move_status(error)
                    }
                }
            }
        } else if vm_flags.pfn_map {
            -ENOENT as i32
        } else {
            mapped_phys(&as_ref, va)
                .map(|phys| numa_node_for_phys(phys) as i32)
                .unwrap_or(-ENOENT as i32)
        };
        statuses[i * 4..i * 4 + 4].copy_from_slice(&status.to_ne_bytes());
    }
    // SAFETY: copy_to_user range-validates the status array.
    if unsafe { copy_to_user(status_ptr, &statuses) }.is_err() {
        ctx.set_return(errno_ret(EFAULT));
        return;
    }
    ctx.set_return(SyscallReturn::ok(not_moved));
}
