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
/// The pages are the target's: another process's address space when `pid`
/// names one the caller may ptrace, and the target nodes have to be in that
/// task's cpuset.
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
    // ptrace_may_access, else -EPERM; then that task's mm, and the nodes its
    // cpuset allows.
    let (target_task, as_ref) = match resolve_mm_target(current_task_id(), a.arg0 as i32) {
        Ok(target) => target,
        Err(errno) => {
            ctx.set_return(errno_ret(errno));
            return;
        }
    };
    let task_nodes = narf_scheduler::task_mems_allowed(target_task);
    if count == 0 {
        ctx.set_return(SyscallReturn::ok(0));
        return;
    }
    if pages_ptr == 0 || status_ptr == 0 {
        ctx.set_return(errno_ret(EFAULT));
        return;
    }

    let mut page_bytes = alloc::vec![0u8; count * 8];
    // SAFETY: copy_from_user range-validates the pointer array.
    if unsafe { copy_from_user(&mut page_bytes, pages_ptr) }.is_err() {
        ctx.set_return(errno_ret(EFAULT));
        return;
    }
    let node_bytes = if nodes_ptr != 0 {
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
    // How many entries have a status; `do_pages_move` stops at a bad node and
    // leaves the rest of the array as it was.
    let mut done = count;
    let mut result = Ok(0u64);
    for i in 0..count {
        let off = i * 8;
        let va = u64::from_ne_bytes(page_bytes[off..off + 8].try_into().unwrap());
        // A perf ring is `VM_IO | VM_PFNMAP`: `add_folio_for_migration`'s
        // `vma_migratable` refuses it (`-EFAULT`, not a page `migrate_pages`
        // failed), and `do_pages_stat_array`'s `folio_walk_start` finds no
        // normal folio in it (`-ENOENT`).
        let vm_flags = crate::mapped_file::vm_flags_at(as_ref.identity(), va);
        let status: i32 = if let Some(nodes) = node_bytes.as_ref() {
            let noff = i * 4;
            let target = i32::from_ne_bytes(nodes[noff..noff + 4].try_into().unwrap());
            // `do_pages_move`: a node that is no node with memory ends the
            // call with -ENODEV, one that the task's cpuset does not allow
            // with -EACCES, after the pages before it.
            if target < 0 || target as u32 >= numa_node_count() {
                done = i;
                result = Err(ENODEV);
                break;
            }
            if target >= 64 || task_nodes & (1u64 << target) == 0 {
                done = i;
                result = Err(EACCES);
                break;
            }
            let target = target as usize;
            if !as_ref.contains_address(VirtAddr::new(va)) || vm_flags.refuses_gup() {
                // `add_folio_for_migration`: no VMA, or one `vma_migratable`
                // refuses.
                -EFAULT as i32
            } else {
                // SAFETY: the target's address space is alive while the `Arc`
                // lives, and migration takes its region lock and flushes its
                // translations on every CPU itself.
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
                        let status = move_status(error);
                        // A page that could be found but not moved counts in
                        // the result (`migrate_pages`' nr_failed); one that
                        // was not found only has its status.
                        if status == -ENOMEM as i32 {
                            if let Ok(not_moved) = result.as_mut() {
                                *not_moved += 1;
                            }
                        }
                        status
                    }
                }
            }
        } else if vm_flags.pfn_map {
            -ENOENT as i32
        } else {
            page_status(&as_ref, va)
        };
        statuses[i * 4..i * 4 + 4].copy_from_slice(&status.to_ne_bytes());
    }
    // SAFETY: copy_to_user range-validates the status array.
    if unsafe { copy_to_user(status_ptr, &statuses[..done * 4]) }.is_err() {
        ctx.set_return(errno_ret(EFAULT));
        return;
    }
    match result {
        Ok(not_moved) => ctx.set_return(SyscallReturn::ok(not_moved)),
        Err(errno) => ctx.set_return(errno_ret(errno)),
    }
}

/// `do_pages_stat_array` for one page: the node of the page there, -ENOENT if
/// there is none, -EFAULT if no mapping is there.
fn page_status(as_ref: &AddressSpace, va: u64) -> i32 {
    match as_ref.page_backing(VirtAddr::new(va & !0xFFF)) {
        None => -EFAULT as i32,
        Some((_, phys)) if phys.raw() == 0 => -ENOENT as i32,
        Some((_, phys)) => numa_node_for_phys(phys.raw()) as i32,
    }
}
