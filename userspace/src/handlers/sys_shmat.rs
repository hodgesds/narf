// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

#[allow(unused_imports)]
use super::*;

/// `shmat(shmid, shmaddr, shmflg)` — attach a System V segment.
///
/// Validation follows Linux `ipc/shm.c::do_shmat`: signed-id and address
/// shape first, access permission next, then overlap/replacement and mapping.
/// Unknown `shmflg` bits are ignored by Linux and therefore by NARF.
///
/// ```text
///   err = -EINVAL;
///   if (shmid < 0) goto out;
///   if (addr) { ... if (!addr && (shmflg & SHM_REMAP)) goto out;
///                   else if (addr & ~PAGE_MASK) goto out; }
///   else if ((shmflg & SHM_REMAP)) goto out;
///   ...
///   shp = shm_obtain_object_check(ns, shmid);      /* -EINVAL */
///   err = -EACCES;
///   if (ipcperms(ns, &shp->shm_perm, acc_mode)) goto out_unlock;
///   ...
///   if (addr && !(shmflg & SHM_REMAP)) {
///       err = -EINVAL;
///       if (addr + size < addr) goto invalid;
///       if (find_vma_intersection(mm, addr, addr + size)) goto invalid;
///   }
/// ```
///
/// -EINVAL and -EACCES are the two answers a caller can act on and they must
/// not be merged: a client that attaches a well-known segment retries or
/// re-creates on -EINVAL (the segment went away or the id is stale) but must
/// stop on -EACCES (the segment is there and the credentials are wrong).
/// Note that a segment already IPC_RMID'd but still attached elsewhere is
/// -EINVAL, not -EIDRM: `ipc_rmid()` unpublishes the id from the IDR
/// immediately, so `shm_obtain_object_check()` never finds it. The -EIDRM
/// arm in `do_shmat` only fires when RMID lands between the RCU lookup and
/// `ipc_lock_object()`, a window that does not exist here because the
/// segment table lock covers lookup and reservation together.
pub(crate) fn sys_shmat(ctx: &mut dyn TrapContext) {
    let a = *ctx.args();
    let signed_shmid = a.arg0 as u32 as i32;
    let shmid = signed_shmid as u32 as u64;
    let mut base = a.arg1;
    let flg = a.arg2 as u32 as u64;
    #[cfg(feature = "container")]
    let ipc_namespace = current_shm_ipc_ns();
    #[cfg(feature = "container")]
    let ipc_ns = ipc_namespace.id();
    #[cfg(not(feature = "container"))]
    let ipc_ns = current_shm_ipc_ns_id();
    let object = (ipc_ns, shmid);

    if signed_shmid < 0 {
        ctx.set_return(errno_ret(EINVAL));
        return;
    }
    if base != 0 {
        if base & (SHMLBA - 1) != 0 {
            if flg & SHM_RND != 0 {
                base &= !(SHMLBA - 1);
                if base == 0 && flg & SHM_REMAP != 0 {
                    ctx.set_return(errno_ret(EINVAL));
                    return;
                }
            } else if base & 0xFFF != 0 {
                ctx.set_return(errno_ret(EINVAL));
                return;
            }
        }
    } else if flg & SHM_REMAP != 0 {
        ctx.set_return(errno_ret(EINVAL));
        return;
    }

    let request = 0o4
        | if flg & SHM_RDONLY == 0 { 0o2 } else { 0 }
        | if flg & SHM_EXEC != 0 { 0o1 } else { 0 };
    let (handle, len) = {
        let mut segments = SHM_SEGMENTS.lock();
        let Some(seg) = segments
            .as_mut()
            .and_then(|map| map.get_mut(&object))
            .filter(|seg| !seg.removed)
        else {
            ctx.set_return(errno_ret(EINVAL));
            return;
        };
        if !shm_ipc_allowed(seg, request) {
            ctx.set_return(errno_ret(EACCES));
            return;
        }
        // Reserve backing lifetime against a racing IPC_RMID.
        seg.nattch = seg.nattch.saturating_add(1);
        (seg.handle, seg.len)
    };

    let reserve_len = match len.checked_add(0xFFF) {
        Some(value) => value & !0xFFF,
        None => {
            shm_cancel_attach(object);
            ctx.set_return(errno_ret(ENOMEM));
            return;
        }
    };
    if base != 0 && flg & SHM_REMAP == 0 && base.checked_add(reserve_len).is_none() {
        shm_cancel_attach(object);
        ctx.set_return(errno_ret(EINVAL));
        return;
    }
    // An address is `do_mmap(MAP_FIXED)`, whose `security_mmap_addr` refuses
    // one below `mmap_min_addr`. `do_shmat` has looked for an overlap (EINVAL)
    // before that.
    if base != 0 {
        if let Some(as_ref) = current_address_space() {
            if base < user_fixed_floor(&as_ref) {
                let overlaps = flg & SHM_REMAP == 0
                    && !as_ref
                        .perms_intersecting(VirtAddr::new(base), reserve_len)
                        .is_empty();
                shm_cancel_attach(object);
                ctx.set_return(errno_ret(if overlaps { EINVAL } else { EPERM }));
                return;
            }
        }
    }

    // Before the first mapping whose pages these find.
    narf_memory::install_file_fault_hook(crate::mapped_file::demand_frame);
    narf_memory::install_file_batch_fault_hook(crate::mapped_file::demand_frames_batch);
    let vtable = match shmem_vtable() {
        Some(vtable) => vtable,
        None => {
            // No shmem backend in this kernel — same answer `shmget` gives.
            shm_cancel_attach(object);
            ctx.set_return(errno_ret(ENOSYS));
            return;
        }
    };
    let as_ref = match current_address_space() {
        Some(as_ref) => as_ref,
        None => {
            // Nowhere to place the attachment. -ENOMEM is already this
            // function's answer for that, two arms up, where
            // `place_mmap_va` comes back empty.
            shm_cancel_attach(object);
            ctx.set_return(errno_ret(ENOMEM));
            return;
        }
    };
    // `do_shmat` with no address takes `get_unmapped_area`'s SHMLBA-aligned
    // gap, reusing address space earlier detaches and munmaps returned; the
    // interval stays held until the attachment below is published or fails.
    let placement = if base == 0 {
        match as_ref.place_mmap_va(reserve_len, SHMLBA) {
            Some(placement) => Some(placement),
            None => {
                shm_cancel_attach(object);
                ctx.set_return(errno_ret(ENOMEM));
                return;
            }
        }
    } else {
        None
    };
    if let Some(placement) = placement.as_ref() {
        base = placement.base();
    }

    let caller = current_task_id();
    let lpid = task_to_pid_raw(caller).unwrap_or(caller);
    let as_key = shm_as_key(&as_ref);
    // Serialize every address-space mutation that can create, punch, or detach
    // a SysV VMA with SHM_ATTACHMENTS/nattch publication. This is the
    // userspace equivalent of Linux's mmap write lock plus shm ids lock for
    // CLONE_VM siblings sharing this address space.
    shm_register_as_owner(as_key, lpid);
    let _closing = crate::mapped_file::CloseRetired(as_ref.identity());
    let _quiesced = as_ref.quiesce_swap();
    let mapping_transaction = shm_mapping_transaction(as_key);
    let _mapping_guard = mapping_transaction.lock();

    let mut perms = RegionPerms::READ
        | RegionPerms::SHARED
        | RegionPerms::EXTERNAL_REFS
        | RegionPerms::FILE_DEMAND
        | RegionPerms::SYSV_SHM;
    // `do_shmat` opens the segment `O_RDONLY` for SHM_RDONLY, and `do_mmap`
    // clears VM_MAYWRITE for a file that is not open for writing: the segment
    // may be one that the caller has no permission to write.
    perms = perms
        | if flg & SHM_RDONLY == 0 {
            RegionPerms::WRITE
        } else {
            RegionPerms::NO_MAY_WRITE
        };
    if flg & SHM_EXEC != 0 {
        perms = perms | RegionPerms::EXEC;
    }
    let authority = current_mlock_authority();
    let limits = mapping_limits(caller, authority);
    let mut split_refused = false;
    let mut registered = false;
    let mapped = as_ref.with_vma_transaction(|| {
        // SHM_REMAP is `do_mmap(MAP_FIXED)`: `vms_gather_munmap_vmas` splits
        // what it replaces before `shm_mmap` runs, and a driver's
        // `vm_ops->may_split` may refuse (`perf_mmap_may_split` always does).
        if flg & SHM_REMAP != 0
            && crate::mapped_file::split_refused(
                as_ref.identity(),
                base,
                base.saturating_add(reserve_len),
            )
        {
            split_refused = true;
            return Err(narf_memory::AddressSpaceError::Overlap);
        }
        // `do_mmap` and `mmap_region`: `vm.max_map_count`, `RLIMIT_AS` and
        // `RLIMIT_DATA`, after `do_shmat`'s own look for an overlap.
        let remap = flg & SHM_REMAP != 0;
        if let Err(error) =
            as_ref.admit_new_mapping(VirtAddr::new(base), reserve_len, perms, remap, limits)
        {
            let overlaps = !remap
                && !as_ref
                    .perms_intersecting(VirtAddr::new(base), reserve_len)
                    .is_empty();
            return Err(if overlaps {
                narf_memory::AddressSpaceError::Overlap
            } else {
                error
            });
        }
        let shared = || {
            let map_len = (vtable.len_of)(handle);
            if map_len != reserve_len {
                return Err(narf_memory::AddressSpaceError::AlignmentMismatch);
            }
            // Each page comes with its first touch (`shm_fault`), so this takes no memory.
            let mut phys = narf_memory::region_backing::RegionBacking::new();
            phys.resize((map_len >> 12) as usize, narf_memory::PhysAddr::new(0));
            let region = Region {
                base: VirtAddr::new(base),
                len: map_len,
                perms,
                phys,
            };
            // SAFETY: VMA -> shared-owner transactions cover the stable
            // registry snapshot and alias publication.
            unsafe {
                if flg & SHM_REMAP != 0 {
                    // What SHM_REMAP replaces is unmapped as `do_mmap`'s
                    // MAP_FIXED unmaps it: a file mapping's owner row, and
                    // with it the lifetime it holds (a perf ring's
                    // `perf_mmap_close`), goes with its pages.
                    crate::mapped_file::publish_current_unowned_mapping(
                        as_ref.identity(),
                        base,
                        map_len,
                        true,
                        || {
                            as_ref.replace_shared_region_locked_limited(
                                region,
                                false,
                                authority.limit_bytes,
                                authority.bypass_limit,
                            )
                        },
                        |()| Ok(()),
                    )?;
                } else {
                    as_ref.map_shared_region_locked_limited(
                        region,
                        false,
                        authority.limit_bytes,
                        authority.bypass_limit,
                    )?;
                }
            }
            // A new VMA has no policy; what SHM_REMAP replaced took its
            // own with it.
            drop_mbind_range(as_ref.identity(), base, map_len);
            Ok(map_len)
        };
        let id = as_ref.identity();
        let map_len = narf_memory::with_address_space_shared_mapping_transaction(id, shared)?;
        // Still in the VMA transaction, so that a fork finds the mapping and its
        // attachment, or neither ([`fork_address_space_shm`]).
        if remap {
            // The memory transaction has committed target replacement; keep the
            // SysV attachment index synchronized before adding this attachment.
            shm_record_fixed_punch(as_key, base, base + map_len, lpid);
        }
        let mut fragments = ShmFragments::new();
        if fragments.try_reserve(1).is_ok() {
            fragments.push((base, map_len));
            let attachment = ShmAttachment {
                ipc_ns,
                shmid,
                base,
                offset: 0,
                fragments,
                pending_mremap: None,
            };
            registered = SHM_ATTACHMENTS
                .lock()
                .get_or_insert_with(ShmAttachmentRegistry::new)
                .try_push((as_key, base), attachment)
                .is_ok();
        }
        Ok(map_len)
    });
    let map_len = match mapped {
        Ok(map_len) => map_len,
        Err(_) if split_refused => {
            shm_cancel_attach(object);
            ctx.set_return(errno_ret(EINVAL));
            return;
        }
        Err(narf_memory::AddressSpaceError::Overlap) if flg & SHM_REMAP == 0 => {
            shm_cancel_attach(object);
            ctx.set_return(errno_ret(EINVAL));
            return;
        }
        Err(narf_memory::AddressSpaceError::LockLimit) => {
            shm_cancel_attach(object);
            ctx.set_return(errno_ret(EAGAIN));
            return;
        }
        Err(_) => {
            shm_cancel_attach(object);
            ctx.set_return(errno_ret(ENOMEM));
            return;
        }
    };
    if !registered {
        let _ = as_ref.unmap_region(VirtAddr::new(base));
        shm_cancel_attach(object);
        ctx.set_return(errno_ret(ENOMEM));
        return;
    }
    let now = shm_now_seconds();
    if let Some(seg) = SHM_SEGMENTS
        .lock()
        .as_mut()
        .and_then(|map| map.get_mut(&object))
    {
        seg.lpid = lpid;
        seg.atime = now;
    }
    drop(_mapping_guard);
    drop(_quiesced);
    let populate = as_ref
        .perms_covering(VirtAddr::new(base), map_len)
        .is_some_and(|perms| {
            perms.contains(RegionPerms::LOCKED) && !perms.contains(RegionPerms::LOCK_ONFAULT)
        });
    if populate {
        // `mm_populate` after `mlockall(MCL_FUTURE)`, best-effort.
        crate::mapped_file::account_populated(true, || {
            crate::mapped_file::populate_quietly(&as_ref, base, map_len)
        });
    }
    ctx.set_return(SyscallReturn::ok(base));
}
