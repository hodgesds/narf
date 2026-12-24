// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

#[allow(unused_imports)]
use super::*;

/// Map `len` bytes of RAM whose owner counts references for each frame, for
/// reading and writing, wherever there is room in the caller's address space.
/// `frames` is asked for the frames with every mapping of them held still. The
/// address, or `None`.
pub(super) fn map_shared_frames(
    len: u64,
    frames: impl FnOnce() -> Option<alloc::vec::Vec<narf_memory::PhysAddr>>,
) -> Option<u64> {
    let as_ref = current_address_space()?;
    let base = MMAP_CURSOR.fetch_add(len, Ordering::Relaxed);
    let authority = current_mlock_authority();
    as_ref
        .with_vma_transaction(|| {
            narf_memory::with_address_space_shared_mapping_transaction(as_ref.identity(), || {
                let phys_list = frames().ok_or(narf_memory::AddressSpaceError::Unmapped)?;
                // SAFETY: VMA -> shared-owner transactions cover both registry
                // snapshot and insertion.
                unsafe {
                    as_ref.map_shared_region_locked_limited(
                        Region {
                            base: VirtAddr::new(base),
                            len,
                            // SHARED is load-bearing, not advisory: `phys_list`
                            // is another owner's persistent backing. Without the
                            // SHARED flag the AS teardown paths (live unmap /
                            // `unmap_free_page` / `Drop` / `madvise_dontneed`,
                            // which all special-case SHARED) treat these BORROWED
                            // frames as AS-owned and `free_frame` them on
                            // munmap/exit — returning a live (and not
                            // COW-refcounted) frame to the buddy, which re-hands
                            // it out as a page-table page → the cross-AS
                            // "marginal-buddy" double-free. The SysV `sys_shmat`
                            // twin already sets SHARED for the identical frames.
                            perms: RegionPerms::READ
                                | RegionPerms::WRITE
                                | RegionPerms::SHARED
                                | RegionPerms::EXTERNAL_REFS,
                            phys: phys_list.into(),
                        },
                        false,
                        authority.limit_bytes,
                        authority.bypass_limit,
                    )
                }
            })
        })
        .ok()?;
    // SAFETY: `as_ref` is the calling task's AddressSpace (valid root); the region
    // was just registered, so materialize installs only its PTEs.
    let installed = unsafe { as_ref.materialize() };
    installed.ok()?;
    Some(base)
}

pub(crate) fn sys_shmem_map(ctx: &mut dyn TrapContext) {
    let handle = ctx.args().arg0;
    let v = match shmem_vtable() {
        Some(v) => v,
        None => {
            ctx.set_return(SyscallReturn::invalid_op());
            return;
        }
    };
    // Cross-pid auth: the calling process must own this region. The
    // future cross-process sharing path adds an explicit grant /
    // attach syscall; today, foreign maps are rejected outright.
    if (v.pid_of)(handle) != current_process_id() {
        ctx.set_return(SyscallReturn::invalid_op());
        return;
    }
    let len = (v.len_of)(handle);
    if len == 0 {
        ctx.set_return(SyscallReturn::invalid_op());
        return;
    }
    let base = map_shared_frames(len, || {
        let mut frames_raw: alloc::vec::Vec<u64> = alloc::vec::Vec::new();
        (v.frames)(handle, &mut frames_raw).then(|| {
            frames_raw
                .into_iter()
                .map(narf_memory::PhysAddr::new)
                .collect()
        })
    });
    ctx.set_return(match base {
        Some(base) => SyscallReturn::ok(base),
        None => SyscallReturn::invalid_op(),
    });
}
