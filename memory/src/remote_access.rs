// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Access to ANOTHER address space's memory: Linux `access_remote_vm`
//! (`mm/memory.c::__access_remote_vm`) and the page-pinning loop of
//! `process_vm_rw_single_vec` (`mm/process_vm_access.c`), over NARF's
//! authoritative region tables.
//!
//! The target's page tables are deliberately NOT walked. A leaf describes how
//! the *owner* may touch a page, not what a debugger may do with it: a
//! fork-shared page is mapped read-only although it is logically writable, a
//! `PROT_NONE` page has no leaf at all although its frame holds data, and a
//! lazy page has no leaf yet. Linux answers all three from the VMA and the
//! page it faults in (`get_user_pages_remote` → `handle_mm_fault`), and so do
//! these helpers: the region table names the frame, and a missing frame is
//! faulted in through the same demand path a hardware fault takes.
//!
//! Writes break COW in the TARGET only. A `FOLL_FORCE` write may land on a
//! read-only private mapping (a debugger's breakpoint in text) and gets its
//! own private copy there; it never writes through to a frame another address
//! space (a fork sibling, the vDSO master) still maps.

use super::{
    is_external_shared, lock_address_space_shared_mapping_transaction, user_page_writable,
    AddressSpace, AddressSpaceError, RegionPerms, StackGrowthLimits,
};
use crate::{PhysAddr, VirtAddr};

/// How a remote access is admitted — the `gup_flags` that matter here.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct RemoteAccess {
    /// `FOLL_WRITE`.
    pub write: bool,
    /// `FOLL_FORCE`: override the VMA's protection the way ptrace and
    /// `/proc/<pid>/mem` do (`check_vma_flags`).
    pub force: bool,
    /// `Some` makes an address below a growable stack expand it, as
    /// `__access_remote_vm`'s `expand_stack(mm, addr)` does, under the
    /// CALLER's limits (Linux's `acct_stack_growth` reads `current`'s
    /// rlimits). `None` is GUP proper (`process_vm_*`), which never expands.
    pub expand_stack: Option<StackGrowthLimits>,
}

/// Bound on the fault-in / COW-break retries for one page. Each retry is a
/// completed state transition (a frame published, a copy split) or a peer's
/// in-flight one; a page that never settles is reported as inaccessible.
const MAX_PAGE_ATTEMPTS: usize = 64;

/// What one region-table look at a page concluded.
enum PageStep {
    /// The access completed.
    Done,
    /// No frame backs the page yet: fault it in.
    FaultIn,
    /// A write needs a private copy first.
    BreakCow { prot_none: bool },
    /// The page is a file's, and its owner has to hear of the write first.
    NotifyWrite,
    /// The page moves to another frame, and a write would miss it.
    Moving,
    /// No VMA covers the page: try `expand_stack`.
    ExpandStack,
}

/// Whether a region with `perms` is a device or PFN mapping (`VM_IO`,
/// `VM_PFNMAP`): its frames need not be allocator RAM, so nothing but the
/// mapping itself says how they may be read. Every mapping of a device's or
/// kernel object's own frames is made `SHARED | LOCK_EXEMPT`, and declares
/// `PINNABLE_RAM` or `BPF_RAM` when they are ordinary RAM.
pub(super) fn is_pfn_mapping(perms: RegionPerms) -> bool {
    perms.contains(RegionPerms::SHARED)
        && perms.contains(RegionPerms::LOCK_EXEMPT)
        && !perms.contains(RegionPerms::PINNABLE_RAM)
        && !perms.contains(RegionPerms::BPF_RAM)
}

/// `mm/gup.c::check_vma_flags` for a NARF region.
///
/// - `VM_IO | VM_PFNMAP` → `-EFAULT`. NARF's device/PFN mappings (and the
///   vvar page) are the `SHARED | LOCK_EXEMPT` regions whose frames are not
///   allocator RAM.
/// - A write to a `!VM_WRITE` VMA needs `FOLL_FORCE` and `is_cow_mapping`,
///   i.e. a private mapping. NARF folds `VM_MAYWRITE` into "not `SHARED`":
///   every private mapping may be written by COW, and a shared mapping that
///   is not `VM_WRITE` is either `VM_SHARED` or a read-only file's shared
///   mapping with `VM_MAYWRITE` cleared — not a COW mapping either way.
/// - A read of a `!VM_READ` VMA needs `FOLL_FORCE` (every VMA has
///   `VM_MAYREAD`).
fn vma_admits(perms: RegionPerms, access: RemoteAccess) -> bool {
    if is_pfn_mapping(perms) {
        return false;
    }
    if access.write {
        if !perms.contains(RegionPerms::WRITE)
            && (!access.force || perms.contains(RegionPerms::SHARED))
        {
            return false;
        }
    } else if !perms.contains(RegionPerms::READ) && !access.force {
        return false;
    }
    true
}

/// Whether a write to the resident `phys` of a region with `perms` must
/// first give the target a private copy — exactly when the owner's own write
/// would take the COW fault. A `VM_WRITE` private page is split only while
/// fork still shares it (`COW` and more than one sharer, the
/// `user_page_writable` rule the hardware leaf follows). A forced write to a
/// read-only private page (text, a `PROT_NONE` page) splits whenever any
/// other reference exists, since that page carries no COW marker at all.
/// A page pinned for a device is written in place in both cases.
/// `SHARED` frames are the mapped object itself and are written in place, those of
/// a file once it knows ([`write_needs_notify`]).
fn write_needs_private_copy(perms: RegionPerms, phys: PhysAddr) -> bool {
    if perms.contains(RegionPerms::SHARED) {
        return false;
    }
    if perms.contains(RegionPerms::WRITE) && !perms.contains(RegionPerms::COW) {
        return false;
    }
    crate::frame::cow::sharers(phys) > 1
}

/// Whether the owner's own write to `phys` would take the write-notify fault: a
/// clean page of a file (`do_page_mkwrite` in `faultin_page`). Written behind the
/// owner's back the bytes would never reach the file.
fn write_needs_notify(perms: RegionPerms, phys: PhysAddr) -> bool {
    is_external_shared(perms) && !user_page_writable(perms, phys)
}

/// Instruction-cache maintenance after a write into a page that may hold
/// code. Linux arm64 `copy_to_user_page` → `flush_ptrace_access` cleans the
/// kernel alias it wrote through for a `VM_EXEC` VMA; x86 keeps I/D coherent.
#[inline]
fn sync_icache_after_write(_perms: RegionPerms, _ptr: *mut u8, _len: usize) {
    #[cfg(target_arch = "aarch64")]
    if _perms.contains(RegionPerms::EXEC) && _len != 0 {
        // SAFETY: `ptr..ptr+len` lies in the kernel direct map of a frame the
        // caller still holds under the region lock.
        unsafe { narf_arch::aarch64::asm::sync_icache_aliases(_ptr as u64, _len as u64) };
    }
}

/// Run `f`, which goes through the kernel's own alias of a frame that a region with
/// `perms` maps, with the right to do so. A page of [`RegionPerms::BPF_RAM`] has the
/// protection key of the BPF domain there, and the rights of the kernel outside that
/// domain do not include it. All other rights stay as they are, since the bytes go to or
/// come from memory of the caller. The caller holds the lock of the regions, so that `f`
/// stays on this CPU. For any context: it takes no lock.
///
/// On aarch64 there is nothing to open: the tags of the domain are checked only within it.
pub(super) fn with_alias_rights<R>(perms: RegionPerms, f: impl FnOnce() -> R) -> R {
    #[cfg(target_arch = "x86_64")]
    {
        use narf_arch::x86_64::pks;
        if perms.contains(RegionPerms::BPF_RAM) && pks::is_active() {
            let key = narf_lib::id::DomainId::BPF.raw();
            // SAFETY: protection keys are on; `restore` below puts back what was there.
            let saved = unsafe { pks::save() };
            // SAFETY: as above, and the key of a domain is one of the 16.
            unsafe { pks::set_rights(key, pks::DomainRights::ALLOW_ALL) };
            let result = f();
            // SAFETY: as above, on the same CPU.
            unsafe { pks::restore(saved) };
            return result;
        }
    }
    #[cfg(not(target_arch = "x86_64"))]
    let _ = perms;
    f()
}

impl AddressSpace {
    /// Linux `access_remote_vm(mm, addr, buf, len, gup_flags)`: copy between
    /// `buf` and this address space starting at `addr`. Returns the number
    /// of bytes transferred, which stops short at the first page that cannot
    /// be accessed (Linux "ignore errors, just check how much was
    /// successfully transferred"). A read fills `buf`; a write consumes it.
    ///
    /// # Safety
    /// - `self` must be a live user address space whose root is valid (it may
    ///   be inactive on this CPU — that is the point). Lazy pages are faulted
    ///   in and COW is broken through the ordinary demand/COW paths, which
    ///   are safe against the owner running concurrently on another CPU.
    /// - The frame allocator and the kernel direct map must be live.
    pub unsafe fn access_remote(
        &self,
        addr: u64,
        buf: RemoteBuf<'_>,
        access: RemoteAccess,
    ) -> usize {
        let total = buf.len();
        let mut done = 0usize;
        let mut buf = buf;
        while done < total {
            let Some(at) = addr.checked_add(done as u64) else {
                break;
            };
            let in_page = (at & 0xFFF) as usize;
            let chunk = (4096 - in_page).min(total - done);
            let copy = |perms: RegionPerms, ptr: *mut u8| match &mut buf {
                RemoteBuf::Read(dst) => {
                    // SAFETY: `ptr` addresses `chunk` bytes of a frame
                    // retained by the region lock held around this call.
                    unsafe {
                        core::ptr::copy_nonoverlapping(
                            ptr as *const u8,
                            dst[done..done + chunk].as_mut_ptr(),
                            chunk,
                        )
                    };
                }
                RemoteBuf::Write(src) => {
                    // SAFETY: as above; the admission check proved this
                    // frame is the target's own (shared-writable, or a
                    // private page no other mapping references).
                    unsafe {
                        core::ptr::copy_nonoverlapping(src[done..done + chunk].as_ptr(), ptr, chunk)
                    };
                    // `copy_to_user_page`: a debugger or `process_vm_writev` may
                    // have written instructions.
                    let runs = perms.contains(RegionPerms::EXEC);
                    // SAFETY: as above; `chunk` stays within the page.
                    unsafe { crate::icache::flush_written(ptr, chunk, runs) };
                }
            };
            // SAFETY: forwarded caller contract.
            let ok = unsafe { self.remote_page(at, access, copy) };
            if !ok {
                break;
            }
            done += chunk;
        }
        done
    }

    /// Linux `get_dump_page`: read `buf.len()` bytes at `addr`, within one
    /// page, for a core dump. `false`, with `buf` unchanged, when there is no
    /// page of RAM: a hole, a page never faulted in, a guard marker, a hugetlb
    /// mapping, device memory, or a swapped-out page that cannot be read back.
    /// A page's protection does not matter (`FOLL_FORCE`), and nothing but a
    /// swapped-out page is faulted in. That may sleep: call this with no lock
    /// held.
    ///
    /// The bytes are copied while the region lock keeps the page, so they are
    /// this address space's own whatever a task that shares it unmaps
    /// meanwhile.
    pub fn read_dump_page(&self, addr: u64, buf: &mut [u8]) -> bool {
        let page = addr & !0xFFF;
        let in_page = addr & 0xFFF;
        assert!(in_page as usize + buf.len() <= 4096);
        let regions = self.regions.lock();
        let Some(region) = regions.containing(page) else {
            return false;
        };
        if regions.guard_pages.contains(page) {
            return false;
        }
        let phys = region.backing_at(((page - region.base.as_u64()) >> 12) as usize);
        if phys.raw() == 0 && regions.in_swap(page) {
            drop(regions);
            let access = RemoteAccess {
                write: false,
                force: true,
                expand_stack: None,
            };
            let len = buf.len();
            // SAFETY: only an address space with a live root has a page in
            // swap, and `self` keeps it; swap needs the frame allocator and
            // the direct map itself.
            return unsafe { self.access_remote(addr, RemoteBuf::Read(buf), access) } == len;
        }
        // Only RAM is sure to have a direct-map alias, and reading a device
        // may have side effects.
        if phys.raw() == 0 || !crate::frame::is_system_ram(phys) {
            return false;
        }
        with_alias_rights(region.perms, || {
            // SAFETY: the bytes lie within one RAM frame, which the region lock
            // keeps, read through the direct map; `buf` is the caller's own.
            unsafe {
                core::ptr::copy_nonoverlapping(
                    PhysAddr::new(phys.raw() + in_page).kernel_ptr::<u8>(),
                    buf.as_mut_ptr(),
                    buf.len(),
                );
            }
        });
        true
    }

    /// Resolve the page holding `addr` for `access` and run `op` on a
    /// direct-map pointer to that byte while the region lock retains the
    /// frame. `op` may touch bytes up to the end of the page. Returns `false`
    /// when the page is not accessible (GUP's `-EFAULT`).
    ///
    /// # Safety
    /// As [`Self::access_remote`].
    unsafe fn remote_page(
        &self,
        addr: u64,
        access: RemoteAccess,
        mut op: impl FnMut(RegionPerms, *mut u8),
    ) -> bool {
        let page = addr & !0xFFF;
        let in_page = addr & 0xFFF;
        for _ in 0..MAX_PAGE_ATTEMPTS {
            let step = {
                // Same exclusion `pin_user_page` takes: a cross-address-space
                // shared-page migration must not swap the frame under us.
                let _shared = lock_address_space_shared_mapping_transaction(self.identity());
                let mut regions = self.regions.lock();
                if let Some(region) = regions.containing(page) {
                    let perms = region.perms;
                    if !vma_admits(perms, access) {
                        return false;
                    }
                    // MADV_GUARD_INSTALL marker: handle_pte_marker →
                    // VM_FAULT_SIGSEGV, so GUP fails.
                    if regions.guard_pages.contains(page) {
                        return false;
                    }
                    let index = ((page - region.base.as_u64()) >> 12) as usize;
                    let phys = region.backing_at(index);
                    if phys.raw() == 0 {
                        PageStep::FaultIn
                    } else if access.write && regions.moving_at(page) {
                        PageStep::Moving
                    } else if access.write && write_needs_private_copy(perms, phys) {
                        PageStep::BreakCow {
                            prot_none: perms.prot_only().0 == 0,
                        }
                    } else if access.write && write_needs_notify(perms, phys) {
                        PageStep::NotifyWrite
                    } else {
                        // This store bypasses the owner's leaf. A swap-out
                        // batch holding the page may already have taken
                        // its backend snapshot, so make it keep the page
                        // (Linux: GUP refaults the swap-cache folio and
                        // reclaim keeps it). A read leaves it alone: the
                        // frame stays allocated while this lock is held.
                        if access.write {
                            regions.refuse_swap_out(page);
                            // As for a pin: the store ends an MADV_FREE mark.
                            if self.root.raw() != 0
                                && (!perms.contains(RegionPerms::SHARED)
                                    || self.tracks_soft_dirty())
                            {
                                self.want_page(&regions, page);
                            }
                        }
                        with_alias_rights(perms, || {
                            op(
                                perms,
                                PhysAddr::new(phys.raw() + in_page).kernel_mut_ptr::<u8>(),
                            );
                        });
                        PageStep::Done
                    }
                } else {
                    drop(regions);
                    let huge = self.huge_regions.lock();
                    match huge.iter().find(|region| {
                        addr >= region.base.as_u64() && addr - region.base.as_u64() < region.len
                    }) {
                        Some(region) => {
                            if !vma_admits(region.perms, access) {
                                return false;
                            }
                            // Private hugetlb frames are copied eagerly at
                            // fork (`clone_for_fork`), so they are never
                            // shared with another address space; a shared
                            // one is written only when VM_WRITE (above).
                            let offset = addr - region.base.as_u64();
                            let Some(size) = region.frames.first().map(|f| f.size_bytes()) else {
                                return false;
                            };
                            let Some(frame) = region.frames.get((offset / size) as usize) else {
                                return false;
                            };
                            op(
                                region.perms,
                                PhysAddr::new(frame.phys() + offset % size).kernel_mut_ptr::<u8>(),
                            );
                            PageStep::Done
                        }
                        None => PageStep::ExpandStack,
                    }
                }
            };
            match step {
                PageStep::Done => return true,
                PageStep::FaultIn => {
                    crate::reclaim::make_room_first(crate::reclaim::RoomFor::Page {
                        space: self.identity(),
                        va: page,
                    });
                    let filled = crate::reclaim::retry_at_limit(|| {
                        // `get_vma_policy`: the mapping's, else the policy of
                        // the task that makes the access.
                        crate::mempolicy::with_mapping_policy(self.identity(), page, || {
                            // SAFETY: forwarded caller contract; the demand
                            // path is the one a hardware fault on this page
                            // would take. A remote access is not a fault:
                            // fault_task 0, so the fill counts nothing.
                            unsafe {
                                self.demand_page_in(VirtAddr::new(page), access.force, false, 0)
                            }
                        })
                    });
                    if filled.is_err() {
                        return false;
                    }
                }
                PageStep::BreakCow { prot_none } => {
                    // SAFETY: forwarded caller contract.
                    if unsafe { self.cow_split_waiting(VirtAddr::new(page), access.force) }.is_err()
                    {
                        return false;
                    }
                    // Point the owner's leaf at its new private copy (and
                    // retire every CPU's cached translation of the old one).
                    // A PROT_NONE page has no leaf to repoint.
                    // SAFETY: forwarded caller contract.
                    if !prot_none {
                        // SAFETY: forwarded caller contract.
                        match unsafe { self.remap_page(VirtAddr::new(page)) } {
                            // Reclaim already took the private copy, or the owner
                            // gave the page up: the next pass faults it back in.
                            Ok(())
                            | Err(AddressSpaceError::InSwap | AddressSpaceError::Unmapped) => {}
                            Err(_) => return false,
                        }
                    }
                }
                PageStep::NotifyWrite => {
                    // Never forced: that is for private pages alone. The region is
                    // writable, or the write was refused above.
                    // SAFETY: forwarded caller contract.
                    if unsafe { self.cow_split_mode(VirtAddr::new(page), false) }.is_err() {
                        return false;
                    }
                    // SAFETY: forwarded caller contract.
                    match unsafe { self.remap_page(VirtAddr::new(page)) } {
                        // The page left the mapping meanwhile: the next pass faults
                        // in the one that the file has now.
                        Ok(()) | Err(AddressSpaceError::Unmapped) => {}
                        Err(_) => return false,
                    }
                }
                PageStep::Moving => {
                    if !self.wait_while_evicted(page) {
                        return false;
                    }
                }
                PageStep::ExpandStack => {
                    let Some(limits) = access.expand_stack else {
                        return false;
                    };
                    // SAFETY: forwarded caller contract.
                    match unsafe { self.try_grow_stack_limited(VirtAddr::new(page), limits) } {
                        // The stack grew, but there is no memory for the page
                        // yet: the next pass waits for it.
                        Ok(()) | Err(AddressSpaceError::ReclaimPressure(_)) => {}
                        Err(_) => return false,
                    }
                }
            }
            core::hint::spin_loop();
        }
        false
    }
}

/// The local side of [`AddressSpace::access_remote`].
#[derive(Debug)]
pub enum RemoteBuf<'a> {
    /// Fill this buffer from the remote address space.
    Read(&'a mut [u8]),
    /// Write this buffer into the remote address space.
    Write(&'a [u8]),
}

impl RemoteBuf<'_> {
    fn len(&self) -> usize {
        match self {
            RemoteBuf::Read(b) => b.len(),
            RemoteBuf::Write(b) => b.len(),
        }
    }
}
