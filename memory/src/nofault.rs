// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Reads of the current user memory from interrupt and NMI context: what
//! Linux's `__copy_from_user_inatomic` under `pagefault_disable` is to perf's
//! call chains and stack dumps (`arch/x86/events/core.c`,
//! `kernel/events/ring_buffer.c::__output_copy_user`).
//!
//! The user address is never dereferenced, so nothing here can fault. The
//! region tables name the frame, and it is read through the kernel's direct
//! map. That is only right for RAM: a device's registers or memory may be
//! uncached, may have side effects on a read, and may lie outside the direct
//! map. A read therefore ends at a device or PFN mapping, and at a frame the
//! direct map does not cover.

use narf_lib::sync::IrqSafeSpinLockGuard;

use super::{device_revoke, AddressSpace, HugeRegion, RegionPerms, RegionTable};
use crate::{PhysAddr, VirtAddr};

const PAGE: u64 = 4096;

/// Reads resident, readable user memory without faulting and without waiting
/// for a lock.
///
/// It holds the region tables' locks until dropped, which keeps every frame it
/// reads allocated, so keep it only for a bounded number of reads.
pub struct NofaultReader<'a> {
    space: &'a AddressSpace,
    /// Taken by the first address that no 4 KiB region covers. Before
    /// `regions`, so that it is dropped first: dropping `regions` may unmask
    /// interrupts, and no lock may still be held then.
    huge: Option<IrqSafeSpinLockGuard<'a, alloc::vec::Vec<HugeRegion>>>,
    regions: IrqSafeSpinLockGuard<'a, RegionTable>,
    /// The page last read, where the direct map has it, and the protection of its region.
    page: Option<(u64, *const u8, RegionPerms)>,
    /// The protection-key rights of the running thread, with keys enabled.
    #[cfg(target_arch = "x86_64")]
    pkru: Option<u32>,
}

impl core::fmt::Debug for NofaultReader<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("NofaultReader")
            .field("page", &self.page)
            .finish_non_exhaustive()
    }
}

impl AddressSpace {
    /// A reader of this address space, which must be the running CPU's current
    /// one, or `None` when its region tables are locked: by another CPU, or by
    /// the very code that an NMI interrupted.
    pub fn nofault_reader(&self) -> Option<NofaultReader<'_>> {
        Some(NofaultReader::new(self, self.regions.try_lock()?))
    }

    /// Copy user bytes from `vaddr` on into `dst` as a [`NofaultReader`] does,
    /// but wait for the region tables. Returns how many were copied, up to the
    /// first that could not be. Not for interrupt or NMI context.
    pub fn copy_user_bytes_nofault(&self, vaddr: VirtAddr, dst: &mut [u8]) -> usize {
        NofaultReader::new(self, self.regions.lock()).read(vaddr.as_u64(), dst)
    }
}

impl<'a> NofaultReader<'a> {
    fn new(space: &'a AddressSpace, regions: IrqSafeSpinLockGuard<'a, RegionTable>) -> Self {
        Self {
            space,
            huge: None,
            regions,
            page: None,
            #[cfg(target_arch = "x86_64")]
            pkru: narf_arch::x86_64::pku::enabled().then(|| {
                // SAFETY: CPL 0, and `enabled` says that CR4.PKE is set here.
                unsafe { narf_arch::x86_64::pku::read() }
            }),
        }
    }

    /// Copy user bytes from `address` on into `dst`. Returns how many were
    /// copied, up to the first that is not mapped, not resident, not readable
    /// or not RAM.
    pub fn read(&mut self, address: u64, dst: &mut [u8]) -> usize {
        let mut copied = 0usize;
        while copied < dst.len() {
            let Some(at) = address.checked_add(copied as u64) else {
                break;
            };
            let page = at & !(PAGE - 1);
            let (source, perms) = match self.page {
                Some((last, source, perms)) if last == page => (source, perms),
                _ => {
                    let Some((source, perms)) = self.resolve(page) else {
                        break;
                    };
                    self.page = Some((page, source, perms));
                    (source, perms)
                }
            };
            let in_page = (at - page) as usize;
            let amount = (PAGE as usize - in_page).min(dst.len() - copied);
            super::remote_access::with_alias_rights(perms, || {
                // SAFETY: `source` is the direct-map address of a RAM frame that
                // the locks held by `self` keep allocated, and the bytes lie in it.
                // The program may write them meanwhile; they are only copied.
                unsafe {
                    core::ptr::copy_nonoverlapping(
                        source.add(in_page),
                        dst[copied..].as_mut_ptr(),
                        amount,
                    );
                }
            });
            copied += amount;
        }
        copied
    }

    /// Read the native-endian `u64` at `address`.
    pub fn read_u64(&mut self, address: u64) -> Option<u64> {
        let mut word = [0; 8];
        (self.read(address, &mut word) == word.len()).then(|| u64::from_ne_bytes(word))
    }

    /// Read the native-endian `u32` at `address`.
    pub fn read_u32(&mut self, address: u64) -> Option<u32> {
        let mut word = [0; 4];
        (self.read(address, &mut word) == word.len()).then(|| u32::from_ne_bytes(word))
    }

    /// The size of the page that maps the user address, 0 if none does
    /// (`perf_get_page_size`).
    pub fn page_size(&mut self, address: u64) -> u64 {
        self.backing(address & !(PAGE - 1))
            .map_or(0, |(_, _, size)| size)
    }

    /// The physical address of the user address, if RAM that the program can
    /// read is there now (`get_user_page_fast_only`).
    pub fn phys_addr(&mut self, address: u64) -> Option<PhysAddr> {
        let page = address & !(PAGE - 1);
        let (phys, perms, _) = self.backing(page)?;
        (self.admits(perms) && direct(phys).is_some())
            .then(|| PhysAddr::new(phys.raw() + (address - page)))
    }

    /// Whether the kernel's own read of the user address would be allowed.
    fn admits(&self, perms: RegionPerms) -> bool {
        if super::remote_access::is_pfn_mapping(perms) {
            return false;
        }
        // A present x86 page is readable whatever else it allows; a protection
        // key can still refuse it (`__pkru_allows_pkey`).
        #[cfg(target_arch = "x86_64")]
        {
            perms.prot_only().0 != 0
                && self
                    .pkru
                    .is_none_or(|pkru| narf_arch::x86_64::pku::allows(pkru, perms.pkey(), false))
        }
        // An execute-only page refuses the unprivileged loads of `uaccess`.
        #[cfg(not(target_arch = "x86_64"))]
        {
            perms.contains(RegionPerms::READ) || perms.contains(RegionPerms::WRITE)
        }
    }

    /// Where the direct map has the user page at `page`, and the protection of its region.
    fn resolve(&mut self, page: u64) -> Option<(*const u8, RegionPerms)> {
        let (phys, perms, _) = self.backing(page)?;
        if !self.admits(perms) {
            return None;
        }
        Some((direct(phys)?, perms))
    }

    /// The frame of the resident user page at `page`, its protection, and the
    /// size of the page that maps it.
    fn backing(&mut self, page: u64) -> Option<(PhysAddr, RegionPerms, u64)> {
        if let Some(region) = self.regions.containing(page) {
            // A guard page reads as a fault (a guarded SHARED page still owns
            // its frame, so the backing alone cannot say).
            if self.regions.guard_pages.contains(page) {
                return None;
            }
            let phys = region.backing_at(((page - region.base.as_u64()) / PAGE) as usize);
            // A revoked device frame is not accessible (its device may be in
            // D3); like an absent page, it ends the read.
            if region.perms.contains(RegionPerms::SHARED)
                && device_revoke::try_is_revoked(phys).unwrap_or(true)
            {
                return None;
            }
            return (phys.raw() != 0).then_some((phys, region.perms, PAGE));
        }
        if self.huge.is_none() {
            self.huge = Some(self.space.huge_regions.try_lock()?);
        }
        let region = self
            .huge
            .as_ref()?
            .iter()
            .find(|region| page.wrapping_sub(region.base.as_u64()) < region.len)?;
        let offset = page - region.base.as_u64();
        let size = region.size.bytes();
        let frame = region.frames.get((offset / size) as usize)?;
        Some((
            PhysAddr::new(frame.phys() + offset % size),
            region.perms,
            size,
        ))
    }
}

/// `virt_to_phys` of an address in the direct map or in the kernel's image,
/// `None` for any other, such as one of vmalloc. For any context.
pub fn kernel_phys_addr(address: u64) -> Option<PhysAddr> {
    let base = crate::addr::direct_map_base();
    let in_map = address
        .checked_sub(base)
        .filter(|&phys| base != 0 && phys < crate::addr::direct_map_phys_end());
    #[cfg(target_arch = "x86_64")]
    let in_map = in_map.or_else(|| crate::x86_64::mmu::kernel_window_phys(address));
    in_map.map(PhysAddr::new)
}

/// The size of the page that maps a kernel address, 0 if none does
/// (`perf_get_page_size`), or if that cannot be told now. For any context.
pub fn kernel_page_size(address: u64) -> u64 {
    if address >> 63 == 0 {
        return 0;
    }
    let Some(root) = crate::bpf_text::kernel_root_for_mapping() else {
        return 0;
    };
    // Whoever frees a page table of the kernel has taken it out of the one above
    // with this lock held (`free_empty_pt`). An interrupt on every CPU does not
    // do in its place: arm64 has none, and a hypervisor may flush the TLB of a
    // CPU that it is not running. Those of the direct map and the image stay.
    let guard = crate::paging::pt_lock_for(root).try_lock();
    if guard.is_none() && kernel_phys_addr(address).is_none() {
        return 0;
    }
    // SAFETY: the kernel's own root, which stays, as do the tables below it, by
    // the lock or for good.
    let leaf = unsafe { crate::paging::leaf_flags_at(root, VirtAddr::new(address)) };
    leaf.map_or(0, |(_, size)| size)
}

/// The direct-map address of the frame at `phys`, unless there is no frame or
/// the direct map does not reach it.
fn direct(phys: PhysAddr) -> Option<*const u8> {
    let start = phys.raw();
    (start != 0 && start.checked_add(PAGE)? <= crate::addr::direct_map_phys_end())
        .then(|| phys.kernel_ptr())
}
