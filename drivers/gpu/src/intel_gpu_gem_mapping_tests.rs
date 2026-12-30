// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Processes that map Intel objects, with the demand paging of the VM and a stand-in
//! for the table of mapped files that the syscall layer has.

use super::*;
use crate::intel_gpu_gem::pages::{shrink_open, PageKind, SystemPages};
use crate::intel_gpu_gem::GemState;
use alloc::sync::Arc;
use alloc::vec::Vec;
use narf_filesystem::mmap_relocation;
use narf_kernel_test::{kernel_test_in, TestResult};
use narf_lib::sync::IrqSafeSpinLock;
use narf_memory::address_space::with_address_space_shared_mapping_transaction;
use narf_memory::{
    AddressSpace, AddressSpaceError, FileFaultError, MemoryType, PhysAddr, Region, RegionPerms,
    VirtAddr,
};

type FaultHook = fn(u64, u64) -> Result<u64, FileFaultError>;

/// A mapping of `file` from `offset`, at `[base, base + len)` of `space`.
struct Row {
    space: Arc<AddressSpace>,
    base: u64,
    len: u64,
    file: narf_lib::tcb_arena::TcbArc<dyn FileOps>,
    offset: u64,
}

static ROWS: IrqSafeSpinLock<Vec<Row>> = IrqSafeSpinLock::new(Vec::new());
static DISPLACED: IrqSafeSpinLock<Option<FaultHook>> = IrqSafeSpinLock::new(None);

/// `mapped_file::demand_frame` over [`ROWS`].
fn fault_row(space: u64, va: u64) -> Result<u64, FileFaultError> {
    let found = {
        let rows = ROWS.lock();
        let row = rows.iter().find(|row| {
            row.space.identity() == space && (row.base..row.base + row.len).contains(&va)
        });
        row.map(|row| (row.file.clone(), row.offset + (va - row.base)))
    };
    let Some((file, offset)) = found else {
        let displaced = *DISPLACED.lock();
        return displaced.map_or(Err(FileFaultError::NoOwner), |hook| hook(space, va));
    };
    narf_scheduler::block_on_spin(file.mmap_fault_async(offset)).map_err(|error| match error {
        FsError::OutOfMemory => FileFaultError::NoMemory(None),
        _ => FileFaultError::Bus,
    })
}

/// `mapped_file::unmap_object` over [`ROWS`].
fn unmap_rows(identity: usize) {
    let hit: Vec<_> = {
        let rows = ROWS.lock();
        rows.iter()
            .filter(|row| row.file.mmap_backing_identity() == identity)
            .map(|row| (row.space.clone(), row.base, row.len))
            .collect()
    };
    for (space, base, len) in hit {
        space.with_vma_transaction(|| {
            with_address_space_shared_mapping_transaction(space.identity(), || {
                // SAFETY: the VMA and shared-owner transactions of this space are
                // held, in order.
                let zapped = unsafe {
                    space.zap_mapping_range_locked_for_syscall_with_shared(
                        VirtAddr::new(base),
                        len,
                        true,
                    )
                };
                assert!(zapped.is_ok());
            });
        });
    }
}

/// The two in place of the syscall layer's, until it is dropped.
struct Hooks(Option<fn(usize)>);

impl Hooks {
    fn install() -> Self {
        let displaced = narf_memory::install_file_fault_hook(fault_row)
            .filter(|hook| !core::ptr::fn_addr_eq(*hook, fault_row as FaultHook));
        *DISPLACED.lock() = displaced;
        Self(mmap_relocation::replace_unmap(Some(unmap_rows)))
    }
}

impl Drop for Hooks {
    fn drop(&mut self) {
        mmap_relocation::replace_unmap(self.0.take());
        let displaced = *DISPLACED.lock();
        if let Some(displaced) = displaced {
            narf_memory::install_file_fault_hook(displaced);
        }
        let rows = core::mem::take(&mut *ROWS.lock());
        drop(rows);
    }
}

fn new_space() -> Option<Arc<AddressSpace>> {
    // SAFETY: paging is live; the fixture owns the root and never activates it.
    unsafe { AddressSpace::new_for_user() }.ok().map(Arc::new)
}

/// `mmap(2)` of `len` bytes of `object`, whose file offset is `offset`.
fn map(space: &Arc<AddressSpace>, base: u64, len: u64, offset: u64, object: MmapObject) {
    let perms = (RegionPerms::READ
        | RegionPerms::WRITE
        | RegionPerms::SHARED
        | RegionPerms::EXTERNAL_REFS
        | RegionPerms::FILE_DEMAND
        | RegionPerms::LOCK_EXEMPT)
        .with_memory_type(object.memory_type);
    let empty = alloc::vec![PhysAddr::new(0); (len / PAGE) as usize];
    space
        .map_region(Region {
            base: VirtAddr::new(base),
            len,
            perms,
            phys: empty.into(),
        })
        .unwrap();
    ROWS.lock().push(Row {
        space: space.clone(),
        base,
        len,
        file: object.file,
        offset,
    });
}

/// An access of the program to `va`.
fn touch(space: &AddressSpace, va: u64) -> Result<(), AddressSpaceError> {
    // SAFETY: the fixture's live root; the ordinary fault path.
    unsafe { space.demand_alloc_page(VirtAddr::new(va)) }
}

fn leaf(space: &AddressSpace, va: u64) -> Option<u64> {
    // SAFETY: a fixture-owned live root, not concurrently mutated.
    unsafe {
        #[cfg(target_arch = "x86_64")]
        {
            narf_memory::x86_64::paging::translate(space.root, VirtAddr::new(va)).map(PhysAddr::raw)
        }
        #[cfg(target_arch = "aarch64")]
        {
            narf_memory::aarch64::paging::translate(space.root, VirtAddr::new(va))
                .map(PhysAddr::raw)
        }
    }
}

const VA: u64 = 0x4110_0000_0000;
const OTHER: u64 = 0x4111_0000_0000;
const TWO: usize = 2 * PAGE as usize;

/// An i915 object gets its pages with the first access through a mapping, not with
/// the `mmap`. DONTNEED takes nothing by itself. Reclaim takes the pages out of
/// every process that maps them, and an access is SIGBUS from then on.
fn smoke_mapped_i915_object_is_purged_and_faults() -> TestResult {
    let (Some(one), Some(two)) = (new_space(), new_space()) else {
        return TestResult::Skip("address-space allocation");
    };
    let _hooks = Hooks::install();
    let gem = GemState::new();
    let handle = gem
        .create_unpopulated(2 * PAGE, None, |_, _| Ok(()))
        .unwrap();
    let object = gem.object(handle).unwrap();
    let start = object.mmap_start();
    let mapping = gem.mmap_object(start, TWO).unwrap();
    assert_eq!(mapping.memory_type, MemoryType::WriteBack);
    assert!(mapping.vm_flags.dont_expand && mapping.vm_flags.pfn_map);
    assert_eq!(mapping.file.stat().size, start + 2 * PAGE);
    assert!(!mapping.file.mmap_fault_policy().kill);
    map(&one, VA, 2 * PAGE, start, mapping);
    let second = gem.mmap_object(start + PAGE, PAGE as usize).unwrap();
    map(&two, OTHER, PAGE, start + PAGE, second);
    assert_eq!(object.pages().count(), 0, "mmap took the pages");

    assert_eq!(touch(&one, VA + PAGE), Ok(()));
    let pages: Vec<u64> = object.pages().collect();
    assert_eq!(pages.len(), 2);
    assert_eq!(leaf(&one, VA + PAGE), Some(pages[1]));
    assert_eq!(leaf(&one, VA), None);
    assert_eq!(touch(&two, OTHER), Ok(()));
    assert_eq!(leaf(&two, OTHER), Some(pages[1]));

    assert!(object.madvise_purgeable(true));
    drop(object);
    // vm_fault_cpu maps the pages that are still there.
    assert_eq!(touch(&one, VA), Ok(()));
    assert_eq!(leaf(&one, VA), Some(pages[0]));
    assert_eq!(gem.fixture_shrink_purgeable(), 2 * PAGE);
    assert_eq!((leaf(&one, VA), leaf(&one, VA + PAGE)), (None, None));
    assert_eq!(leaf(&two, OTHER), None);
    for (space, va) in [(&one, VA), (&one, VA + PAGE), (&two, OTHER)] {
        assert_eq!(touch(space, va), Err(AddressSpaceError::Bus));
    }
    let object = gem.object(handle).unwrap();
    assert!(object.is_purged() && !cpu_mapping::has_active_aliases(&object));
    assert!(!object.madvise_purgeable(false));
    // It can still be mapped, for nothing.
    let mapping = gem.mmap_object(start, TWO).unwrap();
    map(&two, VA, 2 * PAGE, start, mapping);
    assert_eq!(touch(&two, VA), Err(AddressSpaceError::Bus));
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/intel_gpu_gem",
    smoke_mapped_i915_object_is_purged_and_faults
);

/// A fault that has a page in hand when the object is purged keeps the pages from
/// being freed. The next pass of reclaim frees them.
fn smoke_purge_waits_for_a_fault_in_hand() -> TestResult {
    let _hooks = Hooks::install();
    let gem = GemState::new();
    let handle = gem.create(2 * PAGE, |_, _| Ok(())).unwrap();
    let object = gem.object(handle).unwrap();
    let mapping = gem.mmap_object(object.mmap_start(), TWO).unwrap();
    let phys = cpu_mapping::fault(&object, 0).unwrap();
    assert!(object.madvise_purgeable(true));
    let weak = TcbArc::downgrade(&object);
    drop(object);
    assert_eq!(gem.fixture_shrink_purgeable(), 0);
    assert!(weak.upgrade().unwrap().is_purged());
    assert_eq!(
        cpu_mapping::fault(&weak.upgrade().unwrap(), 1),
        Err(FsError::BadAddress)
    );
    assert!(mmap_relocation::release_alias(phys));
    assert_eq!(gem.fixture_shrink_purgeable(), 2 * PAGE);
    assert_eq!(gem.fixture_shrink_purgeable(), 0);
    drop(mapping);
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/intel_gpu_gem",
    smoke_purge_waits_for_a_fault_in_hand
);

/// An object of write-combining pages is purged as well, mapped or not, and its
/// pages go with the first pass.
fn smoke_write_combining_object_is_purged_while_mapped() -> TestResult {
    let Some(space) = new_space() else {
        return TestResult::Skip("address-space allocation");
    };
    let _hooks = Hooks::install();
    let gem = GemState::new();
    let make = || {
        let pages = SystemPages::take(2 * PAGE, PageKind::WriteCombined)?;
        gem.create_from(pages, None, None, |_, _| Ok(()))
    };
    let (mapped, unmapped) = match (make(), make()) {
        (Ok(one), Ok(two)) => (one, two),
        // aarch64 cannot retype RAM.
        _ => return TestResult::Skip("write-combining pages"),
    };
    let object = gem.object(mapped).unwrap();
    assert!(object.is_wc());
    let start = object.mmap_start();
    let mapping = gem.mmap_object(start, TWO).unwrap();
    assert_eq!(mapping.memory_type, MemoryType::WriteCombining);
    map(&space, VA, 2 * PAGE, start, mapping);
    assert_eq!(touch(&space, VA + PAGE), Ok(()));
    assert_eq!(leaf(&space, VA + PAGE), object.pages().nth(1));
    assert!(object.madvise_purgeable(true));
    assert!(gem.object(unmapped).unwrap().madvise_purgeable(true));
    // The caller has it still, and may look at the pages.
    assert_eq!(gem.fixture_shrink_purgeable(), 2 * PAGE);
    assert!(gem.object(unmapped).unwrap().is_purged() && !object.is_purged());
    drop(object);
    assert_eq!(gem.fixture_shrink_purgeable(), 2 * PAGE);
    assert_eq!(leaf(&space, VA + PAGE), None);
    assert_eq!(touch(&space, VA), Err(AddressSpaceError::Bus));
    let object = gem.object(mapped).unwrap();
    assert!(object.is_purged() && object.is_wc());
    assert_eq!(object.pages().count(), 0);
    assert_eq!(object.read(0, &mut [0; 4]), Err(FsError::BadAddress));
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/intel_gpu_gem",
    smoke_write_combining_object_is_purged_while_mapped
);

/// Handles of several opens, a dma-buf file and mappings are no use of the pages.
/// The mapping of the kernel is one. An object that only a mapping has left is still
/// found.
fn smoke_owners_do_not_keep_a_dontneed_object() -> TestResult {
    let _hooks = Hooks::install();
    let (gem, importer) = (GemState::new(), GemState::new());
    let handle = gem.create(2 * PAGE, |_, _| Ok(())).unwrap();
    let object = gem.object(handle).unwrap();
    let start = object.mmap_start();
    let imported = importer.import(&object).unwrap();
    let file = crate::drm_devfs_bridge::intel_dma_buf_file(0xfeea, object.clone());
    let mapping = file.mmap_object(0, TWO).unwrap().unwrap();
    assert_eq!(mapping.file.stat().size, 2 * PAGE);
    assert!(object.madvise_purgeable(true));
    let kernel = GemObject::backing(&object, 0, PAGE as usize).unwrap();
    drop(object);
    assert_eq!(shrink_open(&gem.handles, 1), 0);
    drop(kernel);
    importer.close(imported).unwrap();
    // Closed here too, and only the file and the mapping have it.
    gem.close(handle).unwrap();
    assert!(gem.mmap_object(start, TWO).is_err());
    assert_eq!(shrink_open(&importer.handles, 1), 1);
    assert_eq!(shrink_open(&gem.handles, usize::MAX), 1);
    let fault = narf_scheduler::block_on_spin(mapping.file.mmap_fault_async(0));
    assert_eq!(fault, Err(FsError::BadAddress));
    let again = file.mmap_object(0, TWO).unwrap();
    assert!(again.is_ok(), "an i915 object maps for nothing");
    drop((again, mapping, file));
    assert!(gem
        .handles
        .lock()
        .closed
        .get(0)
        .unwrap()
        .upgrade()
        .is_none());
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/intel_gpu_gem",
    smoke_owners_do_not_keep_a_dontneed_object
);

/// `xe_bo_cpu_fault`: an access to a page that is not mapped yet is SIGBUS as soon
/// as the object is DONTNEED, and works again after WILLNEED. What is mapped stays
/// until the object is purged.
fn smoke_xe_object_refuses_faults_while_dontneed() -> TestResult {
    let Some(space) = new_space() else {
        return TestResult::Skip("address-space allocation");
    };
    let _hooks = Hooks::install();
    let gem = GemState::new();
    let handle = gem.create(2 * PAGE, |_, _| Ok(())).unwrap();
    let object = gem.object(handle).unwrap();
    object.mark_xe();
    let start = object.mmap_start();
    map(
        &space,
        VA,
        2 * PAGE,
        start,
        gem.mmap_object(start, TWO).unwrap(),
    );
    assert_eq!(touch(&space, VA), Ok(()));
    assert!(object.madvise_purgeable(true));
    assert_eq!(touch(&space, VA + PAGE), Err(AddressSpaceError::Bus));
    assert!(leaf(&space, VA).is_some());
    assert_eq!(gem.mmap_object(start, TWO).err(), Some(FsError::Busy));
    assert!(object.madvise_purgeable(false));
    assert_eq!(touch(&space, VA + PAGE), Ok(()));
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/intel_gpu_gem",
    smoke_xe_object_refuses_faults_while_dontneed
);

/// A fault waits for an object that moves, and does not get in its way.
fn smoke_fault_waits_for_a_move() -> TestResult {
    let gem = GemState::new();
    let object = gem
        .object(gem.create(PAGE, |_, _| Ok(())).unwrap())
        .unwrap();
    let moving = object.begin_move();
    assert_eq!(cpu_mapping::fault(&object, 0), Err(FsError::WouldBlock));
    assert!(!cpu_mapping::has_active_aliases(&object));
    drop(moving);
    let phys = cpu_mapping::fault(&object, 0).unwrap();
    assert_eq!(object.pages().next(), Some(phys));
    assert!(cpu_mapping::has_active_aliases(&object) && !cpu_mapping::is_held(&object));
    assert!(mmap_relocation::release_alias(phys));
    assert!(!cpu_mapping::has_active_aliases(&object));
    assert_eq!(cpu_mapping::fault(&object, 1), Err(FsError::BadAddress));
    TestResult::Pass
}
kernel_test_in!("drivers/gpu/intel_gpu_gem", smoke_fault_waits_for_a_move);

/// `xe_ttm_bo_purge` of local memory that a process maps: the mapping loses the BAR
/// pages, then the memory is free.
fn smoke_mapped_vram_object_is_purged() -> TestResult {
    use crate::intel_gpu_vram::{Vram, VramLayout};
    let Some(space) = new_space() else {
        return TestResult::Skip("address-space allocation");
    };
    let frame = match narf_memory::frame::alloc_pages_on(0, 4) {
        Ok(frame) => frame,
        Err(_) => return TestResult::Skip("64 KiB fixture allocation"),
    };
    let bar = narf_bus::bar::MmioRegion {
        phys: frame.start_address(),
        virt: frame.start_address().kernel_mut_ptr::<u8>() as u64,
        len: 65536,
        kind: narf_bus::bar::BarKind::Mmio64 { prefetchable: true },
    };
    // SAFETY: private fixture RAM stands in for one exclusively owned BAR.
    let pool = unsafe {
        Vram::new(
            bar,
            VramLayout {
                tile_size: 65536,
                tile_offset: 0,
                usable: 65536,
            },
        )
    }
    .unwrap();
    let hooks = Hooks::install();
    let gem = GemState::new();
    let pending = gem.prepare_vram(65536, None, &pool).unwrap();
    let object = pending.object();
    let mut clear = GemObject::begin_cpu_vram_clear(&object).unwrap();
    // SAFETY: test-owned RAM is not hardware and outlives clear and every BO.
    let fence = unsafe { clear.clear_next() }.unwrap();
    drop(clear);
    gem.publish_vram(pending, &fence, |_, _| Ok(())).unwrap();
    let start = object.mmap_start();
    let mapping = gem.mmap_object(start, TWO).unwrap();
    assert_eq!(mapping.memory_type, MemoryType::WriteCombining);
    map(&space, VA, 2 * PAGE, start, mapping);
    assert_eq!(touch(&space, VA + PAGE), Ok(()));
    assert_eq!(leaf(&space, VA + PAGE), Some(bar.phys.raw() + PAGE));
    assert!(!object.is_evictable(false));
    assert!(matches!(object.purge_vram(false), Ok(None)), "it is needed");

    assert!(object.madvise_purgeable(true));
    assert!(object.is_evictable(false));
    let in_hand = cpu_mapping::fault(&object, 0).unwrap();
    assert_eq!(object.purge_vram(false).err(), Some(FsError::Busy));
    assert!(object.is_purged() && object.is_vram());
    assert_eq!(leaf(&space, VA + PAGE), None);
    assert!(mmap_relocation::release_alias(in_hand));
    let released = object.purge_vram(false).unwrap();
    assert!(released.is_some());
    drop(released);
    assert!(!object.is_vram());
    assert_eq!(pool.used(), 0);
    assert_eq!(touch(&space, VA + PAGE), Err(AddressSpaceError::Bus));

    drop(object);
    drop(hooks);
    drop(gem);
    drop(space);
    drop(pool);
    narf_memory::frame::free_pages(frame, 4);
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/intel_gpu_gem",
    smoke_mapped_vram_object_is_purged
);
