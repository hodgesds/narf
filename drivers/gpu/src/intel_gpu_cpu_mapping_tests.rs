// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

use super::*;
use narf_filesystem::DirOps;
use narf_kernel_test::{kernel_test_in, TestResult};
use narf_lib::sync::SharedRegistryLock;
use narf_memory::{AddressSpace, MemoryType, PhysAddr, Region, RegionPerms, VirtAddr};

fn create(gem: &GemState, pages: u64) -> (u32, narf_lib::tcb_arena::TcbArc<GemObject>) {
    let handle = gem.create(pages * PAGE, |_, _| Ok(())).unwrap();
    (handle, gem.object(handle).unwrap())
}
fn tracked(
    object: &narf_lib::tcb_arena::TcbArc<GemObject>,
) -> Option<narf_lib::tcb_arena::TcbArc<CpuBacking>> {
    live(object)
}
fn counts(object: &narf_lib::tcb_arena::TcbArc<GemObject>) -> Option<(usize, usize)> {
    tracked(object).map(|b| {
        (
            b.owners.load(Ordering::Acquire),
            b.pending.load(Ordering::Acquire),
        )
    })
}
fn aliases(phys: u64) -> usize {
    FRAMES.lock().get(&phys).map_or(0, |(_, count)| *count)
}
fn map(space: &AddressSpace, va: u64, frames: &[u64], memory_type: MemoryType) {
    let perms = (RegionPerms::READ
        | RegionPerms::WRITE
        | RegionPerms::SHARED
        | RegionPerms::EXTERNAL_REFS
        | RegionPerms::LOCK_EXEMPT)
        .with_memory_type(memory_type);
    space
        .map_region(Region {
            base: VirtAddr::new(va),
            len: frames.len() as u64 * PAGE,
            perms,
            phys: frames
                .iter()
                .copied()
                .map(PhysAddr::new)
                .collect::<Vec<_>>()
                .into(),
        })
        .unwrap();
    // SAFETY: the fixture owns this live root and never activates it.
    unsafe { space.materialize_range(VirtAddr::new(va), frames.len() as u64 * PAGE) }.unwrap();
}

/// The registry's lists for 16 MiB are far longer than what a spinlock's
/// holder may allocate for certain: every frame gets its row and gives it back.
fn smoke_intel_cpu_mapping_of_many_frames() -> TestResult {
    const PAGES: u64 = 4096;
    let gem = GemState::new();
    let (_, low) = create(&gem, 2);
    let (_, object) = create(&gem, PAGES);
    let beside = GemObject::backing(&low, 0, PAGE as usize).unwrap();
    let map = GemObject::backing(&object, 0, (PAGES * PAGE) as usize).unwrap();
    assert_eq!(map.frames.len(), PAGES as usize);
    {
        let rows = FRAMES.lock();
        assert!(map.frames.iter().all(|phys| rows.contains_key(phys)));
    }
    let again = GemObject::backing(&object, 0, PAGE as usize).unwrap();
    assert_eq!(counts(&object), Some((2, 2)));
    let frames = map.frames.clone();
    drop((map, again));
    assert!(tracked(&object).is_none());
    drop((map, again));
    assert!(tracked(&object).is_none());
    // The backing left the table when it retired, so that whoever looks through
    // the table finds none whose last reference would go there.
    let at = core::ptr::from_ref(&*object) as usize;
    assert!(BACKINGS.lock().iter().all(|(owner, _)| *owner != at));
    let rows = FRAMES.lock();
    assert!(frames.iter().all(|phys| !rows.contains_key(phys)));
    assert!(beside.frames.iter().all(|phys| rows.contains_key(phys)));
    drop(rows);
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/intel_gpu_cpu_mapping",
    smoke_intel_cpu_mapping_of_many_frames
);

fn smoke_intel_cpu_mapping_pending_publication_and_retired_generation() -> TestResult {
    let gem = GemState::new();
    let (handle, object) = create(&gem, 2);
    let map0 = gem
        .mmap_backing(gem.mmap_offset(handle).unwrap(), PAGE as usize)
        .unwrap();
    assert_eq!(counts(&object), Some((1, 1)));
    assert_eq!(map0.memory_type, MemoryType::WriteBack);
    let old = narf_lib::tcb_arena::TcbArc::downgrade(&tracked(&object).unwrap());
    // Failed/unpublished mmap returns its pending count and all rows.
    drop(map0);
    assert!(counts(&object).is_none());
    assert!(old.upgrade().is_none());
    let map1 = crate::intel_gpu_gem::GemObject::backing(&object, PAGE, PAGE as usize).unwrap();
    assert_eq!(counts(&object), Some((1, 1)));
    published(map1.lifetime.as_ref());
    published(map1.lifetime.as_ref());
    assert_eq!(counts(&object), Some((1, 0)));
    let all = object.cpu_frames(0, (2 * PAGE) as usize).unwrap();
    assert!(all.iter().all(|phys| FRAMES.lock().contains_key(phys)));
    assert_eq!(map1.frames, [all[1]]);
    drop(map1);
    assert!(counts(&object).is_none());
    assert!(all.iter().all(|phys| !FRAMES.lock().contains_key(phys)));
    assert!(crate::intel_gpu_gem::GemObject::backing(&object, 1, 4096).is_err());
    assert!(crate::intel_gpu_gem::GemObject::backing(&object, 0, 0).is_err());
    assert!(counts(&object).is_none());
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/intel_gpu_gem",
    smoke_intel_cpu_mapping_pending_publication_and_retired_generation
);

fn smoke_intel_cpu_mapping_actual_primary_render_and_prime_publication_hooks() -> TestResult {
    let index = crate::drm_registry::register_drm_card(Arc::new(
        crate::drm_devfs_bridge::IntelGpuCard::new(
            alloc::string::String::from("intel-alias-census"),
            0x8086,
            0x56a0,
            0,
            0,
        ),
    ));
    let primary = crate::drm_devfs_bridge::DriDir
        .lookup(&alloc::format!("card{index}"))
        .and_then(crate::drm_devfs_bridge::open_node)
        .unwrap();
    let render = crate::drm_devfs_bridge::DriDir
        .lookup(&alloc::format!("renderD{}", index + 128))
        .and_then(crate::drm_devfs_bridge::open_node)
        .unwrap();
    let gem = GemState::new();
    let (_, object) = create(&gem, 1);
    let prime = crate::drm_devfs_bridge::intel_dma_buf_file(index, object.clone());
    let a = crate::intel_gpu_gem::GemObject::backing(&object, 0, 4096).unwrap();
    let b = crate::intel_gpu_gem::GemObject::backing(&object, 0, 4096).unwrap();
    let c = prime.mmap_backing(0, 4096).unwrap();
    assert_eq!(counts(&object), Some((3, 3)));
    primary.mmap_published(a.lifetime.as_ref());
    render.mmap_published(b.lifetime.as_ref());
    prime.mmap_published(c.lifetime.as_ref());
    assert_eq!(counts(&object), Some((3, 0)));
    // Vendor forwarding must ignore a foreign token rather than consume a
    // pending Intel count. Repeated publication also stays idempotent.
    let foreign: Arc<dyn narf_filesystem::MmapLifetime> = Arc::new(17u64);
    primary.mmap_published(Some(&foreign));
    render.mmap_published(a.lifetime.as_ref());
    assert_eq!(counts(&object), Some((3, 0)));
    drop((a, b, c));
    assert!(counts(&object).is_none());
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/intel_gpu_gem",
    smoke_intel_cpu_mapping_actual_primary_render_and_prime_publication_hooks
);

fn smoke_intel_cpu_mapping_real_fork_metadata_outlives_tokens_handles_and_prime() -> TestResult {
    // SAFETY: paging is live; the fixture exclusively owns never-activated roots.
    let parent = match unsafe { AddressSpace::new_for_user() } {
        Ok(space) => space,
        Err(_) => return TestResult::Skip("address-space allocation"),
    };
    let gem = GemState::new();
    let (handle, object) = create(&gem, 2);
    let prime = crate::drm_devfs_bridge::intel_dma_buf_file(0xfee9, object.clone());
    let whole = gem
        .mmap_backing(gem.mmap_offset(handle).unwrap(), (2 * PAGE) as usize)
        .unwrap();
    let partial = prime.mmap_backing(PAGE, PAGE as usize).unwrap();
    let frames = whole.frames.clone();
    const WHOLE: u64 = 0x4100_0000_0000;
    const PARTIAL: u64 = 0x4101_0000_0000;
    map(&parent, WHOLE, &whole.frames, whole.memory_type);
    map(&parent, PARTIAL, &partial.frames, partial.memory_type);
    assert_eq!((aliases(frames[0]), aliases(frames[1])), (1, 2));
    prime.mmap_published(whole.lifetime.as_ref());
    prime.mmap_published(partial.lifetime.as_ref());
    assert_eq!(counts(&object), Some((2, 0)));
    parent
        .mprotect_range(VirtAddr::new(WHOLE + PAGE), PAGE, RegionPerms(0))
        .unwrap();
    assert_eq!((aliases(frames[0]), aliases(frames[1])), (1, 2));
    // The actual fork path retains EXTERNAL_REFS before the child has any
    // scheduler-visible process/file owner. PROT_NONE metadata counts too.
    // SAFETY: the fixture exclusively owns this never-activated parent root.
    let child = unsafe { parent.clone_for_fork() }.unwrap();
    assert_eq!((aliases(frames[0]), aliases(frames[1])), (2, 4));
    let weak = narf_lib::tcb_arena::TcbArc::downgrade(&object);
    gem.close(handle).unwrap();
    drop(prime);
    drop(whole);
    drop(partial);
    assert_eq!(counts(&object), Some((0, 0)));
    drop(object);
    drop(parent);
    assert!(
        weak.upgrade().is_some(),
        "child metadata must retain the BO"
    );
    assert_eq!((aliases(frames[0]), aliases(frames[1])), (1, 2));
    // Partial unmap/drop is the actual metadata-release path, not a counter
    // seam. Remaining lazy/PROT_NONE child aliases keep the BO until teardown.
    child.unmap_region(VirtAddr::new(PARTIAL)).unwrap();
    assert!(weak.upgrade().is_some());
    assert_eq!((aliases(frames[0]), aliases(frames[1])), (1, 1));
    drop(child);
    assert!(weak.upgrade().is_none());
    assert!(frames.iter().all(|phys| !FRAMES.lock().contains_key(phys)));
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/intel_gpu_gem",
    smoke_intel_cpu_mapping_real_fork_metadata_outlives_tokens_handles_and_prime
);

fn smoke_intel_cpu_mapping_cpu_bar_census_retains_local_allocation() -> TestResult {
    use crate::intel_gpu_vram::{Vram, VramLayout};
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
    // SAFETY: private fixture RAM stands in for one exclusively owned BMG BAR.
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
    let gem = GemState::new();
    let pending = gem.prepare_vram(65536, None, &pool).unwrap();
    let object = pending.object();
    assert!(
        crate::intel_gpu_gem::GemObject::backing(&object, 0, 4096).is_err(),
        "private initialization stays private"
    );
    assert!(counts(&object).is_none());
    let mut clear = crate::intel_gpu_gem::GemObject::begin_cpu_vram_clear(&object).unwrap();
    // SAFETY: test-owned RAM is not hardware and outlives clear and every BO.
    let fence = unsafe { clear.clear_next() }.unwrap();
    drop(clear);
    let handle = gem.publish_vram(pending, &fence, |_, _| Ok(())).unwrap();
    let mapping = crate::intel_gpu_gem::GemObject::backing(&object, 0, 4096).unwrap();
    assert_eq!(mapping.memory_type, MemoryType::WriteCombining);
    assert_eq!(mapping.frames, [bar.phys.raw()]);
    assert_ne!(mapping.frames[0], object.pages().next().unwrap());
    assert!(narf_filesystem::mmap_relocation::retain_alias(
        mapping.frames[0]
    ));
    published(mapping.lifetime.as_ref());
    let weak = narf_lib::tcb_arena::TcbArc::downgrade(&object);
    gem.close(handle).unwrap();
    drop(mapping);
    drop(object);
    assert_eq!(pool.used(), 65536);
    assert!(weak.upgrade().is_some());
    assert!(narf_filesystem::mmap_relocation::release_alias(
        bar.phys.raw()
    ));
    assert_eq!(pool.used(), 0);
    assert!(weak.upgrade().is_none());
    drop(pool);
    narf_memory::frame::free_pages(frame, 4);
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/intel_gpu_gem",
    smoke_intel_cpu_mapping_cpu_bar_census_retains_local_allocation
);

/// A fence that signals when it is told to.
#[derive(Debug)]
struct Told(AtomicBool);
impl narf_filesystem::DrmFence for Told {
    fn is_signalled(&self) -> bool {
        self.0.load(Ordering::Acquire)
    }
    fn wait(&self, _: u64) -> bool {
        self.is_signalled()
    }
}

/// The kernel's mapping of a dma-buf writes the object in the LMEM BAR and in
/// system memory, waits for no fence, stays inside the object and holds it as
/// a process's mapping does.
fn smoke_intel_dma_buf_kernel_mapping_writes_bar_and_system() -> TestResult {
    use crate::intel_gpu_vram::{Vram, VramLayout};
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
    let gem = GemState::new();
    let pending = gem.prepare_vram(65536, None, &pool).unwrap();
    let local = pending.object();
    let mut clear = crate::intel_gpu_gem::GemObject::begin_cpu_vram_clear(&local).unwrap();
    // SAFETY: test-owned RAM is not hardware and outlives clear and every BO.
    let fence = unsafe { clear.clear_next() }.unwrap();
    drop(clear);
    gem.publish_vram(pending, &fence, |_, _| Ok(())).unwrap();
    let (_, system) = create(&gem, 2);

    for object in [local, system] {
        let prime = crate::drm_devfs_bridge::intel_dma_buf_file(u32::MAX, object.clone());
        let map = narf_scheduler::block_on_spin(prime.dma_buf_vmap().unwrap()).unwrap();
        drop(prime);
        let reader = Arc::new(Told(AtomicBool::new(false)));
        let resv = &object.dma_buf.resv;
        resv.add_fence(reader.clone(), DmaResvUsage::Read);
        assert_eq!(object.write(0, &[1]), Err(FsError::WouldBlock));
        map.write(PAGE - 2, &[1, 2, 3, 4]).unwrap();
        assert!(map.write(object.size() - 1, &[5, 6]).is_err());
        let mut bytes = [0; 6];
        object.read(PAGE - 3, &mut bytes).unwrap();
        assert_eq!(bytes, [0, 1, 2, 3, 4, 0]);
        assert_eq!(counts(&object), Some((1, 0)));
        drop(map);
        assert!(!has_active_aliases(&object));
        reader.0.store(true, Ordering::Release);
    }
    drop(gem);
    assert_eq!(pool.used(), 0);
    drop(pool);
    narf_memory::frame::free_pages(frame, 4);
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/intel_gpu_gem",
    smoke_intel_dma_buf_kernel_mapping_writes_bar_and_system
);

/// The VM owner substituted for the window-revocation smoke: exactly the
/// address spaces the test names.
static REVOCATION_SPACES: SharedRegistryLock<Vec<Arc<AddressSpace>>> =
    SharedRegistryLock::new(Vec::new());

fn revoke_named_spaces(
    start: u64,
    len: u64,
    census: narf_filesystem::mmap_relocation::DeviceAliasCensus,
    refault: Arc<dyn narf_filesystem::mmap_relocation::DeviceFrameRefault>,
) -> Result<narf_filesystem::mmap_relocation::DeviceFrameRevocation, FsError> {
    let spaces = REVOCATION_SPACES.lock().clone();
    // SAFETY: the fixture owns the fake aperture for the handle's lifetime
    // and every named root is a live, never-activated fixture root.
    unsafe {
        narf_memory::address_space::revoke_device_frames(
            &spaces,
            PhysAddr::new(start),
            len,
            census,
            refault,
        )
    }
    .map_err(|_| FsError::Busy)
}

struct NoRefault;
impl narf_filesystem::mmap_relocation::DeviceFrameRefault for NoRefault {
    fn refault(&self, _: PhysAddr) -> narf_filesystem::mmap_relocation::DeviceRefaultFuture {
        alloc::boxed::Box::pin(async {
            Err(narf_filesystem::mmap_relocation::DeviceRefaultError::Bus)
        })
    }
}

fn leaf(space: &AddressSpace, va: u64) -> Option<PhysAddr> {
    // SAFETY: a fixture-owned live root, not concurrently mutated.
    unsafe {
        #[cfg(target_arch = "x86_64")]
        {
            narf_memory::x86_64::paging::translate(space.root, VirtAddr::new(va))
        }
        #[cfg(target_arch = "aarch64")]
        {
            narf_memory::aarch64::paging::translate(space.root, VirtAddr::new(va))
        }
    }
}

/// Runtime suspend with VRAM mapped (xe_pm_runtime_suspend): closing the
/// pool refuses kernel BAR copies and is itself refused while one is in
/// flight; the window revocation is refused while an alias outside the
/// snapshot exists, then removes every user leaf of the BAR window, keeps
/// the alias census, and leaves a mapping made meanwhile unmapped. Ending it
/// lets the fault map the same BAR frame and reopens kernel access.
fn smoke_intel_vram_runtime_suspend_revokes_bar_mappings_and_gates_copies() -> TestResult {
    use crate::intel_gpu_vram::{Vram, VramLayout};
    let frame = match narf_memory::frame::alloc_pages_on(0, 4) {
        Ok(frame) => frame,
        Err(_) => return TestResult::Skip("64 KiB fixture allocation"),
    };
    // SAFETY: paging is live; the fixture exclusively owns never-activated roots.
    let spaces = match unsafe {
        (
            AddressSpace::new_for_user(),
            AddressSpace::new_for_user(),
            AddressSpace::new_for_user(),
        )
    } {
        (Ok(a), Ok(b), Ok(c)) => [Arc::new(a), Arc::new(b), Arc::new(c)],
        _ => {
            narf_memory::frame::free_pages(frame, 4);
            return TestResult::Skip("address-space allocation");
        }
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
    assert_eq!(pool.cpu_window(), (bar.phys.raw(), 65536));
    let gem = GemState::new();
    let pending = gem.prepare_vram(65536, None, &pool).unwrap();
    let object = pending.object();
    let mut clear = crate::intel_gpu_gem::GemObject::begin_cpu_vram_clear(&object).unwrap();
    // SAFETY: test-owned RAM is not hardware and outlives clear and every BO.
    let fence = unsafe { clear.clear_next() }.unwrap();
    drop(clear);
    let handle = gem.publish_vram(pending, &fence, |_, _| Ok(())).unwrap();
    let mapping = crate::intel_gpu_gem::GemObject::backing(&object, 0, 4096).unwrap();
    let phys = mapping.frames[0];
    const VA: u64 = 0x4102_0000_0000;
    map(&spaces[0], VA, &mapping.frames, mapping.memory_type);
    map(&spaces[1], VA, &mapping.frames, mapping.memory_type);
    published(mapping.lifetime.as_ref());
    assert_eq!(aliases(phys), 2);
    assert_eq!(leaf(&spaces[0], VA), Some(PhysAddr::new(phys)));

    // Kernel BAR copies run while the pool is open; one in flight refuses
    // the close; a closed pool refuses copies without touching the BAR.
    object.write(0, &[0x5a]).unwrap();
    let in_flight = pool.cpu_access().unwrap();
    assert!(!pool.close_cpu_access());
    drop(in_flight);
    assert!(pool.close_cpu_access());
    let mut byte = [0u8];
    assert_eq!(object.read(0, &mut byte), Err(FsError::Busy));
    assert_eq!(object.write(0, &[0xa5]), Err(FsError::Busy));
    assert!(pool.cpu_access().is_none());

    let previous = narf_filesystem::mmap_relocation::replace_revocation(Some(revoke_named_spaces));
    let (start, len) = pool.cpu_window();
    // spaces[1] is outside the snapshot: refused, every leaf intact.
    *REVOCATION_SPACES.lock() = alloc::vec![spaces[0].clone()];
    assert_eq!(
        revoke_window(start, len, Arc::new(NoRefault)).err(),
        Some(FsError::Busy)
    );
    assert_eq!(leaf(&spaces[0], VA), Some(PhysAddr::new(phys)));
    assert_eq!(leaf(&spaces[1], VA), Some(PhysAddr::new(phys)));
    *REVOCATION_SPACES.lock() = alloc::vec![spaces[0].clone(), spaces[1].clone()];
    let revocation = revoke_window(start, len, Arc::new(NoRefault)).unwrap();
    narf_filesystem::mmap_relocation::replace_revocation(previous);
    assert_eq!(leaf(&spaces[0], VA), None);
    assert_eq!(leaf(&spaces[1], VA), None);
    assert_eq!(aliases(phys), 2);
    assert!(narf_memory::address_space::is_device_frame_revoked(
        PhysAddr::new(phys)
    ));
    // A mapping made while suspended stays unmapped until a fault.
    map(&spaces[2], VA, &mapping.frames, mapping.memory_type);
    assert_eq!(aliases(phys), 3);
    assert_eq!(leaf(&spaces[2], VA), None);

    // Resume: end the revocation, reopen kernel access; a fault maps the
    // same BAR frame and copies see the bytes written before suspend.
    drop(revocation);
    pool.open_cpu_access();
    // SAFETY: the fixture's live root; the ordinary demand-fault path.
    unsafe { spaces[2].demand_alloc_page(VirtAddr::new(VA)) }.unwrap();
    assert_eq!(leaf(&spaces[2], VA), Some(PhysAddr::new(phys)));
    object.read(0, &mut byte).unwrap();
    assert_eq!(byte, [0x5a]);

    REVOCATION_SPACES.lock().clear();
    drop(spaces);
    gem.close(handle).unwrap();
    drop(mapping);
    let weak = narf_lib::tcb_arena::TcbArc::downgrade(&object);
    drop(object);
    assert!(weak.upgrade().is_none());
    assert_eq!(pool.used(), 0);
    drop(pool);
    narf_memory::frame::free_pages(frame, 4);
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/intel_gpu_gem",
    smoke_intel_vram_runtime_suspend_revokes_bar_mappings_and_gates_copies
);

#[cfg(feature = "amdgpu")]
fn smoke_intel_and_amd_cpu_alias_providers_coexist_without_cross_release() -> TestResult {
    let amd = crate::amdgpu_gem::GemState::for_card(0xfee9);
    let gate = crate::amdgpu_gem::try_placement(0xfee9).unwrap();
    let (handle, _) = amd.create_kernel_system(PAGE, &gate).unwrap();
    drop(gate);
    let a = amd
        .mmap_backing(crate::amdgpu_gem::mmap_offset(handle), PAGE as usize)
        .unwrap();
    let intel = GemState::new();
    let (_, object) = create(&intel, 1);
    let b = crate::intel_gpu_gem::GemObject::backing(&object, 0, PAGE as usize).unwrap();
    assert_ne!(a.frames[0], b.frames[0]);
    assert!(narf_filesystem::mmap_relocation::retain_alias(a.frames[0]));
    assert!(narf_filesystem::mmap_relocation::retain_alias(b.frames[0]));
    assert_eq!(aliases(a.frames[0]), 0);
    assert_eq!(aliases(b.frames[0]), 1);
    assert!(narf_filesystem::mmap_relocation::release_alias(a.frames[0]));
    assert_eq!(aliases(b.frames[0]), 1);
    assert!(narf_filesystem::mmap_relocation::release_alias(b.frames[0]));
    assert_eq!(aliases(b.frames[0]), 0);
    drop(a);
    drop(b);
    assert!(counts(&object).is_none());
    TestResult::Pass
}
#[cfg(feature = "amdgpu")]
kernel_test_in!(
    "drivers/gpu/intel_gpu_gem",
    smoke_intel_and_amd_cpu_alias_providers_coexist_without_cross_release
);
