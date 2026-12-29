// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md#linux-kernel-credits.
// Modified 2026-12-26: requester-scoped DMA and CPU/device address separation.

//! Revocable CPU mappings. Physical alias counts also retain backing during
//! fork's interval between copying VMA metadata and publishing file owners.
//!
//! One live `CpuBacking` exists per GEM object with CPU mappings. Its
//! placement lease pins the current generation; `FRAMES` rows, keyed by every
//! frame of that generation, count external metadata aliases (address-space
//! slots, including fork children not yet scheduler-visible) and hold the
//! backing alive. Once no `CpuMap` owner and no alias remains, `retire` drops
//! the rows and lease and marks the backing retired; a retired backing is
//! never reused, so a stale `Weak` upgrade cannot resurrect old frames.
//!
//! This registry is a permanent device-alias provider. The filesystem also
//! dispatches other providers, whose owned physical frames must be disjoint.
//!
//! Lock order: object placement -> backing frames -> `FRAMES`; `BACKINGS` and a
//! backing's own placement slot are leaf locks.
use super::*;
use crate::tcb_map::make_room;
use core::sync::atomic::{AtomicBool, AtomicUsize};
use narf_lib::sync::IrqSafeSpinLock;
use narf_lib::tcb_arena::TcbArc;

#[derive(Debug)]
struct CpuBacking {
    /// Keeps the object, whose address is the key in [`BACKINGS`], alive.
    _object: narf_lib::tcb_arena::TcbArc<GemObject>,
    placement: IrqSafeSpinLock<Option<narf_lib::tcb_arena::TcbArc<GemPlacement>>>,
    frames: IrqSafeSpinLock<narf_lib::tcb_arena::TcbVec<u64>>,
    owners: AtomicUsize,
    pending: AtomicUsize,
    moving: AtomicBool,
    /// Set under `FRAMES` once the rows are gone; terminal.
    retired: AtomicBool,
}
#[derive(Debug)]
struct CpuMap {
    backing: narf_lib::tcb_arena::TcbArc<CpuBacking>,
    published: AtomicBool,
}
type FrameOwners =
    crate::tcb_map::TcbSortedMap<u64, (narf_lib::tcb_arena::TcbArc<CpuBacking>, usize)>;
static FRAMES: IrqSafeSpinLock<FrameOwners> =
    IrqSafeSpinLock::new(crate::tcb_map::TcbSortedMap::new());
/// A backing under the address of its object, which it keeps alive.
type BackingRow = (usize, narf_lib::tcb_arena::TcbWeak<CpuBacking>);
/// The backings that did not retire. A retired one is still in here until the
/// one that retires it, and holds it, has taken it out: a reference that a look
/// under this lock drops is never the last, which would free its object there.
static BACKINGS: IrqSafeSpinLock<narf_lib::tcb_arena::TcbVec<BackingRow>> =
    IrqSafeSpinLock::new(narf_lib::tcb_arena::TcbVec::new());

/// The backing of `object` that mappings share now.
fn live(object: &GemObject) -> Option<narf_lib::tcb_arena::TcbArc<CpuBacking>> {
    live_in(&BACKINGS.lock(), object)
}

/// [`live`] with the lock held. The caller drops it without the lock.
fn live_in(
    index: &[BackingRow],
    object: &GemObject,
) -> Option<narf_lib::tcb_arena::TcbArc<CpuBacking>> {
    let object = core::ptr::from_ref(object) as usize;
    index
        .iter()
        .filter(|(owner, _)| *owner == object)
        .filter_map(|(_, weak)| weak.upgrade())
        .find(|backing| !backing.retired.load(Ordering::Acquire))
}

/// [`live`], or else `fresh`, which is it from now on. `None` when another
/// mapping took the room that was made for this one.
fn live_or(
    object: &GemObject,
    fresh: &narf_lib::tcb_arena::TcbArc<CpuBacking>,
) -> Option<narf_lib::tcb_arena::TcbArc<CpuBacking>> {
    let mut index = BACKINGS.lock();
    index.retain(|(_, weak)| weak.strong_count() != 0);
    if let Some(backing) = live_in(&index, object) {
        return Some(backing);
    }
    index.try_reserve(1).ok()?;
    index.push((
        core::ptr::from_ref(object) as usize,
        narf_lib::tcb_arena::TcbArc::downgrade(fresh),
    ));
    Some(fresh.clone())
}

/// Take out a backing that retired.
fn forget(backing: &narf_lib::tcb_arena::TcbArc<CpuBacking>) {
    let retired = narf_lib::tcb_arena::TcbArc::as_ptr(backing);
    BACKINGS
        .lock()
        .retain(|(_, weak)| !core::ptr::eq(weak.as_ptr(), retired));
}

/// Retire a backing with no mapping owner and no metadata alias. `moving`,
/// `owners` and `retired` are all decided under `FRAMES`, which `relocate` and
/// `backing` also take before relying on them.
fn retire(backing: &narf_lib::tcb_arena::TcbArc<CpuBacking>) {
    if backing.moving.load(Ordering::Acquire) || backing.owners.load(Ordering::Acquire) != 0 {
        return;
    }
    {
        let keys = backing.frames.lock();
        let mut frames = FRAMES.lock();
        if backing.retired.load(Ordering::Acquire)
            || backing.moving.load(Ordering::Acquire)
            || backing.owners.load(Ordering::Acquire) != 0
            || keys.iter().any(|p| {
                frames.get(p).is_some_and(|(owner, n)| {
                    narf_lib::tcb_arena::TcbArc::ptr_eq(owner, backing) && *n != 0
                })
            })
        {
            return;
        }
        // The caller holds `backing`, so no row's Arc is its last.
        frames.retain(|_, (owner, _)| !narf_lib::tcb_arena::TcbArc::ptr_eq(owner, backing));
        backing.retired.store(true, Ordering::Release);
    }
    forget(backing);
    // The lease may be the last one: release it with the locks dropped.
    let lease = backing.placement.lock().take();
    drop(lease);
}
impl Drop for CpuMap {
    fn drop(&mut self) {
        if !self.published.load(Ordering::Acquire) {
            self.backing.pending.fetch_sub(1, Ordering::AcqRel);
        }
        self.backing.owners.fetch_sub(1, Ordering::AcqRel);
        retire(&self.backing);
    }
}

/// Called by the external shared-frame owner hook, including fork metadata.
pub fn retain_cpu_frame(phys: u64) -> bool {
    let mut frames = FRAMES.lock();
    let Some((_, count)) = frames.get_mut(&phys) else {
        return false;
    };
    *count = count
        .checked_add(1)
        .expect("CPU device alias count overflow");
    true
}
/// Balance an external metadata alias after its leaf has been retired.
pub fn release_cpu_frame(phys: u64) -> bool {
    let backing = {
        let mut frames = FRAMES.lock();
        let Some((backing, count)) = frames.get_mut(&phys) else {
            return false;
        };
        assert!(*count != 0, "unbalanced CPU device alias release");
        *count -= 1;
        backing.clone()
    };
    // munmap, exec and exit come here under the caller's rights. This may be
    // the last hold on the buffer, whose parts are the graphics domain's.
    let _graphics = crate::domain::enter();
    retire(&backing);
    drop(backing);
    true
}
fn alias_count(phys: u64) -> usize {
    FRAMES.lock().get(&phys).map_or(0, |(_, count)| *count)
}

/// The pending clear or move of a card's buffer: its KERNEL fences. The
/// bytes under them are not the buffer's yet, so nothing may read them.
fn unsettled(object: &GemObject) -> Vec<TcbArc<dyn narf_filesystem::DrmFence>> {
    if object.card.is_none() {
        // No card's engine works on a software object.
        return Vec::new();
    }
    object
        .dma_buf
        .resv
        .fences(narf_filesystem::dma_buf::DmaResvUsage::Kernel)
}

/// What a CPU mapping of `object` waits for before it takes [`backing`]:
/// the clear or move its engine still runs (ttm_bo_vm_fault_idle). `None`
/// when there is none.
pub(crate) fn prepare(object: &GemObject) -> Option<narf_filesystem::FsFuture<'static, ()>> {
    let card = object.card?;
    let fences = unsettled(object);
    if fences.is_empty() {
        return None;
    }
    Some(alloc::boxed::Box::pin(crate::amdgpu_cs::wait_kernel(
        card,
        fences,
        narf_time::monotonic_ns(),
        false,
    )))
}

/// Count a new CPU mapping of `object`, whose generation `placement` has the
/// frames `whole`: on its live backing, or else on `fresh`. `None` when the
/// buffer moved, its backing retired or another mapping took the room made for
/// this one; the caller starts again.
fn register(
    object: &narf_lib::tcb_arena::TcbArc<GemObject>,
    placement: &narf_lib::tcb_arena::TcbArc<GemPlacement>,
    whole: &[u64],
    fresh: &narf_lib::tcb_arena::TcbArc<CpuBacking>,
) -> Result<Option<narf_lib::tcb_arena::TcbArc<CpuBacking>>, FsError> {
    // The placement lock excludes relocation commits, so this generation and
    // its frame snapshots stay current until the owner is registered.
    let current = object.placement.lock();
    if !narf_lib::tcb_arena::TcbArc::ptr_eq(&current, placement) {
        return Ok(None);
    }
    if !placement.system {
        // Nothing of a lost card, nor of a buffer whose clear never ran, is
        // the caller's to see.
        if let Some(card) = object.card {
            ensure_placement_live(card)?;
        }
    }
    if !unsettled(object).is_empty() {
        return Err(FsError::Busy);
    }
    // After the fences: a clear given up signals as a finished one does.
    if object.clear_abandoned() {
        return Err(FsError::NoDevice);
    }
    let Some(backing) = live_or(object, fresh) else {
        return Ok(None);
    };
    let keys = backing.frames.lock();
    let mut registry = FRAMES.lock();
    if backing.retired.load(Ordering::Acquire) {
        // Retired after the lookup; the next pass uses a fresh one.
        return Ok(None);
    }
    let leased = backing
        .placement
        .lock()
        .as_ref()
        .is_some_and(|lease| narf_lib::tcb_arena::TcbArc::ptr_eq(lease, placement));
    if backing.moving.load(Ordering::Acquire) || !leased || keys.as_slice() != whole {
        return Err(FsError::Busy);
    }
    // All of a backing's rows come and go together.
    let mut missing = false;
    for key in whole {
        match registry.get(key) {
            None => missing = true,
            Some((owner, _)) if narf_lib::tcb_arena::TcbArc::ptr_eq(owner, &backing) => {}
            Some(_) => return Err(FsError::Busy),
        }
    }
    if missing {
        let rows = whole.iter().map(|&key| (key, (backing.clone(), 0)));
        if registry.insert_run(rows).is_err() {
            return Ok(None);
        }
    }
    // The mapping exposes this generation's frames: an address lease.
    object.leases.fetch_add(1, Ordering::AcqRel);
    backing.owners.fetch_add(1, Ordering::AcqRel);
    backing.pending.fetch_add(1, Ordering::AcqRel);
    drop(registry);
    drop(keys);
    Ok(Some(backing))
}

/// The CPU mapping of `len` bytes of `object` at `offset`. `Busy` while the
/// buffer's clear or move is pending ([`prepare`] waits for it); `NoDevice`
/// for VRAM of a lost card and for a buffer whose clear was given up.
pub(crate) fn backing(
    object: narf_lib::tcb_arena::TcbArc<GemObject>,
    offset: u64,
    len: usize,
) -> Result<narf_filesystem::MmapBacking, FsError> {
    if object.flags & u64::from(uapi::AMDGPU_GEM_CREATE_NO_CPU_ACCESS) != 0 {
        return Err(FsError::OperationNotPermitted);
    }
    narf_filesystem::mmap_relocation::install_alias_hooks(retain_cpu_frame, release_cpu_frame);
    let (frames, backing) = loop {
        // Lists as long as the buffer: built before any lock is taken, from
        // a generation that `register` finds current or refuses.
        let placement = object.placement();
        let whole = placement.frames(0, object.byte_len as usize)?;
        let frames = placement.frames(offset, len)?;
        let mut keys = narf_lib::tcb_arena::TcbVec::new();
        keys.try_reserve_exact(whole.len())
            .map_err(|()| FsError::OutOfMemory)?;
        keys.extend_from_slice(&whole);
        let fresh = narf_lib::tcb_arena::TcbArc::new(CpuBacking {
            _object: object.clone(),
            placement: IrqSafeSpinLock::new(Some(placement.clone())),
            frames: IrqSafeSpinLock::new(keys),
            owners: AtomicUsize::new(0),
            pending: AtomicUsize::new(0),
            moving: AtomicBool::new(false),
            retired: AtomicBool::new(false),
        });
        make_room(&FRAMES, whole.len()).map_err(|()| FsError::OutOfMemory)?;
        make_room(&BACKINGS, 1).map_err(|()| FsError::OutOfMemory)?;
        if let Some(backing) = register(&object, &placement, &whole, &fresh)? {
            break (frames, backing);
        }
    };
    Ok(narf_filesystem::MmapBacking {
        frames,
        lifetime: Some(Arc::new(CpuMap {
            backing,
            published: AtomicBool::new(false),
        })),
        // Linux TTM's WC request persists across relocation: VRAM BAR leaves use
        // WC, while memory/ keeps each System RAM leaf write-back to match
        // its direct-map alias. A later promotion recomputes WC again.
        memory_type: narf_memory::MemoryType::WriteCombining,
    })
}

pub(crate) fn published(lifetime: Option<&Arc<dyn narf_filesystem::MmapLifetime>>) {
    let Some(lifetime) = lifetime else {
        return;
    };
    let any: &dyn core::any::Any = lifetime.as_ref();
    if let Some(map) = any.downcast_ref::<CpuMap>() {
        if !map.published.swap(true, Ordering::AcqRel) {
            map.backing.pending.fetch_sub(1, Ordering::AcqRel);
        }
    }
}

/// The kernel's mapping of a dma-buf ([`vmap`]).
struct KernelMap {
    object: narf_lib::tcb_arena::TcbArc<GemObject>,
    /// Counts as a process's mapping of the buffer, so that it moves only as
    /// a mapped one does.
    _mapping: Option<Arc<dyn narf_filesystem::MmapLifetime>>,
}

impl narf_filesystem::dma_buf::DmaBufVmap for KernelMap {
    fn write(&self, offset: u64, data: &[u8]) -> Result<(), FsError> {
        // The placement lock excludes a move's commit, and the count tells a
        // copy made before it that it is out of date.
        let placement = self.object.placement.lock();
        self.object.leases.fetch_add(1, Ordering::AcqRel);
        placement
            .write_bytes(offset, data)
            .ok_or(FsError::InvalidData)
    }
}

/// `amdgpu_dma_buf_vmap`: the kernel's mapping of `object`, after the clear or
/// move that is still pending.
pub(crate) async fn vmap(
    object: narf_lib::tcb_arena::TcbArc<GemObject>,
) -> Result<Arc<dyn narf_filesystem::dma_buf::DmaBufVmap>, FsError> {
    if let Some(settled) = prepare(&object) {
        settled.await?;
    }
    let mapping = backing(object.clone(), 0, object.byte_len as usize)?.lifetime;
    published(mapping.as_ref());
    Ok(Arc::new(KernelMap {
        object,
        _mapping: mapping,
    }))
}

/// Prepare allocations before entering the CPU VM freeze. Registered GPU
/// leases have already been released by Rebind, and the card gate is held.
pub(crate) fn relocate(
    object: &narf_lib::tcb_arena::TcbArc<GemObject>,
    to_vram: bool,
) -> Result<(), FsError> {
    // The frozen commit is a CPU copy, which cannot move a GFX12 DCC
    // buffer's compressed bytes (amdgpu_vm::relocate moves an unmapped one
    // through its engine; a CPU-mapped one stays put).
    if moves_by_engine(object) {
        return Err(FsError::Busy);
    }
    let backing = match live(object) {
        Some(backing) => backing,
        None => match object.relocate(to_vram) {
            // The unmapped move was refused because the buffer gained a
            // CPU mapping while its bytes were copied: it is a mapped
            // buffer now, and moves as one.
            Err(FsError::Busy) => live(object).ok_or(FsError::Busy)?,
            result => return result,
        },
    };
    let mut source = {
        let placement = object.placement.lock();
        if backing.moving.swap(true, Ordering::AcqRel) {
            return Err(FsError::Busy);
        }
        placement.clone()
    };
    struct Moving(narf_lib::tcb_arena::TcbArc<CpuBacking>);
    impl Drop for Moving {
        fn drop(&mut self) {
            self.0.moving.store(false, Ordering::Release);
            retire(&self.0);
        }
    }
    let moving = Moving(backing.clone());
    let old = source.frames(0, object.byte_len as usize)?;
    {
        let keys = backing.frames.lock();
        let frames = FRAMES.lock();
        if backing.retired.load(Ordering::Acquire) {
            // The last alias disappeared before `moving` was published: no
            // CPU mapping remains, so move as an unmapped object.
            drop((frames, keys, moving, source));
            return object.relocate(to_vram);
        }
        // The registered generation must be exactly the current one.
        if keys.as_slice() != old.as_slice()
            || keys.iter().any(|key| {
                !frames
                    .get(key)
                    .is_some_and(|(owner, _)| narf_lib::tcb_arena::TcbArc::ptr_eq(owner, &backing))
            })
        {
            return Err(FsError::Busy);
        }
    }
    let domain = if to_vram {
        uapi::AMDGPU_GEM_DOMAIN_VRAM
    } else {
        uapi::AMDGPU_GEM_DOMAIN_CPU | uapi::AMDGPU_GEM_DOMAIN_GTT
    };
    let leased = backing
        .placement
        .lock()
        .as_ref()
        .is_some_and(|lease| narf_lib::tcb_arena::TcbArc::ptr_eq(lease, &source));
    // Expected leases: object storage, `source`, and the backing's own. Any
    // other (a job's user fence, legacy raw mapping) pins this generation.
    if backing.pending.load(Ordering::Acquire) != 0
        || source.hidden_address().is_some()
        || !leased
        || object.allowed_domains.load(Ordering::Acquire) & u64::from(domain) == 0
    {
        return Err(FsError::Busy);
    }
    object.check_transfer_source(&source, 1)?;
    let resv = &object.dma_buf.resv;
    let generation = resv.generation();
    if !resv
        .fences(narf_filesystem::dma_buf::DmaResvUsage::Bookkeep)
        .is_empty()
    {
        return Err(FsError::Busy);
    }
    let destination = narf_lib::tcb_arena::TcbArc::new(destination(object, to_vram)?);
    let new = destination.frames(0, object.byte_len as usize)?;
    let mut next = narf_lib::tcb_arena::TcbVec::new();
    next.try_reserve_exact(new.len())
        .map_err(|()| FsError::OutOfMemory)?;
    next.extend_from_slice(&new);
    let moved = crate::tcb_map::sorted(&new).map_err(|()| FsError::OutOfMemory)?;
    make_room(&FRAMES, new.len()).map_err(|()| FsError::OutOfMemory)?;
    {
        let mut frames = FRAMES.lock();
        if new.iter().any(|key| frames.contains_key(key)) {
            return Err(FsError::Busy);
        }
        // Another mapping may have used the room.
        frames
            .insert_run(new.iter().map(|&key| (key, (backing.clone(), 0))))
            .map_err(|()| FsError::Busy)?;
    }
    // Runs with every alias revoked and every affected region table locked:
    // no allocation, no fence sampling, no lock above the placement locks.
    let result = narf_filesystem::mmap_relocation::relocate(&old, &new, alias_count, &mut || {
        let lease = backing.placement.lock().take().ok_or(FsError::Busy)?;
        if !narf_lib::tcb_arena::TcbArc::ptr_eq(&lease, &source) {
            *backing.placement.lock() = Some(lease);
            return Err(FsError::Busy);
        }
        drop(lease);
        let result = commit(object, &source, &destination, generation);
        *backing.placement.lock() = Some(if result.is_ok() {
            destination.clone()
        } else {
            source.clone()
        });
        result
    });
    let stale = {
        let mut keys = backing.frames.lock();
        let mut frames = FRAMES.lock();
        // Of this backing's rows, only the new generation's stay after a move
        // and only the old one's after a refused one. `moving` holds the
        // backing, so no row's Arc is its last.
        frames.retain(|key, (owner, count)| {
            if !narf_lib::tcb_arena::TcbArc::ptr_eq(owner, &backing)
                || moved.binary_search(key).is_ok() == result.is_ok()
            {
                return true;
            }
            assert_eq!(
                *count, 0,
                "CPU alias census did not retire the old generation"
            );
            false
        });
        if result.is_ok() {
            core::mem::swap(&mut *keys, &mut next);
        }
        next
    };
    drop(stale);
    // `moving` clears first, then `source` (possibly the old generation's
    // last lease) is released after every alias and row is retired.
    drop(moving);
    if result.is_ok() {
        super::replaced_by_cpu(&mut source);
    }
    drop(source);
    result
}

pub(crate) fn destination(object: &GemObject, to_vram: bool) -> Result<GemPlacement, FsError> {
    if !to_vram {
        return GemPlacement::new_system(object.byte_len);
    }
    // A NO_CPU_ACCESS buffer must never land in scarce visible VRAM: this
    // destination is the CPU copy's target, and the flag forbids the CPU
    // touching it. Refuse so the caller routes it to the hidden pool (or
    // the async engine path) instead of misplacing it here.
    if object.flags & u64::from(uapi::AMDGPU_GEM_CREATE_NO_CPU_ACCESS) != 0 {
        return Err(FsError::Unsupported);
    }
    let heap = object.card.and_then(vram_heap).ok_or(FsError::NoDevice)?;
    let align = object
        .alignment
        .max(PAGE_SIZE)
        .checked_next_power_of_two()
        .ok_or(FsError::InvalidData)?;
    let held = reserve_visible(&heap, object.card, object.flags, object.byte_len, align)
        .map_err(|_| FsError::NoSpace)?;
    let gpu = held
        .address()
        .checked_sub(heap.fb_base)
        .and_then(|a| a.checked_add(heap.fb_offset))
        .ok_or(FsError::InvalidData)?;
    crate::amdgpu_vm::make_pte(gpu, 0)?;
    crate::amdgpu_vm::make_pte(gpu + object.byte_len - PAGE_SIZE, 0)?;
    Ok(GemPlacement {
        phys: held.mapping().phys.raw(),
        gpu,
        system: false,
        byte_len: object.byte_len,
        backing: Backing::Vram {
            _held: Arc::new(held),
        },
        dma: None,
        gart: crate::amdgpu_gart::Entry::default(),
        wipe: super::wipe_on_release(object.card, object.flags),
    })
}

/// Frozen commit: allocation-free and callback-free. `generation` was sampled
/// before the freeze together with an empty unsignalled-fence set.
fn commit(
    object: &GemObject,
    source: &narf_lib::tcb_arena::TcbArc<GemPlacement>,
    destination: &narf_lib::tcb_arena::TcbArc<GemPlacement>,
    generation: u64,
) -> Result<(), FsError> {
    let mut placement = object.placement.lock();
    let domain = if destination.system {
        uapi::AMDGPU_GEM_DOMAIN_CPU | uapi::AMDGPU_GEM_DOMAIN_GTT
    } else {
        uapi::AMDGPU_GEM_DOMAIN_VRAM
    };
    if !narf_lib::tcb_arena::TcbArc::ptr_eq(&placement, source)
        || narf_lib::tcb_arena::TcbArc::strong_count(source) != 2
        || narf_lib::tcb_arena::TcbArc::weak_count(source) != 0
        || destination.byte_len != object.byte_len
        || object.allowed_domains.load(Ordering::Acquire) & u64::from(domain) == 0
        || object.dma_buf.resv.generation() != generation
    {
        return Err(FsError::Busy);
    }
    let mut offset = 0;
    while offset < object.byte_len {
        let (src, src_len) = cpu_run(source, offset)?;
        let (dst, dst_len) = cpu_run(destination, offset)?;
        let bytes = src_len.min(dst_len);
        // SAFETY: the VM hook revoked and globally invalidated every CPU alias;
        // card admission excludes GPU jobs and the exact lease census excludes
        // a ring's user-fence write. Destination refs are private to this move.
        unsafe {
            core::ptr::copy_nonoverlapping(src as *const u8, dst as *mut u8, bytes as usize);
        }
        offset += bytes;
    }
    core::sync::atomic::fence(Ordering::SeqCst);
    *placement = destination.clone();
    object.record_move();
    Ok(())
}
fn cpu_run(placement: &GemPlacement, offset: u64) -> Result<(u64, u64), FsError> {
    match &placement.backing {
        Backing::System(_) => {
            let (phys, run) = placement.locate(offset).ok_or(FsError::InvalidData)?;
            Ok((
                narf_memory::PhysAddr::new(phys).kernel_mut_ptr::<u8>() as u64,
                run,
            ))
        }
        Backing::Vram { _held } => Ok((_held.mapping().virt + offset, placement.byte_len - offset)),
        _ => Err(FsError::Unsupported),
    }
}

/// Test view: whether `object` has a live, unretired CPU backing.
#[cfg(feature = "kernel-test")]
fn live_backing(object: &narf_lib::tcb_arena::TcbArc<GemObject>) -> bool {
    live(object).is_some()
}

#[cfg(feature = "kernel-test")]
#[path = "amdgpu_cpu_mapping_tests.rs"]
mod tests;
