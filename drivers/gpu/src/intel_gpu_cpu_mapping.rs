// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Retained Intel CPU-frame census for atomic GEM and PRIME mmap backing.
//!
//! Tokens retain the same immutable BO/reservation object. Physical rows keep
//! it alive independently while fork metadata exists before child file-owner
//! publication. Storage migration of a mapped object ([`relocate`]) runs
//! through the synchronous CPU revocation transaction, which cannot await a
//! GPU copy: its commit copies with the CPU.
//!
//! A process gets a page of an object with each fault ([`fault`]), which counts
//! one alias of it. A purge or a move marks the object first (`is_purged`,
//! [`GemObject::begin_move`]) and looks at the count then, a fault does both under
//! FRAMES: so one of the two sees the other. The aliases go with [`unmap`].
//!
//! Lock order: backing frames -> FRAMES; BACKINGS is a leaf lock. Frame alias
//! callbacks use only FRAMES (and a retire). No registry lock spans a VM call,
//! user callback, GPU operation or await.
use super::*;
use crate::tcb_map::make_room;
use core::sync::atomic::{AtomicBool, AtomicUsize};
use narf_lib::sync::IrqSafeSpinLock;

#[derive(Debug)]
struct CpuBacking {
    object: HeldRef,
    /// The CPU frames of the object's current placement; [`relocate`]
    /// replaces them.
    frames: IrqSafeSpinLock<narf_lib::tcb_arena::TcbVec<u64>>,
    /// The kernel's mappings, those of all frames at once, and faults that are
    /// about to count an alias.
    owners: AtomicUsize,
    pending: AtomicUsize,
    /// The sum of the counts of its rows, changed with them.
    aliases: AtomicUsize,
    /// A [`relocate`] is moving the aliases: no retire until it settles.
    moving: AtomicBool,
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

/// Drop the rows of `backing` whose frame `stale` names, none of which any
/// alias uses.
fn remove_rows(
    frames: &mut FrameOwners,
    backing: &narf_lib::tcb_arena::TcbArc<CpuBacking>,
    stale: impl Fn(u64) -> bool,
) {
    frames.retain(|&phys, (owner, count)| {
        if !narf_lib::tcb_arena::TcbArc::ptr_eq(owner, backing) || !stale(phys) {
            return true;
        }
        assert_eq!(*count, 0, "CPU alias census did not move every alias");
        false
    });
}

impl CpuBacking {
    /// Whether a process or the kernel has a frame of it. Asked under FRAMES it is
    /// exact.
    fn in_use(&self) -> bool {
        self.owners.load(Ordering::Acquire) != 0 || self.aliases.load(Ordering::Acquire) != 0
    }
}

fn retire(backing: &narf_lib::tcb_arena::TcbArc<CpuBacking>) {
    if backing.in_use() || backing.moving.load(Ordering::Acquire) {
        return;
    }
    if retire_rows(backing) {
        forget(backing);
    }
}

/// Retire `backing` if nothing uses it. False when something does, or it has
/// retired before.
fn retire_rows(backing: &narf_lib::tcb_arena::TcbArc<CpuBacking>) -> bool {
    let _keys = backing.frames.lock();
    let mut frames = FRAMES.lock();
    if backing.retired.load(Ordering::Acquire)
        || backing.in_use()
        || backing.moving.load(Ordering::Acquire)
    {
        return false;
    }
    backing.retired.store(true, Ordering::Release);
    // The argument's Arc retains this backing/object while row Arcs are
    // removed. Final BO/backing destruction occurs outside FRAMES.
    remove_rows(&mut frames, backing, |_| true);
    true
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

/// Count one more alias of a row of `backing`, whose lock the caller holds.
fn count_alias(backing: &CpuBacking, count: &mut usize) {
    *count = count
        .checked_add(1)
        .expect("Intel CPU alias count overflow");
    backing.aliases.fetch_add(1, Ordering::AcqRel);
}

/// Called by the shared-frame metadata hooks, including unpublished forks.
fn retain_cpu_frame(phys: u64) -> bool {
    let mut frames = FRAMES.lock();
    let Some((backing, count)) = frames.get_mut(&phys) else {
        return false;
    };
    count_alias(backing, count);
    true
}
fn release_cpu_frame(phys: u64) -> bool {
    let backing = {
        let mut frames = FRAMES.lock();
        let Some((backing, count)) = frames.get_mut(&phys) else {
            return false;
        };
        assert!(*count != 0, "unbalanced Intel CPU alias release");
        *count -= 1;
        backing.aliases.fetch_sub(1, Ordering::AcqRel);
        backing.clone()
    };
    // munmap, exec and exit come here under the caller's rights. This may be
    // the last hold on the buffer, whose parts are the graphics domain's.
    let _graphics = crate::domain::enter();
    retire(&backing);
    drop(backing);
    true
}

/// The metadata-alias census of `[start, end)` (address-space slots,
/// including fork children not yet scheduler-visible): every frame with a
/// nonzero count. Takes only `FRAMES` and never allocates.
fn vram_alias_census(start: u64, end: u64, report: &mut dyn FnMut(u64, usize)) {
    for (&phys, (_, count)) in FRAMES.lock().range(&start, &end) {
        if *count != 0 {
            report(phys, *count);
        }
    }
}

/// Linux `xe_bo_runtime_pm_release_mmap_offset` over every VRAM CPU mapping
/// of one card at once: revoke every user translation of the card's LMEM
/// BAR window `[start, start + len)` until the returned handle drops. New
/// mappings made meanwhile stay unmapped too, and a CPU access calls
/// `refault`, which resumes the device. `Busy` means an alias the snapshot
/// could not see (a fork in flight); the caller retries later.
pub(crate) fn revoke_window(
    start: u64,
    len: u64,
    refault: Arc<dyn narf_filesystem::mmap_relocation::DeviceFrameRefault>,
) -> Result<narf_filesystem::mmap_relocation::DeviceFrameRevocation, FsError> {
    narf_filesystem::mmap_relocation::revoke(start, len, vram_alias_census, refault)
}

/// True if a process has a page of `object`, a fork's metadata included, or the
/// kernel maps it, precluding storage relocation.
pub(crate) fn has_active_aliases(object: &GemObject) -> bool {
    live(object).is_some_and(|backing| {
        let _frames = FRAMES.lock();
        backing.in_use()
    })
}

/// Whether the kernel maps `object`, or a mapping of all its frames is being made.
/// [`unmap`] does not end that.
pub(crate) fn is_held(object: &GemObject) -> bool {
    live(object).is_some_and(|backing| {
        let _frames = FRAMES.lock();
        backing.owners.load(Ordering::Acquire) != 0
    })
}

/// Linux `ttm_bo_unmap_virtual` and `i915_gem_object_release_mmap_offset`: every
/// process loses the pages of `object` and keeps the mapping. A fault that counted
/// its page before can still map it: [`has_active_aliases`] says so, and the caller
/// comes back. Call it with no lock held.
pub(crate) fn unmap(object: &GemObject) {
    // What the VM side allocates is not of the driver's domain.
    narf_lib::sync::with_shared_alloc(|| {
        narf_filesystem::mmap_relocation::unmap(core::ptr::from_ref(object) as usize);
    });
}

/// Retire an inactive `CpuBacking` before migrating `object`'s storage to new
/// physical frames so subsequent mappings re-register cleanly. Returns `Busy`
/// if any CPU mmap or shared-frame alias is still active.
pub(crate) fn retire_object(
    object: &narf_lib::tcb_arena::TcbArc<GemObject>,
) -> Result<(), FsError> {
    let Some(backing) = live(object) else {
        return Ok(());
    };
    retire(&backing);
    if backing.retired.load(Ordering::Acquire) {
        Ok(())
    } else {
        Err(FsError::Busy)
    }
}

/// A backing's key list for the frames `whole`.
fn key_list(whole: &[u64]) -> Result<narf_lib::tcb_arena::TcbVec<u64>, FsError> {
    let mut keys = narf_lib::tcb_arena::TcbVec::new();
    keys.try_reserve_exact(whole.len())
        .map_err(|()| FsError::OutOfMemory)?;
    keys.extend_from_slice(whole);
    Ok(keys)
}

/// Count a new CPU mapping of `object`, whose frames are `whole`: on its live
/// backing, or else on `fresh`. `None` when the backing retired or another
/// mapping took the room made for this one; the caller starts again.
fn register(
    object: &narf_lib::tcb_arena::TcbArc<GemObject>,
    whole: &[u64],
    fresh: &narf_lib::tcb_arena::TcbArc<CpuBacking>,
) -> Result<Option<narf_lib::tcb_arena::TcbArc<CpuBacking>>, FsError> {
    let Some(backing) = live_or(object, fresh) else {
        return Ok(None);
    };
    let keys = backing.frames.lock();
    let mut registry = FRAMES.lock();
    if backing.retired.load(Ordering::Acquire) {
        return Ok(None);
    }
    // A relocation in flight would publish the old frames.
    if backing.moving.load(Ordering::Acquire) || keys.as_slice() != whole {
        return Err(FsError::Busy);
    }
    // All of a backing's rows come and go together.
    let mut missing = false;
    for phys in whole {
        match registry.get(phys) {
            None => missing = true,
            Some((owner, _)) if narf_lib::tcb_arena::TcbArc::ptr_eq(owner, &backing) => {}
            Some(_) => return Err(FsError::Busy),
        }
    }
    if missing {
        let rows = whole.iter().map(|&phys| (phys, (backing.clone(), 0)));
        if registry.insert_run(rows).is_err() {
            return Ok(None);
        }
    }
    backing.owners.fetch_add(1, Ordering::AcqRel);
    backing.pending.fetch_add(1, Ordering::AcqRel);
    drop(registry);
    drop(keys);
    Ok(Some(backing))
}

/// Have the VM count the aliases of CPU frames here.
pub(super) fn provide() -> Result<(), FsError> {
    narf_filesystem::mmap_relocation::register_alias_hooks(retain_cpu_frame, release_cpu_frame)
}

/// Register all CPU frames of `object`, which stay registered at least as long as
/// the token lives. `None` for a purged object, which has none.
fn attach(object: &narf_lib::tcb_arena::TcbArc<GemObject>) -> Result<Option<CpuMap>, FsError> {
    // Until the mapping counts, nothing else tells reclaim and moves of it.
    let _placement = GemObject::pin_placement(object);
    let whole = object.cpu_frames(0, object.size as usize)?;
    if object.is_purged() {
        return Ok(None);
    }
    provide()?;
    let backing = loop {
        // As long as the object: built before any lock is taken.
        let fresh = narf_lib::tcb_arena::TcbArc::new(CpuBacking {
            object: HeldRef::new(object.clone()),
            frames: IrqSafeSpinLock::new(key_list(&whole)?),
            owners: AtomicUsize::new(0),
            pending: AtomicUsize::new(0),
            aliases: AtomicUsize::new(0),
            moving: AtomicBool::new(false),
            retired: AtomicBool::new(false),
        });
        make_room(&FRAMES, whole.len()).map_err(|()| FsError::OutOfMemory)?;
        make_room(&BACKINGS, 1).map_err(|()| FsError::OutOfMemory)?;
        if let Some(backing) = register(object, &whole, &fresh)? {
            break backing;
        }
    };
    Ok(Some(CpuMap {
        backing,
        published: AtomicBool::new(false),
    }))
}

/// The CPU frame of `page` for a fault of a process, with one alias of it counted
/// (`vm_fault_cpu`, `vm_fault_gtt`, `xe_bo_cpu_fault`). The object has its pages.
/// BadAddress if it was purged. WouldBlock or Busy while it moves: come back.
pub(super) fn fault(
    object: &narf_lib::tcb_arena::TcbArc<GemObject>,
    page: usize,
) -> Result<u64, FsError> {
    if object.is_moving() {
        // Not a reason for the move to fail.
        return Err(FsError::WouldBlock);
    }
    if let Some(backing) = live(object) {
        if let Some(phys) = count_fault(&backing, page)? {
            return Ok(phys);
        }
    }
    let map = attach(object)?.ok_or(FsError::BadAddress)?;
    count_fault(&map.backing, page)?.ok_or(FsError::WouldBlock)
}

/// [`fault`] on a registered `backing`. `None` when it has retired, or has not got
/// its rows yet.
fn count_fault(
    backing: &narf_lib::tcb_arena::TcbArc<CpuBacking>,
    page: usize,
) -> Result<Option<u64>, FsError> {
    let keys = backing.frames.lock();
    let mut frames = FRAMES.lock();
    if backing.object.is_purged() {
        return Err(FsError::BadAddress);
    }
    if backing.retired.load(Ordering::Acquire) {
        return Ok(None);
    }
    if backing.object.is_moving() || backing.moving.load(Ordering::Acquire) {
        return Err(FsError::WouldBlock);
    }
    let phys = *keys.get(page).ok_or(FsError::BadAddress)?;
    let Some((owner, count)) = frames.get_mut(&phys) else {
        return Ok(None);
    };
    if !narf_lib::tcb_arena::TcbArc::ptr_eq(owner, backing) {
        return Ok(None);
    }
    count_alias(backing, count);
    Ok(Some(phys))
}

/// A mapping of `len` bytes of `object` from `offset`, all of them at once and for
/// as long as it lives, as the kernel's is.
pub(super) fn backing(
    object: narf_lib::tcb_arena::TcbArc<GemObject>,
    offset: u64,
    len: usize,
) -> Result<MmapBacking, FsError> {
    // The frames that are looked up first are those that count.
    let _placement = GemObject::pin_placement(&object);
    // Validate before registering any ownership or advertising a provider.
    let frames = object.cpu_frames(offset, len)?;
    let Some(map) = attach(&object)? else {
        // No alias to count: every access is SIGBUS, as for the EFAULT of
        // Linux's `i915_gem_object_get_pages` in `vm_fault_cpu`, and the
        // object never gets pages again.
        return Ok(MmapBacking {
            frames,
            lifetime: Some(Arc::new(object)),
            memory_type: narf_memory::MemoryType::WriteBack,
        });
    };
    let memory_type = if object.is_vram() || object.is_wc() {
        narf_memory::MemoryType::WriteCombining
    } else {
        narf_memory::MemoryType::WriteBack
    };
    Ok(MmapBacking {
        frames,
        lifetime: Some(Arc::new(map)),
        memory_type,
    })
}

/// `FRAMES`' metadata-alias count of `phys`, the census the CPU revocation
/// transaction checks every alias it finds against. A leaf lock.
fn alias_count(phys: u64) -> usize {
    FRAMES.lock().get(&phys).map_or(0, |(_, count)| *count)
}

/// Linux `ttm_bo_handle_move_mem` for an object a process has mmapped:
/// `ttm_bo_unmap_virtual` takes every CPU translation away before the move,
/// and the next fault maps the new placement (`xe_bo_cpu_fault`). Here
/// [`narf_filesystem::mmap_relocation::relocate`] freezes every CPU alias of
/// the object's current frames, runs `commit` (which moves the storage to
/// the system frames `new`, without allocating or awaiting) and rebinds the
/// aliases to `new`. `Ok(false)`: no CPU mapping is registered any more (the
/// caller moves the object as an unmapped one). `Busy`: a mapping not yet
/// published, an alias the snapshot cannot see, a relocation in flight, a
/// registered generation that is not the object's current one, or a refused
/// commit; nothing changed.
pub(crate) fn relocate(
    object: &narf_lib::tcb_arena::TcbArc<GemObject>,
    new: &[u64],
    commit: &mut dyn FnMut() -> Result<(), FsError>,
) -> Result<bool, FsError> {
    let Some(backing) = live(object) else {
        return Ok(false);
    };
    if backing.moving.swap(true, Ordering::AcqRel) {
        return Err(FsError::Busy);
    }
    struct Moving(narf_lib::tcb_arena::TcbArc<CpuBacking>);
    impl Drop for Moving {
        fn drop(&mut self) {
            self.0.moving.store(false, Ordering::Release);
            retire(&self.0);
        }
    }
    let moving = Moving(backing.clone());
    let current = object.cpu_frames(0, object.size as usize)?;
    if current.len() != new.len() {
        return Err(FsError::InvalidData);
    }
    // Everything stored under the locks is allocated here.
    let mut next = key_list(new)?;
    let moved = crate::tcb_map::sorted(new).map_err(|()| FsError::OutOfMemory)?;
    make_room(&FRAMES, new.len()).map_err(|()| FsError::OutOfMemory)?;
    {
        let keys = backing.frames.lock();
        let mut frames = FRAMES.lock();
        if backing.retired.load(Ordering::Acquire) {
            // The last alias went before `moving` was published.
            drop((frames, keys, moving));
            return Ok(false);
        }
        // An mmap handed out but not yet installed would map the old frames.
        if backing.pending.load(Ordering::Acquire) != 0
            || keys.as_slice() != current.as_slice()
            || keys.iter().any(|key| {
                !frames
                    .get(key)
                    .is_some_and(|(owner, _)| narf_lib::tcb_arena::TcbArc::ptr_eq(owner, &backing))
            })
            || new.iter().any(|key| frames.contains_key(key))
        {
            return Err(FsError::Busy);
        }
        // Another mapping may have used the room.
        frames
            .insert_run(new.iter().map(|&key| (key, (backing.clone(), 0))))
            .map_err(|()| FsError::Busy)?;
    }
    let result = narf_filesystem::mmap_relocation::relocate(&current, new, alias_count, commit);
    let stale = {
        let mut keys = backing.frames.lock();
        let mut frames = FRAMES.lock();
        // Of this backing's rows, only the new frames' stay after a move and
        // only the old ones' after a refused one. `moving` holds the backing,
        // so no row's Arc is its last.
        remove_rows(&mut frames, &backing, |phys| {
            moved.binary_search(&phys).is_ok() != result.is_ok()
        });
        if result.is_ok() {
            core::mem::swap(&mut *keys, &mut next);
        }
        next
    };
    // The key release runs outside the registry locks.
    drop(stale);
    drop(moving);
    result.map(|()| true)
}

/// The existing VM mmap path calls this only after leaves and their owner
/// exist. Duplicate forwarding is harmless; failed mmap drops a pending token.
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
    /// Counts as a process's mapping of the object, so that it moves only as
    /// a mapped one does.
    _mapping: Option<Arc<dyn narf_filesystem::MmapLifetime>>,
    /// The LMEM BAR answers only while the card is awake.
    _awake: IrqSafeSpinLock<Option<alloc::boxed::Box<dyn core::any::Any + Send>>>,
}

impl narf_filesystem::dma_buf::DmaBufVmap for KernelMap {
    fn write(&self, offset: u64, data: &[u8]) -> Result<(), FsError> {
        // The LMEM BAR holds nothing of the object until its resume restore.
        if self.object.restore_pending() {
            return Err(FsError::WouldBlock);
        }
        self.object.range(offset, data.len())?;
        self.object.store(offset, data)
    }
}

/// `drm_gem_dmabuf_vmap`: the kernel's mapping of `object`, exported by `card`.
pub(crate) async fn vmap(
    card: u32,
    object: narf_lib::tcb_arena::TcbArc<GemObject>,
) -> Result<Arc<dyn narf_filesystem::dma_buf::DmaBufVmap>, FsError> {
    if object.is_read_only() {
        return Err(FsError::PermissionDenied);
    }
    let backend = crate::intel_gpu_render::DeviceInfo::for_card(card).and_then(|d| d.backend);
    let awake = match backend {
        Some(backend) if object.is_vram() => Some(backend.cpu_vram_wakeref().await?),
        _ => None,
    };
    let mapping = GemObject::backing(&object, 0, object.size() as usize)?.lifetime;
    published(mapping.as_ref());
    Ok(Arc::new(KernelMap {
        object,
        _mapping: mapping,
        _awake: IrqSafeSpinLock::new(awake),
    }))
}

#[cfg(feature = "kernel-test")]
#[path = "intel_gpu_cpu_mapping_tests.rs"]
mod tests;
