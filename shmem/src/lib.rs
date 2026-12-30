// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! narf-shmem — userspace-mappable shared-memory handles.
//!
//! Named `Shmem` objects are kernel-allocated, page-aligned regions of coherent
//! frames owned by a process pid. The handle is the public name; userspace maps
//! the region via `SYS_SHMEM_MAP`. Anonymous `MAP_SHARED` backing instead has
//! no public handle and carries per-page references in a sharded registry.
//! Kernel-side consumers (audio's tx ring, fb's blit source) read pixel/PCM
//! data through named objects' same frames via the identity map; [`pin`] keeps
//! those from being freed meanwhile and asks for the owner.
//!
//! An owner is a process, by the id that its exit observers get, so that its
//! regions end with it. A program's regions count against its user's
//! `RLIMIT_MEMLOCK`, and every page is charged to a memory cgroup.
//!
//! Surface mirrors `narf-fb`'s registry pattern: a static
//! registry, a monotonic id allocator, and an exit-observer
//! reaper hooked into `narf-userspace`.
//!
//! Today's limit of such a handle is 256 frames (1 MiB). A System V segment, whose
//! pages come when they are touched, is as long as a file can be. Audio playback
//! buffers (~64-128 KiB), small blit sources (icons, glyph
//! atlases), and ring-shaped command queues all fit comfortably.
//! Larger consumers (full-screen blit, gpu command buffers) lift
//! the cap once a real use case materialises.

#![no_std]
#![forbid(unsafe_op_in_unsafe_fn)]
#![deny(missing_debug_implementations)]

extern crate alloc;

use alloc::{
    boxed::Box,
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
    vec::Vec,
};
use core::sync::atomic::{AtomicU64, Ordering};

use narf_capabilities::{Cap, CapKind, CapType, Read, Write};
use narf_lib::sync::IrqSafeSpinLock;
use narf_memory::commit::SharedCommit;
use narf_memory::shmem_object::ShmemObject;
use narf_memory::PhysAddr;

/// Cap-typed authority over a shmem region. `Read` = mappable
/// read-only; `Write` = read+write. The handle id is the public
/// name; the cap is the gate.
#[derive(Copy, Clone, Debug)]
pub struct ShmemCap;

impl CapType for ShmemCap {
    const KIND: CapKind = CapKind::DmaBuffer;
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum ShmemError {
    OutOfMemory,
    BadLen,
    NotFound,
    NotOwner,
}

const PAGE: u64 = 4096;
const MAX_PAGES_PER_HANDLE: usize = 256; // 1 MiB
/// `MAX_LFS_FILESIZE`: the longest System V segment.
const MAX_SEGMENT_LEN: u64 = i64::MAX as u64;

/// One live shared-memory region.
pub struct Entry {
    pub handle: u64,
    pub pid: u64,
    /// Phys addrs, page-sized. None with `object`.
    pub frames: Vec<u64>,
    /// Number of live user mappings for each backing frame.
    pub refs: Vec<u32>,
    pub len: u64,
    /// What has the pages of a System V segment, which come at their first touch and go to
    /// swap.
    pub object: Option<Arc<ShmemObject>>,
    /// Where each page of `object` was when it was last mapped.
    pub touched: BTreeMap<usize, u64>,
    /// User whose RLIMIT_MEMLOCK accounting owns this SHM_LOCK charge.
    pub locked_user: Option<(u64, u32)>,
    /// IPC_RMID/process exit has removed the public handle. Existing
    /// mappings remain valid until their final per-page reference drops.
    pub removed: bool,
}

impl core::fmt::Debug for Entry {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Entry")
            .field("handle", &self.handle)
            .field("pid", &self.pid)
            .field("len", &self.len)
            .field("frames", &self.frames.len())
            .field("removed", &self.removed)
            .finish_non_exhaustive()
    }
}

// Keep entries indirect: stressors can have thousands of live SysV segments,
// while each entry remains a small independent allocation.  The secondary
// indexes keep handle, backing-frame, owner-exit, and SHM_LOCK-accounting
// operations from scanning every live and IPC_RMID-retained segment.
#[allow(clippy::vec_box)]
#[derive(Default)]
struct Registry {
    entries: BTreeMap<u64, Box<Entry>>,
    frames: BTreeMap<u64, (u64, usize)>,
    owners: BTreeMap<u64, BTreeSet<u64>>,
    locked_bytes: BTreeMap<(u64, u32), u64>,
    live: usize,
}

impl Registry {
    /// The region that has the page at `phys`, and the page's number in it.
    fn page_at(&self, phys: u64) -> Option<(&Entry, usize)> {
        let &(handle, page) = self.frames.get(&phys)?;
        let entry = self.entries.get(&handle)?;
        let there = (entry.object.as_ref())
            .is_none_or(|object| object.has(page as u64, PhysAddr::new(phys)));
        there.then_some((&**entry, page))
    }

    /// The region and the number of the page at `phys`, if `Entry::refs` counts its mappings.
    fn counted_page(&self, phys: u64) -> Option<(u64, usize)> {
        let (entry, page) = self.page_at(phys)?;
        entry.object.is_none().then_some((entry.handle, page))
    }

    /// Page `page` of the region `handle` lies in `phys` from now on. A row there of an
    /// object's page that has gone to swap since is out of date.
    fn index(&mut self, phys: u64, handle: u64, page: usize) {
        let before = self.frames.insert(phys, (handle, page));
        let stale = before.is_none_or(|(other, _)| {
            (self.entries.get(&other)).is_none_or(|entry| entry.object.is_some())
        });
        assert!(stale, "shmem frame already indexed");
    }

    /// Forget where page `page` of the region `handle` was.
    fn unindex(&mut self, phys: u64, handle: u64, page: usize) {
        if self.frames.get(&phys) == Some(&(handle, page)) {
            self.frames.remove(&phys);
        }
    }
}

/// What is left of a region that has ended, to be freed after the registry lock.
#[derive(Default)]
struct Reclaim {
    frames: Vec<u64>,
    segments: Vec<Segment>,
}

/// A System V segment that is no longer in the registry.
struct Segment {
    handle: u64,
    object: Arc<ShmemObject>,
    touched: BTreeMap<usize, u64>,
}

impl Segment {
    /// Forget where its pages were, a part at a time, as there is no telling how many they
    /// are, and then let go of them. A row that is still there meanwhile names no region.
    fn free(self) {
        const ROWS: usize = 256;
        let mut rows = self.touched.into_iter();
        while rows.len() != 0 {
            with_registry(|registry| {
                for (page, phys) in rows.by_ref().take(ROWS) {
                    registry.unindex(phys, self.handle, page);
                }
            });
        }
        drop(self.object);
    }
}

impl Reclaim {
    fn free(self) {
        free_phys_frames(self.frames);
        self.segments.into_iter().for_each(Segment::free);
    }

    fn extend(&mut self, other: Self) {
        self.frames.extend(other.frames);
        self.segments.extend(other.segments);
    }
}

static REGISTRY: IrqSafeSpinLock<Option<Registry>> = IrqSafeSpinLock::new(None);
static NEXT_HANDLE: AtomicU64 = AtomicU64::new(1);

// Anonymous MAP_SHARED objects have no public handle after mmap returns. Keep
// their lifetime directly beside each backing-page identity rather than
// routing every retain/drop through the named-object registry above. Linux's
// shmem pages likewise carry per-page references; 64 cache-line-isolated
// shards let unrelated processes map and unmap concurrently.
const ANON_PAGE_SHARDS: usize = 64;

#[repr(align(64))]
struct AnonymousPageShard {
    refs: IrqSafeSpinLock<Option<BTreeMap<u64, u32>>>,
}

impl AnonymousPageShard {
    const fn new() -> Self {
        Self {
            refs: IrqSafeSpinLock::new(None),
        }
    }
}

static ANONYMOUS_PAGES: [AnonymousPageShard; ANON_PAGE_SHARDS] =
    [const { AnonymousPageShard::new() }; ANON_PAGE_SHARDS];

#[inline]
fn anonymous_page_shard(phys: u64) -> usize {
    (phys >> 12) as usize & (ANON_PAGE_SHARDS - 1)
}

fn with_registry<R>(f: impl FnOnce(&mut Registry) -> R) -> R {
    let mut registry = REGISTRY.lock();
    f(registry.get_or_insert_with(Registry::default))
}

/// The zeroed pages of an object of `len` bytes. `inode` is its number, which
/// tells where its first page is in an interleave cycle, so that the first pages
/// of many small objects do not all go to one node (`shmem_get_pgoff_policy`
/// adds `i_ino`, the segment's id for System V).
fn allocate_zeroed_frames(len: u64, inode: u64) -> Result<(u64, Vec<u64>), ShmemError> {
    if len == 0 {
        return Err(ShmemError::BadLen);
    }
    let len_pg = len
        .checked_add(PAGE - 1)
        .map(|value| value & !(PAGE - 1))
        .ok_or(ShmemError::BadLen)?;
    let pages = (len_pg / PAGE) as usize;
    if pages > MAX_PAGES_PER_HANDLE {
        return Err(ShmemError::BadLen);
    }
    let mut frames = Vec::new();
    frames
        .try_reserve_exact(pages)
        .map_err(|_| ShmemError::OutOfMemory)?;
    for index in 0..pages as u64 {
        let position = inode.wrapping_add(index);
        // Charged like the shmem page it is; its final free returns that. With
        // memory short, or the creator's nodes or memory cgroup full, wait for room
        // there, as the touch does in Linux.
        let made = narf_memory::reclaim::alloc_waiting(|| {
            narf_memory::frame::alloc_shmem_frame(None, position)
        });
        let Ok(frame) = made else {
            free_phys_frames(frames);
            return Err(ShmemError::OutOfMemory);
        };
        let phys = frame.start_address().raw();
        // SAFETY: this freshly allocated frame is exclusively owned here and
        // is reachable through the kernel direct map.
        unsafe {
            core::ptr::write_bytes(PhysAddr::new(phys).kernel_mut_ptr::<u8>(), 0, PAGE as usize);
        }
        frames.push(phys);
    }
    Ok((len_pg, frames))
}

/// Allocate a fresh shared-memory region of `len` bytes (rounded
/// up to a page) for process `pid`, or for no process if that is 0. Returns
/// the new handle id (>0).
pub fn create(pid: u64, len: u64) -> Result<u64, ShmemError> {
    let handle = NEXT_HANDLE.fetch_add(1, Ordering::Relaxed);
    let (len_pg, frames) = allocate_zeroed_frames(len, handle)?;
    let pages = frames.len();
    let entry = Box::new(Entry {
        handle,
        pid,
        frames,
        refs: alloc::vec![0; pages],
        len: len_pg,
        object: None,
        touched: BTreeMap::new(),
        locked_user: None,
        removed: false,
    });
    publish(entry);
    Ok(handle)
}

/// The backing of a System V segment of `len` bytes (`newseg`), whose pages come at their
/// first touch. Its owner has it in `vm_committed_as`, or with `by_page` (`VM_NORESERVE`)
/// each page counts there from when the segment gets it. 0 if it cannot be that long.
fn vt_create_segment(len: u64, by_page: bool) -> u64 {
    if len == 0 || len > MAX_SEGMENT_LEN {
        return 0;
    }
    let pages = len.div_ceil(PAGE);
    let commit = if by_page {
        SharedCommit::by_page()
    } else {
        match SharedCommit::of_size(0, None) {
            Ok(commit) => commit,
            Err(_) => return 0,
        }
    };
    let handle = NEXT_HANDLE.fetch_add(1, Ordering::Relaxed);
    let object = ShmemObject::new(pages, commit).at_position(handle);
    publish(Box::new(Entry {
        handle,
        pid: 0,
        frames: Vec::new(),
        refs: Vec::new(),
        len: pages * PAGE,
        object: Some(Arc::new(object)),
        touched: BTreeMap::new(),
        locked_user: None,
        removed: false,
    }));
    handle
}

/// Put a new region into the registry.
fn publish(entry: Box<Entry>) {
    let (handle, pid) = (entry.handle, entry.pid);
    with_registry(|registry| {
        for (page, phys) in entry.frames.iter().copied().enumerate() {
            registry.index(phys, handle, page);
        }
        registry.owners.entry(pid).or_default().insert(handle);
        registry.live = registry.live.checked_add(1).expect("shmem live overflow");
        assert!(
            registry.entries.insert(handle, entry).is_none(),
            "duplicate shmem handle"
        );
    });
}

fn object_of(handle: u64) -> Option<Arc<ShmemObject>> {
    let registry = REGISTRY.lock();
    registry.as_ref()?.entries.get(&handle)?.object.clone()
}

/// The page at `offset` of the segment `handle`, with a reference for the mapping that
/// faults there (`shm_fault`).
fn vt_fault(handle: u64, offset: u64) -> Result<u64, narf_memory::shmem::ShmemError> {
    let object = object_of(handle).ok_or(narf_memory::shmem::ShmemError::PastEnd)?;
    let page = offset / PAGE;
    let phys = object.map(page)?.raw();
    with_registry(|registry| {
        let page = page as usize;
        let Some(entry) = registry.entries.get_mut(&handle) else {
            return;
        };
        let before = entry.touched.insert(page, phys);
        if let Some(before) = before.filter(|before| *before != phys) {
            registry.unindex(before, handle, page);
        }
        registry.index(phys, handle, page);
    });
    Ok(phys)
}

/// How many of the pages `[first, end)` of the segment `handle` are in memory, and how many
/// in swap (`shm_add_rss_swap`).
fn vt_usage(handle: u64, first: u64, end: u64) -> (u64, u64) {
    object_of(handle).map_or((0, 0), |object| object.usage(first, end))
}

/// `shm_set_policy` and `shm_get_policy`: the policies are the segment's, for all who attach it.
fn vt_policy(handle: u64, f: &mut dyn FnMut(&narf_memory::SharedPolicy)) -> bool {
    let object = object_of(handle);
    if let Some(object) = &object {
        f(object.policy());
    }
    object.is_some()
}

/// The page at `phys` is to move to another frame ([`vt_replace_frame`]). From now on nobody
/// new maps it, until then or [`vt_end_move`]. `false` if it is on its way to swap.
fn vt_begin_move(phys: u64) -> bool {
    let page = with_registry(|registry| {
        let (entry, page) = registry.page_at(phys)?;
        Some((entry.object.clone()?, page as u64))
    });
    page.is_none_or(|(object, page)| object.begin_move(page, PhysAddr::new(phys)))
}

/// It stays where it is.
fn vt_end_move(phys: u64) {
    let page = with_registry(|registry| {
        let (entry, page) = registry.page_at(phys)?;
        Some((entry.object.clone()?, page as u64))
    });
    if let Some((object, page)) = page {
        object.end_move(page, PhysAddr::new(phys), None);
    }
}

/// Allocate an unnamed anonymous shared object and return its page snapshot.
/// Each returned page carries one creator reference. The mmap path releases
/// that reference after publishing (or abandoning) the VMA; mapping and fork
/// references are retained through the ordinary shared-frame hooks.
fn vt_create_anonymous(len: u64, out: &mut Vec<u64>) -> bool {
    let (_, frames) = match allocate_zeroed_frames(len, 0) {
        Ok(result) => result,
        Err(_) => return false,
    };
    out.clear();
    if out.try_reserve_exact(frames.len()).is_err() {
        free_phys_frames(frames);
        return false;
    }
    for &phys in &frames {
        let mut guard = ANONYMOUS_PAGES[anonymous_page_shard(phys)].refs.lock();
        let refs = guard.get_or_insert_with(BTreeMap::new);
        assert!(
            refs.insert(phys, 1).is_none(),
            "anonymous shmem frame already indexed"
        );
    }
    out.extend_from_slice(&frames);
    true
}

/// The pages of a region while the kernel uses them: they are not freed before
/// this is dropped, also when the region ends. What keeps a migration from
/// replacing them is the lock that every region of a program has from its
/// creation on: `frame_locked` refuses the move.
#[derive(Debug)]
pub struct Pinned {
    handle: u64,
    frames: Vec<u64>,
}

impl Pinned {
    /// Phys addr at `byte_offset` into the region.
    pub fn phys_at(&self, byte_offset: u64) -> Option<u64> {
        let page = usize::try_from(byte_offset / PAGE).ok()?;
        Some(self.frames.get(page)? + (byte_offset & (PAGE - 1)))
    }
}

impl Drop for Pinned {
    fn drop(&mut self) {
        let reclaim = with_registry(|registry| {
            // Only a test reset leaves no region here, or another one.
            let entry = registry.entries.get_mut(&self.handle)?;
            for (page, phys) in self.frames.iter().enumerate() {
                if entry.frames.get(page) == Some(phys) && entry.refs[page] > 0 {
                    entry.refs[page] -= 1;
                }
            }
            Some(reap_removed_entry(registry, self.handle))
        });
        reclaim.unwrap_or_default().free();
    }
}

/// Take the pages of process `pid`'s region. `None` for a bad handle and for
/// one that is not that process's.
pub fn pin(handle: u64, pid: u64) -> Option<Pinned> {
    with_registry(|registry| {
        let entry = registry
            .entries
            .get_mut(&handle)
            .filter(|e| !e.removed && e.pid == pid && e.object.is_none())?;
        for refs in &mut entry.refs {
            *refs = refs
                .checked_add(1)
                .expect("shmem mapping reference overflow");
        }
        Some(Pinned {
            handle,
            frames: entry.frames.clone(),
        })
    })
}

/// One zeroed page that the kernel shares with a program: it is freed when this
/// is dropped and the last mapping of it is gone.
#[derive(Debug)]
pub struct SharedPage(u64);

impl SharedPage {
    pub fn new() -> Result<Self, ShmemError> {
        let (_, frames) = allocate_zeroed_frames(PAGE, 0)?;
        let phys = frames[0];
        ANONYMOUS_PAGES[anonymous_page_shard(phys)]
            .refs
            .lock()
            .get_or_insert_with(BTreeMap::new)
            .insert(phys, 1);
        Ok(Self(phys))
    }

    pub fn phys(&self) -> u64 {
        self.0
    }
}

impl Drop for SharedPage {
    fn drop(&mut self) {
        let _ = vt_release_frame(self.0);
    }
}

/// The region `handle`, if its pages stay where they are.
fn fixed_region(registry: &Registry, handle: u64) -> Option<&Entry> {
    let entry = registry.entries.get(&handle)?;
    (!entry.removed && entry.object.is_none()).then_some(&**entry)
}

/// Phys addr at `byte_offset` into the region. Used by kernel-
/// side consumers (audio submit, fb blit) to translate a
/// (handle, offset) pair into a phys for DMA. Returns `None` on
/// bad handle or out-of-range offset.
pub fn phys_at(handle: u64, byte_offset: u64) -> Option<u64> {
    let g = REGISTRY.lock();
    let e = fixed_region(g.as_ref()?, handle)?;
    if byte_offset >= e.len {
        return None;
    }
    let page_idx = (byte_offset / PAGE) as usize;
    let intra = byte_offset & (PAGE - 1);
    Some(e.frames[page_idx] + intra)
}

/// Scatter-gather descriptor: one physically-contiguous run within
/// a shmem region. Drivers iterate these to build per-segment
/// device-side descriptors (virtio chained desc, NVMe PRP/SGL,
/// GPU command-buffer entries).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct SgEntry {
    pub phys: u64,
    pub len: u32,
}

/// Walk a `(handle, byte_offset, byte_len)` slice as scatter-
/// gather entries. Each entry is bounded above by `byte_len`,
/// the page boundary, and the region's end. Returns `None` if
/// the handle is unknown or `(byte_offset + byte_len)` exceeds
/// the region.
///
/// # Example
/// A 7000-byte slice starting at offset 100 of a 2-page region
/// yields two entries:
/// - `(frame0 + 100, 4096 - 100 = 3996)`
/// - `(frame1, 7000 - 3996 = 3004)`
pub fn sg_iter(handle: u64, byte_offset: u64, byte_len: u64) -> Option<SgIter> {
    let g = REGISTRY.lock();
    let e = fixed_region(g.as_ref()?, handle)?;
    let end = byte_offset.checked_add(byte_len)?;
    if end > e.len {
        return None;
    }
    Some(SgIter {
        frames: e.frames.clone(),
        cursor: byte_offset,
        remaining: byte_len,
    })
}

/// Iterator returned by [`sg_iter`]. `Iterator::Item` is one
/// `SgEntry` per contiguous page-bounded run.
#[derive(Debug)]
pub struct SgIter {
    frames: Vec<u64>,
    cursor: u64,
    remaining: u64,
}

impl Iterator for SgIter {
    type Item = SgEntry;
    fn next(&mut self) -> Option<SgEntry> {
        if self.remaining == 0 {
            return None;
        }
        let page_idx = (self.cursor / PAGE) as usize;
        let intra = self.cursor & (PAGE - 1);
        let in_page = PAGE - intra;
        let take = in_page.min(self.remaining);
        let phys = self.frames[page_idx] + intra;
        self.cursor += take;
        self.remaining -= take;
        Some(SgEntry {
            phys,
            len: take as u32,
        })
    }
}

/// Snapshot of the per-page phys list, for the syscall handler
/// that installs the user-VA mapping.
pub fn frames_of(handle: u64) -> Option<Vec<PhysAddr>> {
    let mut pages = Vec::new();
    // Room for as many pages as the region has, made with the lock free.
    let g = narf_lib::sync::lock_with_room(
        || REGISTRY.lock(),
        &mut pages,
        |registry| {
            let entry = registry.as_ref().and_then(|r| fixed_region(r, handle));
            entry.map_or(0, |e| e.frames.len())
        },
    );
    let e = fixed_region(g.as_ref()?, handle)?;
    pages.extend(e.frames.iter().copied().map(PhysAddr::new));
    drop(g);
    Some(pages)
}

/// Total length (page-rounded) of the region.
pub fn len_of(handle: u64) -> Option<u64> {
    REGISTRY
        .lock()
        .as_ref()?
        .entries
        .get(&handle)
        .filter(|e| !e.removed)
        .map(|e| e.len)
}

/// Owner pid of the region.
pub fn pid_of(handle: u64) -> Option<u64> {
    REGISTRY
        .lock()
        .as_ref()?
        .entries
        .get(&handle)
        .filter(|e| !e.removed)
        .map(|e| e.pid)
}

fn free_phys_frames(frames: Vec<u64>) {
    for phys in frames {
        narf_memory::free_frame(narf_memory::PhysFrame::new(PhysAddr::new(phys)));
    }
}

/// Reclaim unreferenced pages of a removed entry. Returns what must be
/// freed after the registry lock is released.
fn reap_removed_entry(registry: &mut Registry, handle: u64) -> Reclaim {
    let mut reclaim = Reclaim::default();
    let fully_reaped = {
        let Some(entry) = registry.entries.get_mut(&handle) else {
            return reclaim;
        };
        if !entry.removed {
            return reclaim;
        }
        if let Some(object) = entry.object.take() {
            // It has the pages itself, and each mapping has a reference to its own.
            reclaim.segments.push(Segment {
                handle,
                object,
                touched: core::mem::take(&mut entry.touched),
            });
            true
        } else {
            for page in 0..entry.frames.len() {
                if entry.frames[page] != 0 && entry.refs[page] == 0 {
                    reclaim
                        .frames
                        .push(core::mem::take(&mut entry.frames[page]));
                }
            }
            entry.frames.iter().all(|phys| *phys == 0)
        }
    };
    for phys in &reclaim.frames {
        let removed = registry.frames.remove(phys);
        debug_assert!(removed.is_some(), "reclaimed shmem frame was not indexed");
    }
    if fully_reaped {
        let entry = registry
            .entries
            .remove(&handle)
            .expect("reaped shmem entry disappeared");
        if let Some(user) = entry.locked_user {
            let charge = registry
                .locked_bytes
                .get_mut(&user)
                .expect("locked shmem entry had no user charge");
            *charge = charge
                .checked_sub(entry.len)
                .expect("shmem lock charge underflow");
            if *charge == 0 {
                registry.locked_bytes.remove(&user);
            }
        }
    }
    reclaim
}

/// Remove a region's public handle. Unmapped pages are reclaimed immediately;
/// pages in existing mappings remain alive until their last alias disappears.
pub fn destroy(handle: u64) -> bool {
    let reclaim = with_registry(|registry| {
        let entry = registry.entries.get_mut(&handle).filter(|e| !e.removed)?;
        let pid = entry.pid;
        entry.removed = true;
        registry.live = registry.live.checked_sub(1).expect("shmem live underflow");
        if let Some(handles) = registry.owners.get_mut(&pid) {
            handles.remove(&handle);
            if handles.is_empty() {
                registry.owners.remove(&pid);
            }
        }
        Some(reap_removed_entry(registry, handle))
    });
    let Some(reclaim) = reclaim else {
        return false;
    };
    reclaim.free();
    true
}

/// Destroy every region owned by `pid`. Called from the process-
/// exit observer wired in `register_initcalls`.
pub fn destroy_all_for_pid(pid: u64) -> u32 {
    let (removed, reclaim) = with_registry(|registry| {
        let handles = registry.owners.remove(&pid).unwrap_or_default();
        let removed = u32::try_from(handles.len()).unwrap_or(u32::MAX);
        let mut reclaim = Reclaim::default();
        for handle in handles {
            let entry = registry
                .entries
                .get_mut(&handle)
                .expect("shmem owner index named a missing entry");
            debug_assert!(!entry.removed);
            entry.removed = true;
            registry.live = registry.live.checked_sub(1).expect("shmem live underflow");
            reclaim.extend(reap_removed_entry(registry, handle));
        }
        (removed, reclaim)
    });
    reclaim.free();
    removed
}

/// Number of live regions — for diagnostics + tests.
pub fn count() -> usize {
    REGISTRY.lock().as_ref().map_or(0, |registry| registry.live)
}

#[doc(hidden)]
pub fn __reset_for_test() {
    // What is in it is dropped after the lock.
    let registry = core::mem::take(&mut *REGISTRY.lock());
    let mut frames: Vec<u64> = registry
        .unwrap_or_default()
        .entries
        .into_values()
        .filter(|entry| entry.object.is_none())
        .flat_map(|entry| entry.frames)
        .filter(|phys| *phys != 0)
        .collect();
    for shard in &ANONYMOUS_PAGES {
        let refs = core::mem::take(&mut *shard.refs.lock());
        if let Some(refs) = refs {
            frames.extend(refs.into_keys());
        }
    }
    free_phys_frames(frames);
    NEXT_HANDLE.store(1, Ordering::Relaxed);
}

// ── Syscall vtable ──────────────────────────────────────────────────

/// Vtable installed in `narf_userspace::handlers`. Same shape as
/// the FB vtable: each fn pointer is the kernel-side
/// implementation of one syscall.
pub fn syscall_vtable() -> &'static narf_userspace::handlers::ShmemSyscallVtable {
    use narf_userspace::handlers::ShmemSyscallVtable;
    static V: ShmemSyscallVtable = ShmemSyscallVtable {
        create: vt_create,
        create_anonymous: vt_create_anonymous,
        create_segment: vt_create_segment,
        fault: vt_fault,
        usage: vt_usage,
        policy: vt_policy,
        begin_move: vt_begin_move,
        end_move: vt_end_move,
        max_len: vt_max_len,
        len_of: vt_len_of,
        frames: vt_frames,
        destroy: vt_destroy,
        pid_of: vt_pid_of,
        owns_frame: vt_owns_frame,
        frame_position: vt_frame_position,
        frame_locked: vt_frame_locked,
        lock: vt_lock,
        unlock: vt_unlock,
        frame_refs: vt_frame_refs,
        replace_frame: vt_replace_frame,
        retain_frame: vt_retain_frame,
        release_frame: vt_release_frame,
    };
    &V
}

fn vt_max_len() -> u64 {
    MAX_SEGMENT_LEN
}

fn vt_retain_frame(phys: u64) -> bool {
    {
        let mut guard = ANONYMOUS_PAGES[anonymous_page_shard(phys)].refs.lock();
        if let Some(count) = guard.as_mut().and_then(|refs| refs.get_mut(&phys)) {
            *count = count
                .checked_add(1)
                .expect("anonymous shmem mapping reference overflow");
            return true;
        }
    }
    with_registry(|registry| {
        let Some((handle, page)) = registry.counted_page(phys) else {
            return false;
        };
        let entry = registry
            .entries
            .get_mut(&handle)
            .expect("shmem frame index named a missing entry");
        entry.refs[page] = entry.refs[page]
            .checked_add(1)
            .expect("shmem mapping reference overflow");
        true
    })
}

fn vt_release_frame(phys: u64) -> bool {
    let anonymous_release = {
        let mut guard = ANONYMOUS_PAGES[anonymous_page_shard(phys)].refs.lock();
        guard.as_mut().and_then(|refs| {
            let count = refs.get_mut(&phys)?;
            assert!(*count > 0, "anonymous shmem mapping reference underflow");
            *count -= 1;
            if *count == 0 {
                refs.remove(&phys);
                Some(true)
            } else {
                Some(false)
            }
        })
    };
    if let Some(release) = anonymous_release {
        if release {
            narf_memory::free_frame(narf_memory::PhysFrame::new(PhysAddr::new(phys)));
        }
        return true;
    }

    let (owned, reclaim) = with_registry(|registry| {
        let Some((handle, page)) = registry.counted_page(phys) else {
            return (false, Reclaim::default());
        };
        let entry = registry
            .entries
            .get_mut(&handle)
            .expect("shmem frame index named a missing entry");
        assert!(entry.refs[page] > 0, "shmem mapping reference underflow");
        entry.refs[page] -= 1;
        (true, reap_removed_entry(registry, handle))
    });
    reclaim.free();
    owned
}

fn vt_frame_position(phys: u64) -> Option<u64> {
    let registry = REGISTRY.lock();
    let (entry, page) = registry.as_ref()?.page_at(phys)?;
    // As in `allocate_zeroed_frames`.
    Some(entry.handle.wrapping_add(page as u64))
}

fn vt_owns_frame(phys: u64) -> bool {
    if ANONYMOUS_PAGES[anonymous_page_shard(phys)]
        .refs
        .lock()
        .as_ref()
        .is_some_and(|refs| refs.contains_key(&phys))
    {
        return true;
    }
    REGISTRY
        .lock()
        .as_ref()
        .is_some_and(|registry| registry.page_at(phys).is_some())
}

fn vt_frame_refs(phys: u64) -> usize {
    if let Some(&refs) = ANONYMOUS_PAGES[anonymous_page_shard(phys)]
        .refs
        .lock()
        .as_ref()
        .and_then(|refs| refs.get(&phys))
    {
        return refs as usize;
    }
    REGISTRY
        .lock()
        .as_ref()
        .and_then(|registry| {
            let (entry, page) = registry.page_at(phys)?;
            if entry.object.is_some() {
                // Without the segment's own.
                let all = narf_memory::frame::cow::count(PhysAddr::new(phys));
                return Some(all.saturating_sub(1));
            }
            entry.refs.get(page).copied()
        })
        .map_or(0, |refs| refs as usize)
}

fn vt_frame_locked(phys: u64) -> bool {
    if ANONYMOUS_PAGES[anonymous_page_shard(phys)]
        .refs
        .lock()
        .as_ref()
        .is_some_and(|refs| refs.contains_key(&phys))
    {
        return false;
    }
    REGISTRY
        .lock()
        .as_ref()
        .and_then(|registry| registry.page_at(phys))
        .is_some_and(|(entry, _)| entry.locked_user.is_some())
}

fn vt_lock(
    handle: u64,
    user_ns: u64,
    uid: u32,
    limit: u64,
    bypass: bool,
) -> Result<(), narf_userspace::handlers::ShmemLockError> {
    use narf_userspace::handlers::ShmemLockError;
    with_registry(|registry| {
        let Some(entry) = registry.entries.get(&handle).filter(|e| !e.removed) else {
            return Err(ShmemLockError::NotFound);
        };
        if entry.locked_user.is_some() {
            return Ok(());
        }
        let user = (user_ns, uid);
        let len = entry.len;
        let charged = registry.locked_bytes.get(&user).copied().unwrap_or(0);
        if !bypass && charged.saturating_add(len) > limit {
            return Err(ShmemLockError::Limit);
        }
        registry
            .entries
            .get_mut(&handle)
            .expect("checked shmem entry disappeared")
            .locked_user = Some(user);
        registry
            .locked_bytes
            .insert(user, charged.saturating_add(len));
        Ok(())
    })?;
    // `mapping_set_unevictable`.
    if let Some(object) = object_of(handle) {
        object.keep_in_memory(true);
    }
    Ok(())
}

fn vt_unlock(handle: u64) -> bool {
    let mut look_at = None;
    let unlocked = with_registry(|registry| {
        let Some(entry) = registry.entries.get_mut(&handle).filter(|e| !e.removed) else {
            return false;
        };
        let len = entry.len;
        let Some(user) = entry.locked_user.take() else {
            return true;
        };
        // `shmem_unlock_mapping` looks at every page that is in memory.
        look_at = entry.object.clone();
        narf_memory::vmstat::count_event(
            narf_memory::vmstat::VmEvent::UnevictablePgscanned,
            entry.frames.len() as u64,
        );
        let charge = registry
            .locked_bytes
            .get_mut(&user)
            .expect("locked shmem entry had no user charge");
        *charge = charge
            .checked_sub(len)
            .expect("shmem lock charge underflow");
        if *charge == 0 {
            registry.locked_bytes.remove(&user);
        }
        true
    });
    if let Some(object) = look_at {
        object.keep_in_memory(false);
        narf_memory::vmstat::count_event(
            narf_memory::vmstat::VmEvent::UnevictablePgscanned,
            object.usage(0, u64::MAX).0,
        );
    }
    unlocked
}

fn vt_replace_frame(old_phys: u64, new_phys: u64) -> bool {
    let old_shard = anonymous_page_shard(old_phys);
    let new_shard = anonymous_page_shard(new_phys);
    if old_shard == new_shard {
        let mut guard = ANONYMOUS_PAGES[old_shard].refs.lock();
        if let Some(refs) = guard.as_mut() {
            if let Some(count) = refs.remove(&old_phys) {
                assert!(
                    refs.insert(new_phys, count).is_none(),
                    "replacement anonymous shmem frame already indexed"
                );
                return true;
            }
        }
    } else if old_shard < new_shard {
        let mut old_guard = ANONYMOUS_PAGES[old_shard].refs.lock();
        if old_guard
            .as_ref()
            .is_some_and(|refs| refs.contains_key(&old_phys))
        {
            let mut new_guard = ANONYMOUS_PAGES[new_shard].refs.lock_nested(1);
            let count = old_guard
                .as_mut()
                .and_then(|refs| refs.remove(&old_phys))
                .expect("checked anonymous shmem frame disappeared");
            assert!(
                new_guard
                    .get_or_insert_with(BTreeMap::new)
                    .insert(new_phys, count)
                    .is_none(),
                "replacement anonymous shmem frame already indexed"
            );
            return true;
        }
    } else {
        let mut new_guard = ANONYMOUS_PAGES[new_shard].refs.lock();
        let mut old_guard = ANONYMOUS_PAGES[old_shard].refs.lock_nested(1);
        if let Some(count) = old_guard.as_mut().and_then(|refs| refs.remove(&old_phys)) {
            assert!(
                new_guard
                    .get_or_insert_with(BTreeMap::new)
                    .insert(new_phys, count)
                    .is_none(),
                "replacement anonymous shmem frame already indexed"
            );
            return true;
        }
    }

    with_registry(|registry| {
        let Some((handle, page)) = registry.frames.remove(&old_phys) else {
            return false;
        };
        let entry = registry
            .entries
            .get_mut(&handle)
            .expect("shmem frame index named a missing entry");
        let object = entry.object.clone();
        if object.is_some() {
            entry.touched.insert(page, new_phys);
        } else {
            let slot = entry
                .frames
                .get_mut(page)
                .expect("shmem frame index named a missing page");
            debug_assert_eq!(*slot, old_phys);
            *slot = new_phys;
        }
        registry.index(new_phys, handle, page);
        if let Some(object) = object {
            let (old, new) = (PhysAddr::new(old_phys), PhysAddr::new(new_phys));
            object.end_move(page as u64, old, Some(new));
        }
        true
    })
}

fn vt_create(pid: u64, len: u64) -> u64 {
    create(pid, len).unwrap_or(0)
}

fn vt_len_of(handle: u64) -> u64 {
    len_of(handle).unwrap_or(0)
}

fn vt_frames(handle: u64, out: &mut Vec<u64>) -> bool {
    let frames = match frames_of(handle) {
        Some(f) => f,
        None => return false,
    };
    out.clear();
    for p in frames {
        out.push(p.raw());
    }
    true
}

fn vt_destroy(handle: u64) -> bool {
    destroy(handle)
}

fn vt_pid_of(handle: u64) -> u64 {
    pid_of(handle).unwrap_or(0)
}

// ── Init wiring ─────────────────────────────────────────────────────

pub fn register_initcalls() {
    use narf_init::{InitResult, Stage};
    narf_init::register(Stage::Subsys, "shmem-syscall-vtable", || {
        narf_userspace::handlers::install_shmem_syscall_vtable(syscall_vtable());
        InitResult::Ok
    });
    // Process-exit observer: reap any shmem the dying process held.
    narf_init::register(Stage::Subsys, "shmem-exit-observer", || {
        narf_userspace::user_task::register_process_exit_observer(|pid, _tid| {
            let _ = destroy_all_for_pid(pid);
        });
        InitResult::Ok
    });
}

// Read-cap stub for future audit smokes.
#[allow(dead_code)]
fn _read_cap_demo(_c: Cap<ShmemCap, Read>) {}
#[allow(dead_code)]
fn _write_cap_demo(_c: Cap<ShmemCap, Write>) {}

// Per-crate smoke tests register against `narf-kernel-test` and
// land in the same `narf.tests` ELF section as the rest of the
// suite.
mod tests;
