// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.
// Modified 2026-12-26: separate Intel CPU backing from requester DMA addresses.

//! Per-open Intel GEM storage. Host pages are owned by the object, not its
//! handle: CPU mappings, VM bindings and submitted jobs retain the same Arc.
//! Xe-LP and Xe-LPG integrated GPUs both use system-memory objects here.
//! An iGPU object created with DRM_XE_GEM_CPU_CACHING_WC lives in pages whose
//! kernel aliases are write-combining (`narf_memory::pageattr::WcPages`, the
//! TTM `ttm_write_combined` pool): CPU writes bypass the caches, so the
//! non-snooping display and non-coherent PATs see them without CLFLUSH.

use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU64, AtomicU8, AtomicUsize, Ordering};
use narf_filesystem::dma_buf::{dma_resv_usage_rw, DmaBufObject, DmaResvFence, DmaResvUsage};
use narf_filesystem::{FsError, IoctlContext, MmapBacking};
use narf_lib::tcb_arena::TcbArc;
use narf_lib::{mutex::Mutex, sync::IrqSafeSpinLock};
use narf_memory::frame::PhysFrame;

const PAGE: u64 = 4096;
const HANDLE_BASE: u32 = 0x4000_0000;
const STORAGE_SYSTEM: u8 = 0;
const STORAGE_VRAM_VISIBLE: u8 = 1;
const STORAGE_VRAM_GPU_ONLY: u8 = 2;
// All reservation writers, including PRIME imports, and kernel CPU copies
// take this gate. Poll foreign fences/identity before it; retire references
// after it. Never retain the gate across an await or user-memory callback.
static RESERVATIONS: IrqSafeSpinLock<()> = IrqSafeSpinLock::new(());

#[path = "intel_gpu_cpu_mapping.rs"]
pub(crate) mod cpu_mapping;
#[path = "intel_gpu_gem_offsets.rs"]
mod offsets;
use offsets::MmapOffset;
#[path = "intel_gpu_gem_mapping.rs"]
mod mapping;
pub(crate) use mapping::{ExportRef, HeldRef};
#[path = "intel_gpu_gem_pages.rs"]
pub(crate) mod pages;
use pages::{PageKind, SystemPages};

#[derive(Debug)]
struct GemBacking {
    frames: narf_lib::tcb_map::TcbChunks<PhysFrame>,
    /// Write-combining system pages, in place of `frames`.
    wc: narf_lib::tcb_arena::TcbVec<narf_memory::pageattr::WcPages>,
    /// Local memory; reached by the CPU only through the LMEM BAR, after
    /// private initialization completes.
    vram: Option<crate::intel_gpu_vram::VramAllocation>,
    /// Saved Flat-CCS auxiliary metadata retained while an Alchemist VRAM
    /// object is evicted to system memory.
    ccs_backup: Option<narf_lib::tcb_arena::TcbArc<GemObject>>,
    /// A foreign dma-buf's CPU backing addresses, one per 4 KiB page, once
    /// its attachment is validated (`xe_bo_move` of a `ttm_bo_type_sg` BO). The
    /// exporter owns the memory; nothing here is freed.
    foreign: narf_lib::tcb_arena::TcbVec<u64>,
    /// The attachment's move count `foreign` was mapped at: a later move
    /// notification makes the pages stale until the import maps again.
    foreign_generation: u64,
    /// `bo->backup_obj` of a dma-buf-pinned VRAM object across system
    /// suspend ([`GemObject::backup_pinned`]): its data saved to system
    /// memory while `vram` stays reserved, until the resume copies it back.
    suspend_backup: Option<SuspendBackup>,
    /// What `frames` count in `vm_committed_as` ([`PageKind::Charged`]).
    commit: narf_memory::commit::Committed,
}

/// A pinned VRAM object's saved contents (`xe_bo_evict_pinned`): the data
/// and, on Alchemist, its Flat-CCS metadata.
#[derive(Clone, Debug)]
struct SuspendBackup {
    data: narf_lib::tcb_arena::TcbArc<GemObject>,
    ccs: Option<narf_lib::tcb_arena::TcbArc<GemObject>>,
}

pub struct GemPages<'a> {
    backing: narf_lib::sync::IrqSafeSpinLockGuard<'a, GemBacking>,
    pins: &'a [narf_memory::address_space::UserPagePin],
    wc_count: usize,
    index: usize,
    /// A purged object, or an import whose exporter moved since its pages were
    /// mapped: it has
    /// no pages until it maps again.
    stale: bool,
}

impl core::fmt::Debug for GemPages<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("GemPages")
            .field("index", &self.index)
            .finish_non_exhaustive()
    }
}

impl Iterator for GemPages<'_> {
    type Item = u64;

    fn next(&mut self) -> Option<Self::Item> {
        if self.stale {
            return None;
        }
        if !self.backing.foreign.is_empty() {
            let page = self.backing.foreign.get(self.index).copied();
            self.index += usize::from(page.is_some());
            return page;
        }
        let frame_count = self.backing.frames.len();
        if self.index < frame_count {
            let phys = self.backing.frames[self.index].start_address().raw();
            self.index += 1;
            return Some(phys);
        }
        let wc_count = self.wc_count;
        if let Some(page) = pages::wc_page(&self.backing.wc, self.index - frame_count) {
            self.index += 1;
            return Some(page.start_address().raw());
        }
        let pin_idx = self.index - frame_count - wc_count;
        if pin_idx < self.pins.len() {
            self.index += 1;
            return Some(self.pins[pin_idx].phys().raw());
        }
        let vram_idx = pin_idx - self.pins.len();
        if let Some(vram) = &self.backing.vram {
            let vram_pages = (vram.size() / PAGE) as usize;
            if vram_idx < vram_pages {
                self.index += 1;
                return Some(vram.device_address() + vram_idx as u64 * PAGE);
            }
        }
        None
    }

    /// Every page is found by its place, so none before it is looked at: the
    /// backing's lock is held, and an object is as long as a program likes.
    fn nth(&mut self, n: usize) -> Option<u64> {
        self.index = self.index.saturating_add(n);
        self.next()
    }
}

#[derive(Debug)]
pub struct GemObject {
    backing: IrqSafeSpinLock<GemBacking>,
    storage: AtomicU8,
    vram_page_sz: AtomicU64,
    preferred_vram: AtomicBool,
    migrating: Mutex<()>,
    private_staging: bool,
    /// Requester mapping owners hold placement stable through invalidation.
    dma_pins: core::sync::atomic::AtomicU32,
    /// Opted-in pending allocation quota follows the actual BO/job graph,
    /// independently of the ioctl waiter and without a back-reference cycle.
    pending_quota: IrqSafeSpinLock<Option<PendingCharge>>,
    /// USERPTR: retained caller pages instead of owned frames. Such objects
    /// have no handle, mmap offset, CPU copy path or PRIME export.
    pins: narf_lib::tcb_arena::TcbVec<narf_memory::address_space::UserPagePin>,
    /// 1 private/uninitialized, 2 clear prepared/completed, 3 CPU clear in
    /// progress, 4 published. Zero is ordinary storage. No public handle,
    /// mmap or user VM reaches states 1..3.
    ccs: AtomicU8,
    /// Made of write-combining system pages (`GemBacking::wc`).
    combined: bool,
    /// XE_BO_FLAG_SCANOUT: created for scanout, or made a framebuffer.
    scanout: AtomicBool,
    /// DRM_XE_GEM_CPU_CACHING_WC on a discrete part, whose system pages stay
    /// write-back because PCIe snoops (xe_ttm_tt_create); the object still
    /// counts as WC for XE_COH_NONE binds, as `bo->cpu_caching` does.
    wc_caching: AtomicBool,
    /// DRM_XE_GEM_CREATE_FLAG_NO_COMPRESSION: no compressed PAT binds.
    no_compression: AtomicBool,
    /// Integrated Xe2/Xe3: the flat-CCS metadata behind these pages has been
    /// zeroed (`bo->ccs_cleared`). Held across the clear so concurrent
    /// first compressed binds run it once.
    system_ccs: Mutex<bool>,
    /// Published VM bindings naming this object (Linux xe_bo_is_vm_bound).
    vm_binds: core::sync::atomic::AtomicU32,
    /// Those bindings that are not DONTNEED, and the dma-bufs of an Xe object
    /// (`bo->purgeable.willneed_count`). Changed under `backing`, as `vm_binds`.
    willneed: core::sync::atomic::AtomicU32,
    /// The [`HeldRef`]s of this object.
    held_refs: core::sync::atomic::AtomicU32,
    /// The mappings that processes made of this object and that live, with or
    /// without pages. Counted under `backing`.
    cpu_maps: core::sync::atomic::AtomicU32,
    /// A copy to another place is under way: a fault waits for it
    /// ([`GemObject::begin_move`]).
    moving: AtomicBool,
    /// Purgeable state (Linux `bo->madv_purgeable` / i915 `obj->mm.madv`):
    /// 0 WILLNEED, 1 DONTNEED, 2 PURGED. See [`GemObject::madvise_purgeable`].
    purgeable: AtomicU8,
    /// The pages that reclaim counts of this object ([`pages::count`]); changed
    /// under `backing`.
    unneeded: AtomicUsize,
    /// Made by DRM_XE_GEM_CREATE: `mmap` and a dma-buf export ask the
    /// purgeable state first, which i915's do not.
    xe: AtomicBool,
    /// `bo->pxp_key_instance`: the PXP key iteration a HWDRM object was
    /// created against (xe_pxp_key_assign); 0 for an unprotected object.
    pxp_key: core::sync::atomic::AtomicU32,
    size: u64,
    /// An i915 object that nothing has used yet: it gets its pages with the
    /// first use ([`GemObject::populate`]). Changed under `backing`.
    unpopulated: AtomicBool,
    offset: MmapOffset,
    vm_owner: Option<u64>,
    read_only: bool,
    pat_index: Option<u8>,
    /// Serializes kernel CPU copies; never forms references to mapped data.
    cpu: IrqSafeSpinLock<()>,
    /// The reservation and name every dma-buf of this object shares, and
    /// that a foreign import shares too (Linux `dma_buf->resv`).
    pub(crate) dma_buf: Arc<DmaBufObject>,
    /// Exported dma-buf attachments and their pins.
    prime: IrqSafeSpinLock<PrimeState>,
    /// DRM_XE_GEM_CREATE placed this object in VRAM only: no system
    /// placement, so `xe_bo_can_migrate(bo, XE_PL_TT)` is false.
    vram_only: AtomicBool,
    /// Another device's dma-buf imported into this open: Linux
    /// `xe_dma_buf_create_obj`'s `ttm_bo_type_sg` BO and its attachment.
    import: Option<crate::intel_gpu_prime::Import>,
}

/// The dma-buf side of an exporter object (Linux `dmabuf->attachments` and
/// `xe_bo_pin_external`'s pin count).
#[derive(Debug, Default)]
struct PrimeState {
    /// Attachments whose importer reaches this object peer-to-peer.
    peer: u32,
    /// Attachments that need system memory.
    host: u32,
    /// External (dma-buf) pins.
    pins: u32,
}

/// Where [`GemState::create_placed`] puts an object's storage. Local memory goes
/// through [`GemState::prepare_vram_class`]: only the asynchronous private-clear
/// transaction may publish it.
#[derive(Clone, Copy, Debug)]
pub(crate) enum Placement {
    /// Write-back system pages.
    System,
    /// System pages every kernel alias maps write-combining.
    SystemWc,
}

/// Linux `__access_ok` for `i915_gem_userptr_ioctl`: the range end must
/// not wrap and must not pass `TASK_SIZE_MAX` — `(1 << 47) - 4096` on
/// x86_64 (4-level paging, `arch/x86/include/asm/uaccess_64.h`) and
/// `1 << 48` on aarch64 (48-bit VA,
/// `arch/arm64/include/asm/processor.h::TASK_SIZE_MAX` with
/// `include/asm-generic/access_ok.h`), matching the DRM ioctl bridge
/// and exec-sync copies. Null passes `access_ok` itself; the caller's
/// alignment and nonzero-size checks refuse it for userptr.
fn userptr_range_ok(user_ptr: u64, user_size: u64) -> bool {
    #[cfg(not(target_arch = "aarch64"))]
    const USER_VA_LIMIT: u64 = (1 << 47) - 4096;
    #[cfg(target_arch = "aarch64")]
    const USER_VA_LIMIT: u64 = 1 << 48;
    user_ptr
        .checked_add(user_size)
        .is_some_and(|end| end <= USER_VA_LIMIT)
}

/// Holds the pages of an object, and of the exporter of an import, in place: no
/// move and no purge while it lives. Keeping an Arc alone does not prevent an
/// in-place placement move from freeing old pages.
#[derive(Debug)]
pub(crate) struct PlacementPin(Vec<narf_lib::tcb_arena::TcbArc<GemObject>>);
impl PlacementPin {
    /// Moves and purges look at the pins with `_gate` held, too.
    fn new(
        owners: Vec<narf_lib::tcb_arena::TcbArc<GemObject>>,
        _gate: &narf_lib::sync::IrqSafeSpinLockGuard<'_, ()>,
    ) -> Self {
        for object in &owners {
            object.dma_pins.fetch_add(1, Ordering::AcqRel);
        }
        Self(owners)
    }
}
impl Drop for PlacementPin {
    fn drop(&mut self) {
        for object in &self.0 {
            object.dma_pins.fetch_sub(1, Ordering::AcqRel);
        }
    }
}

/// [`GemObject::begin_move`].
struct Moving<'a>(&'a AtomicBool);
impl Drop for Moving<'_> {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

impl GemObject {
    fn storage_of(vram: &crate::intel_gpu_vram::VramAllocation) -> u8 {
        if vram.cpu_address().is_none() {
            STORAGE_VRAM_GPU_ONLY
        } else {
            STORAGE_VRAM_VISIBLE
        }
    }

    /// An object of no pages and no size, to be completed by the caller.
    fn empty(offset: MmapOffset) -> Self {
        Self {
            backing: IrqSafeSpinLock::new(GemBacking {
                frames: narf_lib::tcb_map::TcbChunks::new(),
                wc: narf_lib::tcb_arena::TcbVec::new(),
                vram: None,
                ccs_backup: None,
                foreign: narf_lib::tcb_arena::TcbVec::new(),
                foreign_generation: 0,
                suspend_backup: None,
                commit: narf_memory::commit::Committed::new(),
            }),
            storage: AtomicU8::new(STORAGE_SYSTEM),
            vram_page_sz: AtomicU64::new(PAGE),
            preferred_vram: AtomicBool::new(false),
            migrating: Mutex::new(()),
            private_staging: false,
            dma_pins: core::sync::atomic::AtomicU32::new(0),
            pending_quota: IrqSafeSpinLock::new(None),
            pins: narf_lib::tcb_arena::TcbVec::new(),
            ccs: AtomicU8::new(0),
            combined: false,
            scanout: AtomicBool::new(false),
            wc_caching: AtomicBool::new(false),
            no_compression: AtomicBool::new(false),
            system_ccs: Mutex::new(false),
            vm_binds: core::sync::atomic::AtomicU32::new(0),
            willneed: core::sync::atomic::AtomicU32::new(0),
            held_refs: core::sync::atomic::AtomicU32::new(0),
            cpu_maps: core::sync::atomic::AtomicU32::new(0),
            moving: AtomicBool::new(false),
            purgeable: AtomicU8::new(0),
            unneeded: AtomicUsize::new(0),
            xe: AtomicBool::new(false),
            pxp_key: core::sync::atomic::AtomicU32::new(0),
            size: 0,
            unpopulated: AtomicBool::new(false),
            offset,
            vm_owner: None,
            read_only: false,
            pat_index: None,
            cpu: IrqSafeSpinLock::new(()),
            dma_buf: Arc::new(DmaBufObject::new()),
            prime: IrqSafeSpinLock::new(PrimeState::default()),
            vram_only: AtomicBool::new(false),
            import: None,
        }
    }

    /// An object of cleared system `pages`.
    fn from_pages(pages: SystemPages, offset: MmapOffset) -> Self {
        let mut object = Self::empty(offset);
        object.size = pages.size();
        let (frames, wc, commit) = pages.into_parts();
        object.combined = !wc.is_empty();
        {
            let mut backing = object.backing.lock();
            backing.frames = frames;
            backing.wc = wc;
            backing.commit = commit;
        }
        object
    }

    pub(crate) fn private_system(size: u64) -> Result<narf_lib::tcb_arena::TcbArc<Self>, FsError> {
        if size == 0 || size & 4095 != 0 {
            return Err(FsError::InvalidData);
        }
        Ok(Self::staging(SystemPages::take(size, PageKind::WriteBack)?))
    }

    /// [`Self::private_system`] that waits for reclaim. Call it with no lock held.
    async fn private_system_waiting(
        size: u64,
    ) -> Result<narf_lib::tcb_arena::TcbArc<Self>, FsError> {
        if size == 0 || size & 4095 != 0 {
            return Err(FsError::InvalidData);
        }
        let pages = SystemPages::gather(size, PageKind::WriteBack).await?;
        Ok(Self::staging(pages))
    }

    fn staging(pages: SystemPages) -> narf_lib::tcb_arena::TcbArc<Self> {
        let mut object = Self::from_pages(pages, MmapOffset::NONE);
        object.private_staging = true;
        narf_lib::tcb_arena::TcbArc::new(object)
    }
    pub(crate) fn private_staging(&self) -> bool {
        self.private_staging
    }
    pub(crate) fn is_gpu_only(&self) -> bool {
        self.storage.load(Ordering::Acquire) == STORAGE_VRAM_GPU_ONLY
    }
    pub(crate) fn gpu_only_access(
        &self,
        m: &impl crate::intel_gpu_aux::MmioWindow,
    ) -> Result<(), crate::intel_gpu_gt::lnl::Error> {
        if !self.is_gpu_only() {
            return Err(crate::intel_gpu_gt::lnl::Error::Unsupported);
        }
        self.backing
            .lock()
            .vram
            .as_ref()
            .ok_or(crate::intel_gpu_gt::lnl::Error::State)?
            .smallbar_access(m)
    }
    pub(crate) fn initialization_complete(
        &self,
        fence: &crate::intel_gpu_fence::CompletionFence,
    ) -> bool {
        self.is_vram() && fence.result() == Some(Ok(())) && self.ccs.load(Ordering::Acquire) == 2
    }
    pub(crate) fn begin_gpu_vram_clear(&self) -> Result<(), FsError> {
        if !self.is_gpu_only() {
            return Err(FsError::Unsupported);
        }
        self.ccs
            .compare_exchange(1, 2, Ordering::AcqRel, Ordering::Acquire)
            .map(|_| ())
            .map_err(|_| FsError::InvalidData)
    }

    pub(crate) fn is_wc(&self) -> bool {
        self.combined
    }

    /// Created with DRM_XE_GEM_CPU_CACHING_WC on a discrete part.
    pub(crate) fn mark_wc_caching(&self) {
        self.wc_caching.store(true, Ordering::Release);
    }

    /// `bo->cpu_caching == DRM_XE_GEM_CPU_CACHING_WB`: CPU writes may sit in
    /// caches the GPU only sees through a snooping PAT. WC system pages, VRAM
    /// and discrete WC objects are not.
    pub(crate) fn cpu_caching_wb(&self) -> bool {
        !(self.is_wc() || self.is_vram() || self.wc_caching.load(Ordering::Acquire))
    }

    pub(crate) fn mark_no_compression(&self) {
        self.no_compression.store(true, Ordering::Release);
    }

    /// DRM_XE_GEM_CREATE_FLAG_NO_COMPRESSION.
    pub(crate) fn no_compression(&self) -> bool {
        self.no_compression.load(Ordering::Acquire)
    }

    /// Whether this object's flat-CCS metadata has been zeroed; see
    /// [`crate::intel_gpu_exec::prepare_system_ccs_clear`].
    pub(crate) fn system_ccs(&self) -> &Mutex<bool> {
        &self.system_ccs
    }

    /// DRM_XE_GEM_CREATE_FLAG_SCANOUT, or made a framebuffer since.
    pub(crate) fn scanout(&self) -> bool {
        self.scanout.load(Ordering::Acquire)
    }

    pub(crate) fn mark_scanout(&self) {
        self.scanout.store(true, Ordering::Release);
    }

    /// xe_pxp_key_assign: mark a new HWDRM object with the current key.
    pub(crate) fn set_pxp_key(&self, instance: u32) {
        self.pxp_key.store(instance, Ordering::Release);
    }

    /// `bo->pxp_key_instance` (xe_bo_is_protected when nonzero).
    pub(crate) fn pxp_key(&self) -> u32 {
        self.pxp_key.load(Ordering::Acquire)
    }

    /// Bound in some VM's published mapping set (Linux xe_bo_is_vm_bound).
    pub(crate) fn vm_bound(&self) -> bool {
        self.vm_binds.load(Ordering::Acquire) != 0
    }

    /// A mapping of a VM is published (`xe_vma_create`). One that needs the object
    /// and is the first to do so makes a DONTNEED object WILLNEED.
    pub(crate) fn vm_bind(&self, dontneed: bool) {
        let backing = self.backing.lock();
        self.vm_binds.fetch_add(1, Ordering::AcqRel);
        if !dontneed {
            self.willneed_get(&backing);
        }
    }

    /// A mapping of a VM goes (`xe_vma_destroy_late`). When that leaves only
    /// mappings that do not need the object, it is DONTNEED. The last one leaves
    /// the state as it is.
    pub(crate) fn vm_unbind(&self, dontneed: bool) {
        let backing = self.backing.lock();
        let _ = self
            .vm_binds
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |n| n.checked_sub(1));
        if !dontneed {
            self.willneed_put(&backing);
        }
    }

    /// The advice of one mapping changed to DONTNEED or back
    /// (`madvise_purgeable`). False for a purged object.
    pub(crate) fn vm_advise(&self, dontneed: bool) -> bool {
        let backing = self.backing.lock();
        if dontneed {
            self.willneed_put(&backing);
        } else {
            self.willneed_get(&backing);
        }
        !self.is_purged()
    }

    /// `xe_bo_willneed_get_locked`. An import belongs to its exporter, and userptr
    /// pages to the program: neither has a state.
    fn willneed_get(&self, backing: &GemBacking) {
        if self.is_imported() || self.is_userptr() {
            return;
        }
        if self.willneed.fetch_add(1, Ordering::AcqRel) == 0 {
            self.change_purgeable(backing, 1, 0);
        }
    }

    /// `xe_bo_willneed_put_locked`.
    fn willneed_put(&self, backing: &GemBacking) {
        if self.is_imported() || self.is_userptr() {
            return;
        }
        let before = self
            .willneed
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |n| n.checked_sub(1));
        if before == Ok(1) && self.vm_bound() {
            self.change_purgeable(backing, 0, 1);
        }
    }

    fn change_purgeable(&self, backing: &GemBacking, from: u8, to: u8) {
        let changed =
            self.purgeable
                .compare_exchange(from, to, Ordering::AcqRel, Ordering::Acquire);
        if changed.is_ok() {
            self.recount(backing);
        }
    }

    /// `i915_gem_madvise_ioctl` / xe purgeable-state advice: record
    /// WILLNEED (`dontneed` false) or DONTNEED and report whether the
    /// backing store is retained. DONTNEED alone purges nothing — the
    /// shrinker reclaims under
    /// allocation pressure, as Linux's purgeable shrinker does — so a
    /// DONTNEED object still reports retained until shrunk. A purged
    /// object never regains storage: WILLNEED on it reports retained
    /// false, permanently (Linux PURGED state). DONTNEED of an object that has
    /// no pages yet leaves it without for good (`i915_gem_object_truncate`).
    pub(crate) fn madvise_purgeable(&self, dontneed: bool) -> bool {
        let backing = self.backing.lock();
        let mut state = self.purgeable.load(Ordering::Acquire);
        loop {
            if state == 2 {
                return false;
            }
            let next = if dontneed && self.unpopulated.load(Ordering::Acquire) {
                2
            } else {
                u8::from(dontneed)
            };
            match self.purgeable.compare_exchange_weak(
                state,
                next,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => break,
                Err(actual) => state = actual,
            }
        }
        self.recount(&backing);
        !self.is_purged()
    }

    /// Tell reclaim how many pages it may get of this object: those of one that
    /// is not needed or purged. Called after each change of that or of the pages.
    fn recount(&self, backing: &GemBacking) {
        let needed = self.purgeable.load(Ordering::Acquire) == 0;
        let pages = backing.frames.len() + pages::wc_len(&backing.wc);
        pages::count(&self.unneeded, if needed { 0 } else { pages });
    }

    /// Whether the pages are still to come.
    fn needs_pages(&self) -> bool {
        self.unpopulated.load(Ordering::Acquire) && !self.is_purged()
    }

    /// Give an object that is used for the first time its pages
    /// (`i915_gem_object_get_pages`), charged to the caller's memory cgroup and
    /// counted in `vm_committed_as` until they go (its file has `VM_NORESERVE`). It
    /// waits for reclaim: call it with no lock held that spins.
    pub(crate) async fn populate(&self) -> Result<(), FsError> {
        if self.needs_pages() {
            self.adopt(SystemPages::gather(self.size, PageKind::Charged).await?);
        }
        Ok(())
    }

    /// [`Self::populate`] where nothing can wait: ENOMEM if there are no pages at
    /// once. Whatever looks at the pages calls it, for a use that did not.
    fn populate_now(&self) -> Result<(), FsError> {
        if self.needs_pages() {
            self.adopt(SystemPages::take(self.size, PageKind::Charged)?);
        }
        Ok(())
    }

    /// Take `pages`, unless another use was first or the object was purged.
    fn adopt(&self, pages: SystemPages) {
        let (mut frames, _, mut commit) = pages.into_parts();
        {
            let mut backing = self.backing.lock();
            if !self.is_purged() && self.unpopulated.swap(false, Ordering::AcqRel) {
                core::mem::swap(&mut backing.frames, &mut frames);
                core::mem::swap(&mut backing.commit, &mut commit);
                self.recount(&backing);
            }
        }
        pages::free_all(frames);
    }

    pub(crate) fn is_purged(&self) -> bool {
        self.purgeable.load(Ordering::Acquire) == 2
    }

    /// What Xe answers to a new use of an object that has lost its pages
    /// (EINVAL) or may lose them at any time (EBUSY).
    pub(crate) fn check_purgeable(&self) -> Result<(), FsError> {
        match self.purgeable.load(Ordering::Acquire) {
            0 => Ok(()),
            1 => Err(FsError::Busy),
            _ => Err(FsError::InvalidData),
        }
    }

    /// Created by DRM_XE_GEM_CREATE.
    pub(crate) fn mark_xe(&self) {
        self.xe.store(true, Ordering::Release);
    }

    /// `xe_gem_object_mmap` and `xe_gem_prime_export` refuse a purgeable
    /// object; i915's let it pass, and an access finds the pages gone.
    fn check_share(&self) -> Result<(), FsError> {
        if self.xe.load(Ordering::Acquire) {
            self.check_purgeable()?;
        }
        Ok(())
    }

    /// Whether nothing but its owners keeps the pages of a DONTNEED object, asked
    /// with [`RESERVATIONS`] held. Eligible is deliberately narrow: not scanout, no
    /// mapping of the kernel, no PRIME attachment or pin, no import, no USERPTR
    /// pins, no placement pin and no reservation fences. The caller additionally
    /// asks [`Self::only_held`]. A mapping of a VM does not matter
    /// (`xe_bo_move_notify` unbinds it): the tables of a job are its own, and it
    /// pins the object before it looks at the pages, so a later one finds none. Nor
    /// does one of a process, which loses its pages before the object does
    /// ([`cpu_mapping::unmap`]). CPU access of a purged object is refused by
    /// [`Self::range`], a fault by [`cpu_mapping::fault`]. Allocates nothing.
    fn may_purge(&self) -> bool {
        if self.scanout()
            || self.dma_pins.load(Ordering::Acquire) != 0
            || self.is_imported()
            || self.is_userptr()
            || self.private_staging
            || cpu_mapping::is_held(self)
        {
            return false;
        }
        {
            let prime = self.prime.lock();
            if prime.peer != 0 || prime.host != 0 || prime.pins != 0 {
                return false;
            }
        }
        !self.dma_buf.resv.is_busy(dma_resv_usage_rw(true))
    }

    /// Whether all references to `this` are [`HeldRef`]s and published mappings of
    /// VMs, but for `own` ones of the caller, who holds the lock of its backing.
    /// Whoever got the pages in that lock before it had a reference and has it still,
    /// as long as it uses them. Whoever comes later finds a purged object.
    fn only_held(
        this: &narf_lib::tcb_arena::TcbArc<Self>,
        _backing: &GemBacking,
        own: usize,
    ) -> bool {
        let counted = || {
            this.vm_binds.load(Ordering::Acquire) as usize
                + this.held_refs.load(Ordering::Acquire) as usize
        };
        let held = counted();
        narf_lib::tcb_arena::TcbArc::strong_count(this) == held + own && counted() == held
    }

    /// Mark a DONTNEED object of system pages purged, if nothing uses them, or find
    /// that it was before and still has some. From here on nobody gets a page of it,
    /// and WILLNEED reports that the contents are gone. [`Self::give_back`] frees
    /// them. `own` as for [`Self::only_held`].
    fn begin_purge(this: &narf_lib::tcb_arena::TcbArc<Self>, own: usize) -> bool {
        match this.purgeable.load(Ordering::Acquire) {
            1 => {}
            2 => return this.unneeded.load(Ordering::Acquire) != 0,
            _ => return false,
        }
        // As for a move: no job gets its fence or its pin on the object meanwhile.
        let _reservation = RESERVATIONS.lock();
        if !this.may_purge() {
            return false;
        }
        let backing = this.backing.lock();
        backing.vram.is_none()
            && backing.foreign.is_empty()
            && !(backing.frames.is_empty() && backing.wc.is_empty())
            && Self::only_held(this, &backing, own)
            && this
                .purgeable
                .compare_exchange(1, 2, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
    }

    /// Free `target` of the pages of a purged object or, where they are combined,
    /// up to a piece of them more. Says how many. None as long as a process still
    /// maps one: reclaim comes back. Call it with no lock held.
    fn give_back(&self, target: usize) -> usize {
        /// Pages taken for one hold of the lock.
        const STEP: usize = 64;
        if cpu_mapping::has_active_aliases(self) {
            // i915_gem_object_truncate, ttm_bo_unmap_virtual.
            cpu_mapping::unmap(self);
            if cpu_mapping::has_active_aliases(self) {
                return 0;
            }
        }
        let mut freed = 0;
        while freed < target {
            let mut taken = [None; STEP];
            let mut piece = None;
            {
                let mut backing = self.backing.lock();
                for slot in taken.iter_mut().take(target - freed) {
                    let Some(frame) = backing.frames.pop() else {
                        break;
                    };
                    *slot = Some(frame);
                }
                if taken[0].is_none() {
                    piece = backing.wc.pop();
                }
                // i915_gem_object_truncate: the pages leave the shmem file.
                let left = backing.commit.pages().min(backing.frames.len() as u64);
                backing.commit.settle(left);
                self.recount(&backing);
            }
            let before = freed;
            for frame in taken.into_iter().flatten() {
                narf_memory::frame::free_frame(frame);
                freed += 1;
            }
            // Its pages become write-back again as it is dropped.
            freed += piece.map_or(0, |piece| piece.len());
            if freed == before {
                break;
            }
        }
        freed
    }

    /// Give up the local memory of a DONTNEED object that would have to move out
    /// of it, instead of a copy of what nobody needs (`xe_bo_move` with
    /// `xe_ttm_bo_purge`). `None`: it is needed, or in use. Busy: it is purged, but
    /// a process maps it until another try.
    fn purge_vram(&self, allow_scanout: bool) -> Result<Option<Released>, FsError> {
        {
            let _reservation = RESERVATIONS.lock();
            let _cpu = self.cpu.lock();
            let backing = self.backing.lock();
            let used = backing.vram.is_none()
                || !self.idle(true)
                || self.dma_pins.load(Ordering::Acquire) != 0
                || (!allow_scanout && self.scanout())
                || cpu_mapping::is_held(self);
            let marked = !used
                && self
                    .purgeable
                    .compare_exchange(1, 2, Ordering::AcqRel, Ordering::Acquire)
                    .is_ok();
            if !marked && !self.is_purged() {
                return Ok(None);
            }
            if used {
                return Err(FsError::Busy);
            }
        }
        if cpu_mapping::has_active_aliases(self) {
            // xe_bo_trigger_rebind, ttm_bo_unmap_virtual.
            cpu_mapping::unmap(self);
        }
        let _reservation = RESERVATIONS.lock();
        let _cpu = self.cpu.lock();
        let mut backing = self.backing.lock();
        if self.dma_pins.load(Ordering::Acquire) != 0 || cpu_mapping::has_active_aliases(self) {
            return Err(FsError::Busy);
        }
        let vram = backing.vram.take();
        let ccs = backing.ccs_backup.take();
        self.storage.store(STORAGE_SYSTEM, Ordering::Release);
        self.vram_page_sz.store(PAGE, Ordering::Release);
        Ok(Some(Released {
            ccs,
            vram,
            frames: narf_lib::tcb_map::TcbChunks::new(),
        }))
    }

    /// Whether faults wait for a copy of this object to another place.
    fn is_moving(&self) -> bool {
        self.moving.load(Ordering::Acquire)
    }

    /// Have faults wait until the returned guard is dropped (Linux holds the
    /// reservation). The caller holds `migrating`, and looks at the aliases after
    /// this: a fault that was first is counted there.
    fn begin_move(&self) -> Moving<'_> {
        self.moving.store(true, Ordering::Release);
        Moving(&self.moving)
    }

    /// Whether a process maps this object, with or without a page of it. Such an
    /// object stays where the CPU reaches it.
    fn cpu_mapped(&self) -> bool {
        self.cpu_maps.load(Ordering::Acquire) != 0
    }

    /// Make device writes visible to CPU reads: CLFLUSH evicts any stale
    /// line of a write-back page; write-combining pages are never cached.
    pub(crate) fn sync_for_cpu_read(&self) -> bool {
        self.publish_for_device()
    }

    /// A VM-private USERPTR object over `pins`, which stay the caller's memory.
    pub(crate) fn from_user_pins(
        pins: narf_lib::tcb_arena::TcbVec<narf_memory::address_space::UserPagePin>,
        vm: u64,
    ) -> Result<narf_lib::tcb_arena::TcbArc<Self>, FsError> {
        let size = (pins.len() as u64)
            .checked_mul(PAGE)
            .filter(|size| *size != 0)
            .ok_or(FsError::InvalidData)?;
        let mut object = Self::empty(MmapOffset::NONE);
        object.size = size;
        object.pins = pins;
        object.vm_owner = Some(vm);
        Ok(narf_lib::tcb_arena::TcbArc::new(object))
    }

    /// An i915 USERPTR object over `pins`, which stay the caller's memory.
    pub(crate) fn from_userptr_pins(
        pins: narf_lib::tcb_arena::TcbVec<narf_memory::address_space::UserPagePin>,
        read_only: bool,
    ) -> Result<narf_lib::tcb_arena::TcbArc<Self>, FsError> {
        let size = (pins.len() as u64)
            .checked_mul(PAGE)
            .filter(|size| *size != 0)
            .ok_or(FsError::InvalidData)?;
        let mut object = Self::empty(MmapOffset::NONE);
        object.size = size;
        object.pins = pins;
        object.read_only = read_only;
        object.vm_owner = None;
        Ok(narf_lib::tcb_arena::TcbArc::new(object))
    }

    pub(crate) fn is_read_only(&self) -> bool {
        self.read_only
    }

    #[allow(dead_code)]
    pub(crate) fn set_pat_index(&mut self, pat: u8) {
        self.pat_index = Some(pat);
    }

    #[allow(dead_code)]
    pub(crate) fn pat_index(&self) -> Option<u8> {
        self.pat_index
    }

    pub(crate) fn is_userptr(&self) -> bool {
        !self.pins.is_empty()
    }

    /// Device-memory pages carry the PPGTT DM bit and a VRAM address.
    pub(crate) fn is_vram(&self) -> bool {
        self.storage.load(Ordering::Acquire) != STORAGE_SYSTEM
    }

    pub(crate) fn in_vram_pool(&self, pool: &crate::intel_gpu_vram::Vram) -> bool {
        self.backing
            .lock()
            .vram
            .as_ref()
            .is_some_and(|vram| vram.pool_is_ref(pool))
    }
    pub(crate) fn vram_pool(
        &self,
    ) -> Option<narf_lib::tcb_arena::TcbArc<crate::intel_gpu_vram::Vram>> {
        self.backing
            .lock()
            .vram
            .as_ref()
            .map(|vram| vram.pool().clone())
    }
    #[cfg(feature = "kernel-test")]
    pub(crate) fn has_ccs_backup(&self) -> bool {
        self.backing.lock().ccs_backup.is_some()
    }
    pub(crate) fn preferred_vram(&self) -> bool {
        self.preferred_vram.load(Ordering::Acquire)
    }
    pub(crate) fn set_preferred_vram(&self) {
        self.preferred_vram.store(true, Ordering::Release);
    }
    pub(crate) fn is_evictable(&self, allow_scanout: bool) -> bool {
        if !self.is_vram()
            || self.vm_owner.is_some()
            || self.private_staging
            || self.is_userptr()
            || self.is_wc()
        {
            return false;
        }
        if !allow_scanout && self.scanout() {
            return false;
        }
        if self.externally_pinned() || self.restore_pending() || !self.idle(true) {
            return false;
        }
        if self.purgeable.load(Ordering::Acquire) != 0 {
            // It is not copied, and loses the mappings of processes with its pages.
            return !cpu_mapping::is_held(self);
        }
        !cpu_mapping::has_active_aliases(self)
    }

    /// Record a VRAM-only DRM_XE_GEM_CREATE placement (no system bit).
    pub(crate) fn mark_vram_only(&self) {
        self.vram_only.store(true, Ordering::Release);
    }
    /// Linux `xe_bo_can_migrate(bo, XE_PL_TT)`: the creation placements
    /// include system memory. It is a property of the placement list, not of
    /// the current placement: an evicted VRAM-only object still answers no.
    /// An imported (`ttm_bo_type_sg`) object never migrates.
    pub(crate) fn can_migrate_to_system(&self) -> bool {
        !self.vram_only.load(Ordering::Acquire) && self.import.is_none()
    }
    /// A foreign device's dma-buf imported into this open.
    pub(crate) fn is_imported(&self) -> bool {
        self.import.is_some()
    }
    pub(crate) fn import(&self) -> Option<&crate::intel_gpu_prime::Import> {
        self.import.as_ref()
    }
    /// The exporter object and card a re-export of this import names: Linux
    /// `drm_gem_prime_handle_to_dmabuf` returns `import_attach->dmabuf`.
    pub(crate) fn prime_origin(&self) -> Option<(u32, narf_lib::tcb_arena::TcbArc<GemObject>)> {
        self.import
            .as_ref()
            .map(|import| (import.card(), import.exporter_object().clone()))
    }
    /// Validated attachment backing is installed (see `GemBacking::foreign`)
    /// and no move notification has made it stale since. A consuming requester
    /// still needs its own DMA mapping.
    pub(crate) fn import_mapped(&self) -> bool {
        let backing = self.backing.lock();
        !backing.foreign.is_empty() && self.import_current(backing.foreign_generation)
    }
    fn import_current(&self, generation: u64) -> bool {
        self.import
            .as_ref()
            .is_some_and(|import| import.attachment().current(generation))
    }
    /// Install an import's backing at the attachment's move count
    /// `generation`; it must cover the object. A move notified since that
    /// validation refuses with `WouldBlock`: the caller validates again. Checked
    /// under the backing lock that [`Self::pages`] reads under, so a
    /// notification either precedes the check or makes the installed pages
    /// stale.
    pub(crate) fn install_import_pages(
        &self,
        pages: Vec<u64>,
        generation: u64,
    ) -> Result<(), FsError> {
        if self.import.is_none() || pages.len() as u64 * PAGE != self.size {
            return Err(FsError::InvalidData);
        }
        let mut foreign = narf_lib::tcb_arena::TcbVec::new();
        foreign
            .try_reserve_exact(pages.len())
            .map_err(|_| FsError::OutOfMemory)?;
        foreign.extend(pages);
        let stale = {
            let mut backing = self.backing.lock();
            if !self.import_current(generation) {
                return Err(FsError::WouldBlock);
            }
            backing.foreign_generation = generation;
            core::mem::replace(&mut backing.foreign, foreign)
        };
        drop(stale);
        Ok(())
    }
    /// `xe_dma_buf_attach` / `xe_dma_buf_detach` on this exporter object.
    pub(crate) fn prime_attach(&self, peer2peer: bool) {
        let mut prime = self.prime.lock();
        if peer2peer {
            prime.peer += 1;
        } else {
            prime.host += 1;
        }
    }
    pub(crate) fn prime_detach(&self, peer2peer: bool) {
        let mut prime = self.prime.lock();
        let count = if peer2peer {
            &mut prime.peer
        } else {
            &mut prime.host
        };
        *count = count.checked_sub(1).expect("balanced dma-buf attachment");
    }
    /// Pinned by a dma-buf importer (`xe_bo_pin_external`).
    pub(crate) fn externally_pinned(&self) -> bool {
        self.dma_pins.load(Ordering::Acquire) != 0 || self.prime.lock().pins != 0
    }
    /// The CPU (and PCI bus) address of a wholly CPU-visible VRAM object
    /// through the LMEM BAR; `None` for system memory or any nonvisible part
    /// (`xe_ttm_vram_mgr_alloc_sgt` refuses `used_visible_size < size`).
    pub(crate) fn lmem_bar_address(&self) -> Option<u64> {
        self.backing.lock().vram.as_ref()?.cpu_address()
    }

    /// `xe_dma_buf_pin`'s placement rules, then `xe_bo_pin_external`.
    /// VRAM stays only while every attachment of the buffer is
    /// peer-to-peer; otherwise an unpinned object migrates to system memory
    /// first (`xe_bo_migrate(bo, XE_PL_TT)`, here the eviction copy job). An
    /// object already pinned in VRAM refuses a system-memory pin (EINVAL,
    /// "Can't migrate pinned bo for dma-buf pin"). NARF has no display pin
    /// count, so a VRAM scanout object counts as pinned. Pins exclude
    /// eviction and migration until [`Self::unpin_external`]. A CPU-mapped
    /// object migrates only with `mapped_moves` ([`Self::evict_locked`]).
    pub(crate) async fn pin_external(
        this: &narf_lib::tcb_arena::TcbArc<Self>,
        backend: &dyn crate::intel_gpu_user::UserBackend,
        epoch: Option<u64>,
        mapped_moves: bool,
    ) -> Result<(), FsError> {
        let _migrating = this.migrating.lock().await;
        let (allow_vram, pinned) = {
            let prime = this.prime.lock();
            (prime.host == 0, prime.pins != 0)
        };
        let pinned = pinned || (this.scanout() && this.is_vram());
        if pinned && this.is_vram() && !allow_vram {
            return Err(FsError::InvalidData);
        }
        if !allow_vram && this.is_vram() {
            // xe_bo_migrate: -EINVAL without a system placement.
            if !this.can_migrate_to_system() {
                return Err(FsError::InvalidData);
            }
            let epoch = epoch.ok_or(FsError::NoDevice)?;
            // TTM waits for the object's fences before the move; the NARF
            // eviction copy requires an idle object.
            this.wait_idle(true, None).await?;
            GemObject::evict_locked(this, backend, epoch, false, mapped_moves).await?;
        }
        this.prime.lock().pins += 1;
        Ok(())
    }
    /// `xe_bo_unpin_external`.
    pub(crate) fn unpin_external(&self) {
        let mut prime = self.prime.lock();
        prime.pins = prime.pins.checked_sub(1).expect("balanced dma-buf pin");
    }
    /// `xe_dma_buf_map`'s placement step for an unpinned (dynamic)
    /// attachment, under the lock every move of this object takes (Linux
    /// holds the reservation): an importer without peer-to-peer needs system
    /// memory (`xe_bo_migrate(bo, XE_PL_TT)`, which notifies the dynamic
    /// importers first), while a peer takes the object where it is (NARF's
    /// `xe_bo_validate` keeps the current placement). A pinned object is not
    /// moved (`xe_bo_is_pinned` skips the migration). The returned guard
    /// holds the placement while the caller builds its table. A CPU-mapped
    /// object migrates only with `mapped_moves`.
    pub(crate) async fn validate_for_dma_buf<'a>(
        this: &'a narf_lib::tcb_arena::TcbArc<Self>,
        backend: &dyn crate::intel_gpu_user::UserBackend,
        epoch: Option<u64>,
        peer2peer: bool,
        mapped_moves: bool,
    ) -> Result<narf_lib::mutex::MutexGuard<'a, ()>, FsError> {
        let placement = this.migrating.lock().await;
        let pinned = this.externally_pinned() || (this.scanout() && this.is_vram());
        if !peer2peer && this.is_vram() && !pinned {
            if !this.can_migrate_to_system() {
                return Err(FsError::Unsupported);
            }
            let epoch = epoch.ok_or(FsError::NoDevice)?;
            this.wait_idle(true, None).await?;
            GemObject::evict_locked(this, backend, epoch, false, mapped_moves).await?;
        }
        Ok(placement)
    }
    /// `xe_bo_migrate(bo, XE_PL_TT)` for CPU reads of an export
    /// (`xe_dma_buf_begin_cpu_access`), under the lock every move takes:
    /// `Ok(true)` once a VRAM object moved to system memory (its dynamic
    /// importers notified first and its CPU mappings retired, so they fault
    /// in the new pages), `Ok(false)` when it already is in system memory. A
    /// pinned object is -EBUSY (`xe_bo_is_pinned`; a VRAM scanout object
    /// counts as pinned), one without a system placement -EINVAL
    /// (`xe_bo_can_migrate`), and a move the eviction copy cannot make keeps
    /// its error. A CPU-mapped object moves only with `mapped_moves` (its
    /// mappings then follow it, [`Self::evict_mapped`]), else `Busy`. The
    /// object stays where it was on any error.
    pub(crate) async fn migrate_for_cpu_access(
        this: &narf_lib::tcb_arena::TcbArc<Self>,
        backend: &dyn crate::intel_gpu_user::UserBackend,
        epoch: Option<u64>,
        mapped_moves: bool,
    ) -> Result<bool, FsError> {
        let _placement = this.migrating.lock().await;
        if !this.is_vram() {
            return Ok(false);
        }
        if this.externally_pinned() || this.scanout() {
            return Err(FsError::Busy);
        }
        if !this.can_migrate_to_system() {
            return Err(FsError::InvalidData);
        }
        let epoch = epoch.ok_or(FsError::NoDevice)?;
        // TTM waits for the object's fences before the move; the NARF
        // eviction copy requires an idle object.
        this.wait_idle(true, None).await?;
        GemObject::evict_locked(this, backend, epoch, false, mapped_moves).await?;
        Ok(true)
    }
    /// A suspend backup awaits [`Self::restore_pinned`]: until then the VRAM
    /// holds nothing of this object's (S3 lost it), so no CPU access,
    /// mapping, scanout, move or GPU use may reach it first.
    pub(crate) fn restore_pending(&self) -> bool {
        self.backing.lock().suspend_backup.is_some()
    }
    /// The bytes of `pool` a suspend backup of this object saved.
    pub(crate) fn suspend_saved_bytes(&self, pool: &crate::intel_gpu_vram::Vram) -> u64 {
        let backing = self.backing.lock();
        match (&backing.suspend_backup, &backing.vram) {
            (Some(_), Some(vram)) if vram.pool_is_ref(pool) => vram.size(),
            _ => 0,
        }
    }
    /// `xe_bo_evict_pinned` at system suspend for a VRAM object a dma-buf
    /// importer pins (`xe->pinned.late.external`): copy its data (and DG2
    /// Flat-CCS) into a new system backup with the eviction copy and keep
    /// the VRAM allocation, so [`Self::restore_pinned`] puts it back in the
    /// same placement. The importers keep their tables. Returns the VRAM
    /// bytes saved: 0 for anything else, and the existing backup's size when
    /// an earlier suspend's backup was never restored (it still holds the
    /// data). Busy work or a live CPU alias refuses: S3 loses the BAR
    /// contents a process would still see.
    pub(crate) async fn backup_pinned(
        this: &narf_lib::tcb_arena::TcbArc<Self>,
        backend: &dyn crate::intel_gpu_user::UserBackend,
        epoch: u64,
    ) -> Result<u64, FsError> {
        let _migrating = this.migrating.lock().await;
        if !this.is_vram() || !this.externally_pinned() {
            return Ok(0);
        }
        let (requires_ccs, bytes) = {
            let backing = this.backing.lock();
            let Some(vram) = &backing.vram else {
                return Ok(0);
            };
            if backing.suspend_backup.is_some() {
                return Ok(vram.size());
            }
            (vram.requires_ccs_clear(), vram.size())
        };
        let _moving = this.begin_move();
        if !this.idle(true) || cpu_mapping::has_active_aliases(this) {
            return Err(FsError::Busy);
        }
        let data = GemObject::private_system(this.size)?;
        let ccs = if requires_ccs {
            let ccs_bytes = ((this.size / 256).div_ceil(PAGE) * PAGE).max(PAGE);
            Some(GemObject::private_system(ccs_bytes)?)
        } else {
            None
        };
        let request = crate::intel_gpu_exec::copy::CopyRequest::for_migration(
            this.clone(),
            data.clone(),
            ccs.clone(),
            this.size,
        )?;
        let fence = backend.copy_objects(request, epoch).await?;
        if fence.wait().await.is_err() {
            return Err(crate::intel_gpu_user::io_error());
        }
        {
            // As the eviction swap: no writer may have overtaken the copy.
            let _reservation = RESERVATIONS.lock();
            if !this.idle(true) {
                return Err(FsError::Busy);
            }
            this.backing.lock().suspend_backup = Some(SuspendBackup { data, ccs });
        }
        Ok(bytes)
    }
    /// `xe_bo_restore_pinned`: copy a suspend backup back into this
    /// object's unchanged VRAM allocation (data and DG2 Flat-CCS), then drop
    /// it. Returns whether a backup was restored.
    pub(crate) async fn restore_pinned(
        this: &narf_lib::tcb_arena::TcbArc<Self>,
        backend: &dyn crate::intel_gpu_user::UserBackend,
        epoch: u64,
    ) -> Result<bool, FsError> {
        let _migrating = this.migrating.lock().await;
        let backup = { this.backing.lock().suspend_backup.clone() };
        let Some(backup) = backup else {
            return Ok(false);
        };
        let request = crate::intel_gpu_exec::copy::CopyRequest::for_migration(
            backup.data.clone(),
            this.clone(),
            backup.ccs.clone(),
            this.size,
        )?;
        let fence = backend.copy_objects(request, epoch).await?;
        if fence.wait().await.is_err() {
            return Err(crate::intel_gpu_user::io_error());
        }
        let restored = this.backing.lock().suspend_backup.take();
        drop(restored);
        Ok(true)
    }
    /// Drop a suspend backup whose VRAM never lost power (the suspend was
    /// refused after the save): the VRAM still holds the data.
    pub(crate) async fn discard_backup(&self) {
        let _migrating = self.migrating.lock().await;
        let backup = self.backing.lock().suspend_backup.take();
        drop(backup);
    }
    pub(crate) fn vram_page_size(&self) -> u64 {
        self.vram_page_sz.load(Ordering::Acquire)
    }
    pub(crate) fn begin_ccs_clear(&self) -> Result<(), FsError> {
        if !self
            .backing
            .lock()
            .vram
            .as_ref()
            .is_some_and(|v| v.requires_ccs_clear())
        {
            return Err(FsError::Unsupported);
        }
        self.ccs
            .compare_exchange(1, 2, Ordering::AcqRel, Ordering::Acquire)
            .map(|_| ())
            .map_err(|_| FsError::InvalidData)
    }

    /// Retain a private Xe2-style object for bounded CPU initialization.
    /// DG2 must use the trusted GPU data/flat-CCS clear instead.
    pub(crate) fn begin_cpu_vram_clear(
        this: &narf_lib::tcb_arena::TcbArc<Self>,
    ) -> Result<CpuVramClear, FsError> {
        if this.is_gpu_only()
            || this
                .backing
                .lock()
                .vram
                .as_ref()
                .is_none_or(|v| v.requires_ccs_clear())
        {
            return Err(FsError::Unsupported);
        }
        this.ccs
            .compare_exchange(1, 3, Ordering::AcqRel, Ordering::Acquire)
            .map_err(|_| FsError::InvalidData)?;
        Ok(CpuVramClear {
            object: this.clone(),
            next: 0,
            fence: narf_lib::tcb_arena::TcbArc::new(crate::intel_gpu_fence::CompletionFence::new()),
        })
    }

    pub fn size(&self) -> u64 {
        self.size
    }

    /// The object's fake mmap offset (`drm_vma_node_offset_addr`), unique
    /// across opens.
    pub(crate) fn mmap_start(&self) -> u64 {
        self.offset.start()
    }

    pub(crate) fn vm_owner(&self) -> Option<u64> {
        self.vm_owner
    }

    pub fn pages(&self) -> GemPages<'_> {
        let backing = self.backing.lock();
        let stale = self.is_purged()
            || self.import.is_some() && !self.import_current(backing.foreign_generation);
        let wc_count = pages::wc_len(&backing.wc);
        GemPages {
            backing,
            pins: &self.pins,
            wc_count,
            index: 0,
            stale,
        }
    }

    /// An empty list with room for the object's pages. [`Self::pages`] holds
    /// the backing's lock, under which a list for an object of the caller's
    /// size cannot be grown.
    fn page_list_buffer<T>(&self) -> Result<Vec<T>, FsError> {
        let pages = usize::try_from(self.size.div_ceil(PAGE)).map_err(|_| FsError::OutOfMemory)?;
        let mut list = Vec::new();
        list.try_reserve_exact(pages)
            .map_err(|_| FsError::OutOfMemory)?;
        Ok(list)
    }

    /// [`Self::pages`], as a list.
    pub(crate) fn page_list(&self) -> Result<Vec<u64>, FsError> {
        self.populate_now()?;
        let mut list = self.page_list_buffer()?;
        // An object has no more pages than its size says.
        let room = list.capacity();
        list.extend(self.pages().take(room));
        Ok(list)
    }

    /// `count` pages of [`Self::pages`] from the one numbered `first`, or as many
    /// as there are.
    pub(crate) fn page_range(&self, first: u64, count: u64) -> Result<Vec<u64>, FsError> {
        let first = usize::try_from(first).map_err(|_| FsError::InvalidData)?;
        let count = usize::try_from(count).map_err(|_| FsError::OutOfMemory)?;
        self.populate_now()?;
        let mut list = Vec::new();
        list.try_reserve_exact(count)
            .map_err(|_| FsError::OutOfMemory)?;
        // No more than there is room for: the backing's lock is held.
        list.extend(self.pages().skip(first).take(count));
        Ok(list)
    }

    /// What a [`PlacementPin`] of this object holds.
    fn placement_owners(
        this: &narf_lib::tcb_arena::TcbArc<Self>,
    ) -> Vec<narf_lib::tcb_arena::TcbArc<Self>> {
        let mut owners = alloc::vec![this.clone()];
        if let Some(import) = &this.import {
            owners.push(import.exporter_object().clone());
        }
        owners
    }

    pub(crate) fn pin_placement(this: &narf_lib::tcb_arena::TcbArc<Self>) -> PlacementPin {
        let owners = Self::placement_owners(this);
        PlacementPin::new(owners, &RESERVATIONS.lock())
    }

    /// A private requester mapping of system/WC/USERPTR backing. The list
    /// owns this object, so failed invalidation retains the backing and pins.
    /// CPU readers continue using `pages`/the WC or USERPTR CPU view.
    /// Identity-mode peer BAR imports retain their existing direct resource
    /// addresses and masks; translated resource mapping remains unsupported.
    pub(crate) fn map_system_for_device(
        this: &narf_lib::tcb_arena::TcbArc<Self>,
        dma: &narf_io::DmaDevice,
    ) -> Result<Arc<narf_io::sg::PageList>, FsError> {
        // The size is the caller's, so this comes before any lock.
        this.populate_now()?;
        let mut pages: Vec<narf_memory::PhysAddr> = this.page_list_buffer()?;
        let room = pages.capacity();
        let owners = Self::placement_owners(this);
        let pin = {
            // Placement commits also take RESERVATIONS and check dma_pins.
            // Pin before releasing it; snapshot/map/invalidate outside it.
            let reservation = RESERVATIONS.lock();
            if this.is_vram()
                || (narf_io::iommu::mode() == narf_io::iommu::IommuMode::PerDomain
                    && this
                        .import
                        .as_ref()
                        .is_some_and(|import| import.exporter_object().is_vram()))
            {
                return Err(FsError::Unsupported);
            }
            PlacementPin::new(owners, &reservation)
        };
        // The pages of an import can be installed anew at any time, so they come
        // in one go; all others stay, and the lock is not held for long.
        let step = if this.is_imported() {
            room
        } else {
            room.min(4096)
        };
        loop {
            let found = pages.len();
            let left = step.min(room - found);
            pages.extend(
                this.pages()
                    .skip(found)
                    .take(left)
                    .map(narf_memory::PhysAddr::new),
            );
            if pages.len() == found || pages.len() == room {
                break;
            }
        }
        if pages.len() as u64 * PAGE != this.size || pages.is_empty() {
            return Err(FsError::WouldBlock);
        }
        let list =
            narf_io::sg::PageList::new(pages, this.size as usize, narf_lib::id::DomainId::DRIVER_2)
                .map_err(|_| FsError::InvalidData)?
                .with_owner(alloc::boxed::Box::new(pin));
        dma.map_pages(Arc::new(list))
            .map_err(|_| FsError::OutOfMemory)
    }

    /// i915 render-class reader (upper bits) and writer (lower bits).
    pub fn busy(&self) -> u32 {
        let snapshot = self.dma_buf.resv.snapshot();
        if snapshot.has_fences(DmaResvUsage::Write) {
            0x10001
        } else if snapshot.has_fences(DmaResvUsage::Read) {
            0x10000
        } else {
            0
        }
    }

    pub(crate) fn idle(&self, write: bool) -> bool {
        self.dma_buf
            .resv
            .fences(dma_resv_usage_rw(write))
            .is_empty()
    }

    /// Wait without holding any IRQ-safe guard or restarting a relative
    /// timeout. A terminal reset releases reservations just like completion.
    pub(crate) async fn wait_idle(
        &self,
        write: bool,
        deadline: Option<u64>,
    ) -> Result<(), FsError> {
        loop {
            if self.idle(write) {
                return Ok(());
            }
            let now = narf_time::monotonic_ns();
            if deadline.is_some_and(|deadline| now >= deadline) {
                return Err(FsError::TimedOut);
            }
            let delay = deadline.map_or(100_000, |end| (end - now).min(100_000));
            narf_time::SleepUntil::new(narf_time::Deadline::after_ns(delay).as_instant()).await;
        }
    }

    /// IMPORT_SYNC_FILE: descriptor lookup and all foreign fence callbacks
    /// precede the common CPU/GPU admission lock; mutation is one batch.
    pub(crate) fn import_fences(
        &self,
        fences: Vec<TcbArc<dyn narf_filesystem::DrmFence>>,
        write: bool,
    ) {
        if fences.is_empty() {
            return;
        }
        let usage = if write {
            DmaResvUsage::Write
        } else {
            DmaResvUsage::Read
        };
        let prepared: Vec<_> = fences
            .into_iter()
            .map(|fence| (DmaResvFence::new(fence), usage))
            .collect();
        let snapshot = self.dma_buf.resv.snapshot();
        let retired = {
            let _gate = RESERVATIONS.lock();
            self.dma_buf.resv.add_prepared(&snapshot, &prepared)
        };
        drop(retired);
    }

    pub(crate) fn publish_for_device(&self) -> bool {
        if self.is_wc() {
            // Nothing is cached; order earlier write-combining stores.
            wc_fence();
            return true;
        }
        let backing = self.backing.lock();
        crate::intel_gpu_gtt::publish_system_pages(backing.frames.iter())
            && crate::intel_gpu_gtt::publish_system_phys(self.pins.iter().map(|pin| pin.phys()))
    }

    /// Whether the CPU or a copy may use `len` bytes from `offset`: EINVAL
    /// outside the object, EFAULT once it was purged, whose size outlives its
    /// pages (`i915_gem_object_get_pages`). Whoever holds the object keeps
    /// the shrinker off it, so the answer stays true for as long.
    pub fn range(&self, offset: u64, len: usize) -> Result<(), FsError> {
        self.bounds(offset, len)?;
        if len != 0 && self.is_purged() {
            return Err(FsError::BadAddress);
        }
        Ok(())
    }

    /// Whether `len` bytes from `offset` are inside an object the CPU may
    /// see. This is all an i915 `mmap` asks: the first access looks for the
    /// pages.
    fn bounds(&self, offset: u64, len: usize) -> Result<(), FsError> {
        if self.is_userptr() || matches!(self.ccs.load(Ordering::Acquire), 1..=3) {
            return Err(FsError::InvalidData);
        }
        // A foreign import's pages belong to the exporter (or are a peer
        // BAR): no kernel copy or CPU alias reaches them through the import.
        // Its mmap maps the exporter's object instead (`mapping_object`).
        if self.is_imported() {
            return Err(FsError::Unsupported);
        }
        if offset
            .checked_add(len as u64)
            .is_none_or(|end| end > self.size)
        {
            return Err(FsError::InvalidData);
        }
        Ok(())
    }

    /// Relative mapping used by PRIME exports as well as GEM mmap offsets.
    pub fn backing(
        this: &narf_lib::tcb_arena::TcbArc<Self>,
        offset: u64,
        len: usize,
    ) -> Result<MmapBacking, FsError> {
        cpu_mapping::backing(this.clone(), offset, len)
    }

    /// CPU physical frames, including BAR addresses for LMEM. GPU `pages()`
    /// deliberately uses device-local addresses instead and cannot supply
    /// the CPU alias census. All zero for a purged object, which has none.
    fn cpu_frames(&self, offset: u64, len: usize) -> Result<Vec<u64>, FsError> {
        if self.is_gpu_only() || self.private_staging {
            return Err(FsError::Unsupported);
        }
        // The BAR holds nothing of a pinned export until its resume restore.
        if self.restore_pending() {
            return Err(FsError::WouldBlock);
        }
        if len == 0 || offset % PAGE != 0 {
            return Err(FsError::InvalidData);
        }
        self.bounds(offset, len)?;
        self.populate_now()?;
        let pages =
            (offset / PAGE) as usize..(offset / PAGE) as usize + len.div_ceil(PAGE as usize);
        let mut frames = Vec::new();
        frames
            .try_reserve_exact(pages.len())
            .map_err(|_| FsError::OutOfMemory)?;
        if self.is_purged() {
            frames.resize(pages.len(), 0);
            return Ok(frames);
        }
        let backing = self.backing.lock();
        if let Some(vram) = &backing.vram {
            // LMEM BAR frames, write-combining as Linux's VRAM mmap.
            let base = vram.cpu_address().ok_or(FsError::Unsupported)?;
            frames.extend(pages.map(|page| base + page as u64 * PAGE));
        } else {
            drop(backing);
            frames.extend(self.pages().skip(pages.start).take(pages.len()));
        }
        Ok(frames)
    }

    pub fn read(&self, offset: u64, bytes: &mut [u8]) -> Result<(), FsError> {
        if self.is_gpu_only() {
            return Err(FsError::Unsupported);
        }
        self.range(offset, bytes.len())?;
        self.populate_now()?;
        if self.restore_pending() {
            return Err(FsError::WouldBlock);
        }
        let snapshot = self.dma_buf.resv.snapshot();
        let _reservation = RESERVATIONS.lock();
        if !snapshot.is_current() || snapshot.has_fences(dma_resv_usage_rw(false)) {
            return Err(FsError::WouldBlock);
        }
        let _guard = self.cpu.lock();
        let pool = self.vram_pool();
        // The LMEM BAR does not decode while the GT owner has the function
        // runtime-suspended; callers that may resume it hold a wakeref first.
        let _bar = match &pool {
            Some(pool) => Some(pool.cpu_access().ok_or(FsError::Busy)?),
            None => None,
        };
        let backing = self.backing.lock();
        if backing
            .vram
            .as_ref()
            .is_some_and(|v| v.cpu_address().is_none())
        {
            return Err(FsError::Unsupported);
        }
        let vram_virt = backing.vram.as_ref().and_then(|v| v.kernel_virt());
        if backing.vram.is_some() && vram_virt.is_none() {
            return Err(FsError::Unsupported);
        }
        let frame = |page: usize| {
            if self.is_wc() {
                pages::wc_page(&backing.wc, page)
            } else {
                backing.frames.get(page).copied()
            }
        };
        for (i, byte) in bytes.iter_mut().enumerate() {
            let at = offset + i as u64;
            if let Some(base) = vram_virt {
                // SAFETY: range checked; the allocation's WC alias is live.
                *byte = unsafe { core::ptr::read_volatile((base + at) as *const u8) };
                continue;
            }
            if self.is_userptr() {
                let pin = &self.pins[(at / PAGE) as usize];
                let base = pin.phys().kernel_ptr::<u8>();
                // SAFETY: userptr pages remain pinned and mapped into kernel direct map; volatile access tolerates concurrent mappings.
                *byte = unsafe { core::ptr::read_volatile(base.add((at % PAGE) as usize)) };
                continue;
            }
            let base = frame((at / PAGE) as usize)
                .ok_or(FsError::BadAddress)?
                .start_address()
                .kernel_ptr::<u8>();
            // SAFETY: range checked; raw volatile access also tolerates concurrent
            // device/user mappings without creating aliased Rust references.
            *byte = unsafe { core::ptr::read_volatile(base.add((at % PAGE) as usize)) };
        }
        Ok(())
    }

    /// Privileged, passive crash observation of a retained system-memory
    /// mapping. Unlike CPU access admission this must not wait on the job's
    /// own unfinished reservation fence or clean/invalidate caches. The caller
    /// selects only coherent/WC mappings and renews current D0/wake/authority
    /// before each page. VRAM needs independent BAR-access proof and is refused.
    pub(crate) fn diagnostic_read(
        &self,
        offset: u64,
        bytes: &mut [u8],
        access: &mut dyn FnMut() -> bool,
    ) -> bool {
        if self.is_vram()
            || self.is_imported()
            || offset % PAGE != 0
            || bytes.is_empty()
            || bytes.len() > 16384
            || bytes.len() % PAGE as usize != 0
            || offset
                .checked_add(bytes.len() as u64)
                .is_none_or(|end| end > self.size)
        {
            return false;
        }
        for (index, output) in bytes.chunks_exact_mut(PAGE as usize).enumerate() {
            if !access() {
                bytes.fill(0);
                return false;
            }
            let page = (offset / PAGE) as usize + index;
            if self.is_userptr() {
                let Some(pin) = self.pins.get(page) else {
                    bytes.fill(0);
                    return false;
                };
                pin.copy_into(0, output);
                continue;
            }
            let Some(phys) = self.pages().nth(page) else {
                bytes.fill(0);
                return false;
            };
            let base = narf_memory::PhysAddr::new(phys).kernel_ptr::<u8>();
            core::sync::atomic::fence(Ordering::Acquire);
            for (i, byte) in output.iter_mut().enumerate() {
                // SAFETY: this object owns/pins the selected host frame for
                // the complete snapshot. Raw volatile reads form no aliased
                // Rust references to concurrently user/device-mapped data.
                *byte = unsafe { core::ptr::read_volatile(base.add(i)) };
            }
        }
        if !access() {
            bytes.fill(0);
            return false;
        }
        core::sync::atomic::fence(Ordering::Acquire);
        true
    }

    pub fn write(&self, offset: u64, bytes: &[u8]) -> Result<(), FsError> {
        if self.is_gpu_only() {
            return Err(FsError::Unsupported);
        }
        if self.is_read_only() {
            return Err(FsError::PermissionDenied);
        }
        if self.restore_pending() {
            return Err(FsError::WouldBlock);
        }
        self.range(offset, bytes.len())?;
        self.populate_now()?;
        let snapshot = self.dma_buf.resv.snapshot();
        let _reservation = RESERVATIONS.lock();
        if !snapshot.is_current() || snapshot.has_fences(dma_resv_usage_rw(true)) {
            return Err(FsError::WouldBlock);
        }
        self.store(offset, bytes)
    }

    /// Store `bytes`, which lie inside the object, where the object lies now.
    fn store(&self, offset: u64, bytes: &[u8]) -> Result<(), FsError> {
        let _guard = self.cpu.lock();
        let pool = self.vram_pool();
        let _bar = match &pool {
            Some(pool) => Some(pool.cpu_access().ok_or(FsError::Busy)?),
            None => None,
        };
        let backing = self.backing.lock();
        if backing
            .vram
            .as_ref()
            .is_some_and(|v| v.cpu_address().is_none())
        {
            return Err(FsError::Unsupported);
        }
        let vram_virt = backing.vram.as_ref().and_then(|v| v.kernel_virt());
        if backing.vram.is_some() && vram_virt.is_none() {
            return Err(FsError::Unsupported);
        }
        let frame = |page: usize| {
            if self.is_wc() {
                pages::wc_page(&backing.wc, page)
            } else {
                backing.frames.get(page).copied()
            }
        };
        let mut done = 0;
        while done < bytes.len() {
            let at = offset + done as u64;
            let left = bytes.len() - done;
            // Where `at` lies, and how many bytes from there lie together.
            let (to, run) = if let Some(base) = vram_virt {
                ((base + at) as *mut u8, left)
            } else {
                let page = (at / PAGE) as usize;
                let phys = if self.is_userptr() {
                    self.pins[page].phys()
                } else {
                    frame(page).ok_or(FsError::BadAddress)?.start_address()
                };
                let within = (at % PAGE) as usize;
                // SAFETY: `within` is less than the page's size.
                let to = unsafe { phys.kernel_mut_ptr::<u8>().add(within) };
                (to, left.min(PAGE as usize - within))
            };
            // SAFETY: the range was checked. The allocation's WC alias is live,
            // userptr pages remain pinned, and the frames are the object's
            // own; all are mapped by the kernel. `run` ends in the same page,
            // or allocation. The raw copy forms no reference to memory that
            // others may have mapped.
            unsafe { core::ptr::copy_nonoverlapping(bytes.as_ptr().add(done), to, run) };
            done += run;
        }
        if self.is_wc() || backing.vram.is_some() {
            // Write-combining stores are weakly ordered: drain them before a
            // later submission or fence publishes the bytes.
            wc_fence();
        }
        Ok(())
    }

    fn swap_to_system(
        this: &narf_lib::tcb_arena::TcbArc<Self>,
        staging: &narf_lib::tcb_arena::TcbArc<Self>,
        ccs_backup: Option<narf_lib::tcb_arena::TcbArc<GemObject>>,
        allow_scanout: bool,
    ) -> Result<u64, FsError> {
        let released = {
            let _reservation = RESERVATIONS.lock();
            let _cpu = this.cpu.lock();
            let mut backing = this.backing.lock();
            if backing.vram.is_none() {
                return Ok(0);
            }
            if !this.idle(true)
                || this.dma_pins.load(Ordering::Acquire) != 0
                || staging.dma_pins.load(Ordering::Acquire) != 0
                || (!allow_scanout && this.scanout())
                || cpu_mapping::has_active_aliases(this)
            {
                return Err(FsError::Busy);
            }
            this.exchange_for_system(&mut backing, staging, ccs_backup)
        };
        drop(released);
        Ok(this.size)
    }

    /// The placement swap of an eviction, under the caller's reservation,
    /// CPU and backing locks: `staging`'s system frames
    /// become this object's, and the VRAM allocation, frames and Flat-CCS
    /// backup it gave up are returned, to be released after the locks. It
    /// neither allocates nor frees.
    fn exchange_for_system(
        &self,
        backing: &mut GemBacking,
        staging: &GemObject,
        ccs_backup: Option<narf_lib::tcb_arena::TcbArc<GemObject>>,
    ) -> Released {
        // `staging` was made for this move, so nobody holds its lock and wants
        // this object's.
        let mut staging_backing = staging.backing.lock_nested(1);
        let new_frames = core::mem::take(&mut staging_backing.frames);
        drop(staging_backing);
        let vram = backing.vram.take();
        let frames = core::mem::replace(&mut backing.frames, new_frames);
        let ccs = backing.ccs_backup.take();
        backing.ccs_backup = ccs_backup;
        self.recount(backing);
        self.storage.store(STORAGE_SYSTEM, Ordering::Release);
        self.vram_page_sz.store(PAGE, Ordering::Release);
        Released { ccs, vram, frames }
    }

    /// `ttm_bo_handle_move_mem` of a VRAM object a process has mmapped
    /// (`xe_bo_migrate(bo, XE_PL_TT)` on a PRIME path): Linux takes the CPU
    /// translations away (`ttm_bo_unmap_virtual`), copies on the GPU and
    /// faults the new pages in (`xe_bo_cpu_fault`). NARF's revocation
    /// transaction cannot await a GPU copy, so the move runs inside it with
    /// every CPU alias frozen: the bytes are copied through the LMEM BAR's
    /// kernel mapping into new system frames, the placement is swapped and
    /// every alias is rebound to the new frames
    /// ([`cpu_mapping::relocate`]). Dynamic importers are notified first, as
    /// for any move. Refused (`Busy`, nothing moved): a DG2 object whose
    /// Flat-CCS metadata a CPU copy cannot carry, a closed BAR (runtime
    /// suspend), work on the object, a pin or scanout, or any refusal of the
    /// relocation. `Ok(None)`: the CPU mapping went away meanwhile; the
    /// caller moves the object as an unmapped one.
    fn evict_mapped(
        this: &narf_lib::tcb_arena::TcbArc<Self>,
        allow_scanout: bool,
    ) -> Result<Option<u64>, FsError> {
        let pool = {
            let backing = this.backing.lock();
            let Some(vram) = &backing.vram else {
                return Ok(Some(0));
            };
            if vram.requires_ccs_clear() || vram.kernel_virt().is_none() {
                return Err(FsError::Busy);
            }
            vram.pool().clone()
        };
        let _bar = pool.cpu_access().ok_or(FsError::Busy)?;
        // Any reservation change after this sample refuses the commit: no
        // GPU job may write the VRAM while the CPU copies it.
        let generation = this.dma_buf.resv.generation();
        if !this.idle(true) || this.externally_pinned() || (!allow_scanout && this.scanout()) {
            return Err(FsError::Busy);
        }
        let staging = GemObject::private_system(this.size)?;
        let new = staging.page_list()?;
        // xe_bo_move_notify: dynamic importers drop their mappings first.
        this.dma_buf.invalidate_mappings();
        let mut released = None;
        let moved = cpu_mapping::relocate(this, &new, &mut || {
            let _reservation = RESERVATIONS.lock();
            if this.dma_buf.resv.generation() != generation
                || this.externally_pinned()
                || (!allow_scanout && this.scanout())
            {
                return Err(FsError::Busy);
            }
            let _cpu = this.cpu.lock();
            let mut backing = this.backing.lock();
            let source = backing
                .vram
                .as_ref()
                .and_then(|vram| vram.kernel_virt())
                .ok_or(FsError::Busy)?;
            {
                // Nobody else has it yet.
                let staging_backing = staging.backing.lock_nested(1);
                for (index, frame) in staging_backing.frames.iter().enumerate() {
                    let from = (source + index as u64 * PAGE) as *const u64;
                    let to = frame.start_address().kernel_mut_ptr::<u64>();
                    for word in 0..(PAGE / 8) as usize {
                        // SAFETY: the visible allocation's WC alias and the
                        // staging frame are both live, page-sized and owned
                        // here; every CPU alias is frozen and the
                        // reservation is unchanged, so nothing else writes
                        // either while they are copied.
                        unsafe {
                            core::ptr::write_volatile(
                                to.add(word),
                                core::ptr::read_volatile(from.add(word)),
                            )
                        };
                    }
                }
            }
            released = Some(this.exchange_for_system(&mut backing, &staging, None));
            Ok(())
        })?;
        // The VRAM is released only once no CPU alias names it.
        drop(released);
        Ok(moved.then_some(this.size))
    }

    /// Evict an idle VRAM object to newly allocated system frames using
    /// `backend.copy_objects`. On Alchemist (`DG2`), saves Flat-CCS metadata
    /// alongside the data so a subsequent migration back to VRAM restores it.
    pub(crate) async fn evict_to_system(
        this: &narf_lib::tcb_arena::TcbArc<Self>,
        backend: &dyn crate::intel_gpu_user::UserBackend,
        epoch: u64,
        allow_scanout: bool,
    ) -> Result<u64, FsError> {
        let _migrating = this.migrating.lock().await;
        GemObject::evict_locked(this, backend, epoch, allow_scanout, false).await
    }

    /// [`Self::evict_to_system`] under the caller's `migrating` guard. A
    /// dma-buf pin holds the placement (`xe_bo_migrate` -EBUSY). A live CPU
    /// mapping refuses the move (`Busy`) unless `mapped_moves`, which moves
    /// it with its mappings ([`Self::evict_mapped`]).
    async fn evict_locked(
        this: &narf_lib::tcb_arena::TcbArc<Self>,
        backend: &dyn crate::intel_gpu_user::UserBackend,
        epoch: u64,
        allow_scanout: bool,
        mapped_moves: bool,
    ) -> Result<u64, FsError> {
        if !this.is_vram() {
            return Ok(0);
        }
        if this.vm_owner.is_some() || this.private_staging || this.is_userptr() || this.is_wc() {
            return Err(FsError::Unsupported);
        }
        // A suspend backup not yet restored holds the data, not the VRAM.
        if (!allow_scanout && this.scanout())
            || this.externally_pinned()
            || this.restore_pending()
            || !this.idle(true)
        {
            return Err(FsError::Busy);
        }
        if this.purgeable.load(Ordering::Acquire) != 0 {
            // xe_bo_move_notify, as below.
            this.dma_buf.invalidate_mappings();
            if let Some(released) = this.purge_vram(allow_scanout)? {
                drop(released);
                return Ok(this.size);
            }
        }
        let _moving = this.begin_move();
        match cpu_mapping::retire_object(this) {
            Err(FsError::Busy) if mapped_moves => {
                if let Some(bytes) = GemObject::evict_mapped(this, allow_scanout)? {
                    return Ok(bytes);
                }
                cpu_mapping::retire_object(this)?;
            }
            result => result?,
        }
        // xe_bo_move_notify: dynamic importers drop their mappings before
        // the move (dma_buf_invalidate_mappings). Their submitted work is in
        // the shared reservation, which the swap finds idle or refuses.
        this.dma_buf.invalidate_mappings();
        let requires_ccs = {
            let backing = this.backing.lock();
            let Some(vram) = &backing.vram else {
                return Ok(0);
            };
            vram.requires_ccs_clear()
        };
        let staging = GemObject::private_system_waiting(this.size).await?;
        let ccs_backup = if requires_ccs {
            let ccs_bytes = ((this.size / 256).div_ceil(PAGE) * PAGE).max(PAGE);
            Some(GemObject::private_system_waiting(ccs_bytes).await?)
        } else {
            None
        };
        let request = crate::intel_gpu_exec::copy::CopyRequest::for_migration(
            this.clone(),
            staging.clone(),
            ccs_backup.clone(),
            this.size,
        )?;
        let fence = backend.copy_objects(request, epoch).await?;
        if fence.wait().await.is_err() {
            return Err(crate::intel_gpu_user::io_error());
        }
        GemObject::swap_to_system(this, &staging, ccs_backup, allow_scanout)
    }

    fn swap_to_vram(
        this: &narf_lib::tcb_arena::TcbArc<Self>,
        target: &narf_lib::tcb_arena::TcbArc<Self>,
        pool: &narf_lib::tcb_arena::TcbArc<crate::intel_gpu_vram::Vram>,
    ) -> Result<(), FsError> {
        let (old_frames, old_ccs) = {
            let _reservation = RESERVATIONS.lock();
            let _cpu = this.cpu.lock();
            let mut backing = this.backing.lock();
            if backing.vram.is_some() {
                return Ok(());
            }
            if !this.idle(true)
                || this.is_purged()
                || this.dma_pins.load(Ordering::Acquire) != 0
                || cpu_mapping::has_active_aliases(this)
                // Mapped since the target was chosen.
                || (target.is_gpu_only() && this.cpu_mapped())
            {
                return Err(FsError::Busy);
            }
            // Nobody else has the target yet.
            let vram = target
                .backing
                .lock_nested(1)
                .vram
                .take()
                .ok_or(FsError::InvalidData)?;
            let storage = Self::storage_of(&vram);
            backing.vram = Some(vram);
            this.storage.store(storage, Ordering::Release);
            this.vram_page_sz.store(pool.page_size(), Ordering::Release);
            this.ccs.store(4, Ordering::Release);
            let old_frames = core::mem::take(&mut backing.frames);
            let old_ccs = backing.ccs_backup.take();
            this.recount(&backing);
            (old_frames, old_ccs)
        };
        drop(old_ccs);
        pages::free_all(old_frames);
        pool.track(this);
        Ok(())
    }

    /// Migrate a system-backed object (including an evicted VRAM object with
    /// retained Flat-CCS metadata) back into `pool`.
    pub(crate) async fn migrate_to_vram(
        this: &narf_lib::tcb_arena::TcbArc<Self>,
        backend: &dyn crate::intel_gpu_user::UserBackend,
        pool: &narf_lib::tcb_arena::TcbArc<crate::intel_gpu_vram::Vram>,
        visible: bool,
        epoch: u64,
    ) -> Result<(), FsError> {
        let _migrating = this.migrating.lock().await;
        if this.is_vram() {
            return if this.in_vram_pool(pool) {
                Ok(())
            } else {
                Err(FsError::InvalidData)
            };
        }
        if this.vm_owner.is_some()
            || this.private_staging
            || this.is_userptr()
            || this.is_wc()
            || this.is_imported()
            // xe_gpuvm_validate: a purged object gets no storage again.
            || this.is_purged()
        {
            return Err(FsError::Unsupported);
        }
        if this.size == 0 || this.size % pool.page_size() != 0 {
            return Err(FsError::InvalidData);
        }
        if this.externally_pinned() || !this.idle(true) {
            return Err(FsError::Busy);
        }
        let _moving = this.begin_move();
        cpu_mapping::retire_object(this)?;
        // xe_bo_move_notify, as for eviction.
        this.dma_buf.invalidate_mappings();
        // One that a process maps stays where the CPU reaches it.
        let visible = visible || this.cpu_mapped();
        let ccs_backup = this.backing.lock().ccs_backup.clone();
        let allocation = crate::intel_gpu_vram::Vram::allocate_class(pool, this.size, visible)?;
        let target_storage = Self::storage_of(&allocation);
        let mut target_obj = Self::empty(MmapOffset::NONE);
        target_obj.private_staging = true;
        target_obj.size = this.size;
        target_obj.backing.lock().vram = Some(allocation);
        target_obj.storage.store(target_storage, Ordering::Release);
        target_obj
            .vram_page_sz
            .store(pool.page_size(), Ordering::Release);
        target_obj.ccs.store(4, Ordering::Release);
        let target = narf_lib::tcb_arena::TcbArc::new(target_obj);
        let request = crate::intel_gpu_exec::copy::CopyRequest::for_migration(
            this.clone(),
            target.clone(),
            ccs_backup,
            this.size,
        )?;
        let fence = backend.copy_objects(request, epoch).await?;
        if fence.wait().await.is_err() {
            return Err(crate::intel_gpu_user::io_error());
        }
        GemObject::swap_to_vram(this, &target, pool)
    }
}

/// SFENCE: retire this CPU's write-combining buffers.
fn wc_fence() {
    core::sync::atomic::fence(Ordering::SeqCst);
    #[cfg(target_arch = "x86_64")]
    // SAFETY: SFENCE has no memory operands or preconditions.
    unsafe {
        core::arch::asm!("sfence", options(nostack, preserves_flags))
    };
}

#[path = "intel_gpu_gem_async.rs"]
mod object_async;
pub(crate) use object_async::reserve_gpu_mixed;

/// Atomic all-or-nothing conflict check followed by publication of the job's
/// terminal fence on every leaf. Read-only jobs may overlap; writes are
/// exclusive. The caller retains the residency graph until signalling it.
pub(crate) fn reserve_gpu(
    objects: &[(narf_lib::tcb_arena::TcbArc<GemObject>, bool)],
    completion: &narf_lib::tcb_arena::TcbArc<crate::intel_gpu_fence::CompletionFence>,
) -> Result<(), FsError> {
    let prepared = DmaResvFence::new(crate::intel_gpu_fence::CompletionFence::as_drm_fence(
        completion,
    ));
    let snapshots: Vec<_> = objects
        .iter()
        .map(|(object, _)| object.dma_buf.resv.snapshot())
        .collect();
    if snapshots
        .iter()
        .zip(objects)
        .any(|(snapshot, (_, write))| snapshot.has_fences(dma_resv_usage_rw(*write)))
    {
        return Err(FsError::WouldBlock);
    }
    // As many as the submission names, so allocated before the gate.
    let mut retired = Vec::with_capacity(objects.len());
    {
        let _gate = RESERVATIONS.lock();
        if snapshots.iter().any(|snapshot| !snapshot.is_current()) {
            return Err(FsError::WouldBlock);
        }
        for ((object, write), snapshot) in objects.iter().zip(&snapshots) {
            retired.push(object.dma_buf.resv.add_prepared(
                snapshot,
                &[(
                    prepared.clone(),
                    if *write {
                        DmaResvUsage::Write
                    } else {
                        DmaResvUsage::Read
                    },
                )],
            ));
        }
    }
    drop(retired);
    Ok(())
}

/// Xe GPU clients supply explicit ordering. Imported READ/WRITE fences do not
/// create hidden GPU dependencies; every terminal fence still excludes CPU IO.
pub(crate) fn reserve_gpu_explicit(
    objects: &[(narf_lib::tcb_arena::TcbArc<GemObject>, bool)],
    completion: &narf_lib::tcb_arena::TcbArc<crate::intel_gpu_fence::CompletionFence>,
) {
    let prepared = DmaResvFence::new(crate::intel_gpu_fence::CompletionFence::as_drm_fence(
        completion,
    ));
    let snapshots: Vec<_> = objects
        .iter()
        .map(|(object, _)| object.dma_buf.resv.snapshot())
        .collect();
    // As many as the submission names, so allocated before the gate.
    let mut retired = Vec::with_capacity(objects.len());
    {
        let _gate = RESERVATIONS.lock();
        for ((object, write), snapshot) in objects.iter().zip(&snapshots) {
            retired.push(object.dma_buf.resv.add_prepared(
                snapshot,
                &[(
                    prepared.clone(),
                    if *write {
                        DmaResvUsage::Write
                    } else {
                        DmaResvUsage::Read
                    },
                )],
            ));
        }
    }
    drop(retired);
}

/// What a placement swap gave up, released once no lock is held: the
/// Flat-CCS backup, then the VRAM allocation, then the frames.
struct Released {
    ccs: Option<narf_lib::tcb_arena::TcbArc<GemObject>>,
    vram: Option<crate::intel_gpu_vram::VramAllocation>,
    frames: narf_lib::tcb_map::TcbChunks<PhysFrame>,
}

impl Drop for Released {
    fn drop(&mut self) {
        drop(self.ccs.take());
        drop(self.vram.take());
        pages::free_all(core::mem::take(&mut self.frames));
    }
}

impl Drop for GemObject {
    fn drop(&mut self) {
        let (frames, vram, ccs_backup) = {
            let mut backing = self.backing.lock();
            let frames = core::mem::take(&mut backing.frames);
            self.recount(&backing);
            (frames, backing.vram.take(), backing.ccs_backup.take())
        };
        drop(ccs_backup);
        drop(vram);
        pages::free_all(frames);
    }
}

#[derive(Debug, Default)]
struct PendingTotals {
    count: usize,
    bytes: u64,
}
#[derive(Debug)]
struct PendingBudget {
    totals: IrqSafeSpinLock<PendingTotals>,
}
impl Default for PendingBudget {
    fn default() -> Self {
        Self {
            totals: IrqSafeSpinLock::new(PendingTotals::default()),
        }
    }
}
#[derive(Debug)]
struct PendingCharge {
    budget: narf_lib::tcb_arena::TcbArc<PendingBudget>,
    size: u64,
    active: bool,
}
impl Drop for PendingCharge {
    fn drop(&mut self) {
        if self.active {
            let mut totals = self.budget.totals.lock();
            totals.count = totals.count.checked_sub(1).expect("private GEM count");
            totals.bytes = totals
                .bytes
                .checked_sub(self.size)
                .expect("private GEM bytes");
        }
    }
}

#[derive(Debug)]
struct Handles {
    next: u32,
    /// Objects that a VM, a process or another holder still had when their handle
    /// was closed. Reclaim finds them here.
    closed: narf_lib::tcb_map::TcbChunks<narf_lib::tcb_arena::TcbWeak<GemObject>>,
    objects: narf_lib::tcb_map::TcbMap<u32, HeldRef>,
    reserved: narf_lib::tcb_map::TcbMap<u32, u64>,
}

#[derive(Debug)]
pub struct GemState {
    handles: narf_lib::tcb_arena::TcbArc<pages::HandleTable>,
    /// Reclaim knows the table ([`pages::register`]).
    registered: AtomicBool,
    pending_budget: IrqSafeSpinLock<Option<narf_lib::tcb_arena::TcbArc<PendingBudget>>>,
}

impl Default for GemState {
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for GemState {
    fn drop(&mut self) {
        // Before reclaim forgets the table: a reference that it holds just now
        // must not be the one that frees the objects.
        let objects = core::mem::take(&mut self.handles.lock().objects);
        drop(objects);
        if *self.registered.get_mut() {
            pages::unregister(&self.handles);
        }
    }
}

impl GemState {
    pub fn new() -> Self {
        Self {
            pending_budget: IrqSafeSpinLock::new(None),
            handles: narf_lib::tcb_arena::TcbArc::new(IrqSafeSpinLock::new(Handles {
                next: HANDLE_BASE,
                closed: narf_lib::tcb_map::TcbChunks::new(),
                objects: narf_lib::tcb_map::TcbMap::new(),
                reserved: narf_lib::tcb_map::TcbMap::new(),
            })),
            registered: AtomicBool::new(false),
        }
    }

    /// Called only under handles, so published↔pending transfer and every
    /// other writer use the same admission order. Object retirement can only
    /// reduce pending totals, and never takes handles in the inverse order.
    /// Linux i915/xe impose no per-open object-count or byte cap: GEM
    /// create rounds the size, refuses zero, and otherwise fails only on
    /// allocation or region exhaustion (`i915_gem_create`,
    /// `xe_bo_create`). The bounds that remain here are memory
    /// ([`pages`]), the VRAM pool, and handle exhaustion. Pending small-BAR
    /// publications keep their accounting so publication transfers exactly
    /// once, but it no longer gates admission.
    fn capacity(&self, _handles: &Handles, _size: u64) -> bool {
        true
    }
    fn charge_pending(&self, size: u64) -> Result<PendingCharge, FsError> {
        // Allocate prospective metadata before taking any IRQ-safe guard.
        let prospective = narf_lib::tcb_arena::TcbArc::new(PendingBudget::default());
        let handles = self.handles.lock();
        let budget = {
            let mut slot = self.pending_budget.lock();
            slot.get_or_insert_with(|| prospective.clone()).clone()
        };
        let mut totals = budget.totals.lock();
        totals.count += 1;
        totals.bytes += size;
        drop(totals);
        drop(handles);
        Ok(PendingCharge {
            budget,
            size,
            active: true,
        })
    }

    /// Fixture entry to the purgeable shrinker, which production runs
    /// only under same-open allocation pressure.
    #[cfg(feature = "kernel-test")]
    pub(crate) fn fixture_shrink_purgeable(&self) -> u64 {
        pages::shrink_open(&self.handles, usize::MAX) as u64 * PAGE
    }

    #[cfg(feature = "kernel-test")]
    pub(crate) fn fixture_pending_usage(&self) -> (usize, u64) {
        let _handles = self.handles.lock();
        let slot = self.pending_budget.lock();
        slot.as_ref().map_or((0, 0), |budget| {
            let totals = budget.totals.lock();
            (totals.count, totals.bytes)
        })
    }

    /// Have reclaim look at the objects of this open, from its first one on.
    fn register(&self) -> Result<(), FsError> {
        if self.registered.swap(true, Ordering::AcqRel) {
            return Ok(());
        }
        pages::register(&self.handles)
            .inspect_err(|_| self.registered.store(false, Ordering::Release))
    }

    /// The next handle, for an object that is still to be reported to the
    /// caller. No lookup finds it before [`Self::publish`].
    fn reserve_handle(&self) -> Result<u32, FsError> {
        let mut handles = self.handles.lock();
        let handle = handles.next;
        handles.next = handle.checked_add(1).ok_or(FsError::OutOfMemory)?;
        Ok(handle)
    }

    /// Give back a [`Self::reserve_handle`] that came to nothing. It is the
    /// next one again unless another was made meanwhile.
    fn return_handle(&self, handle: u32) {
        let mut handles = self.handles.lock();
        if handles.next == handle + 1 {
            handles.next = handle;
        }
    }

    fn publish(
        &self,
        handle: u32,
        object: narf_lib::tcb_arena::TcbArc<GemObject>,
    ) -> Result<(), FsError> {
        let object = HeldRef::new(object);
        self.handles.lock().objects.insert(handle, object);
        Ok(())
    }

    /// `drm_gem_handle_create` and the copy of its result to the caller:
    /// `report` writes to user memory, which can fault and wait, so no lock is
    /// held around it. The object is found only once that worked.
    fn report_and_publish(
        &self,
        object: narf_lib::tcb_arena::TcbArc<GemObject>,
        report: impl FnOnce(u32, u64) -> Result<(), FsError>,
    ) -> Result<u32, FsError> {
        let handle = self.reserve_handle()?;
        report(handle, object.size)
            .and_then(|()| self.publish(handle, object))
            .inspect_err(|_| self.return_handle(handle))?;
        Ok(handle)
    }

    /// Report before publishing. EFAULT consumes neither a handle nor pages.
    /// `report` runs without a lock.
    pub fn create(
        &self,
        size: u64,
        report: impl FnOnce(u32, u64) -> Result<(), FsError>,
    ) -> Result<u32, FsError> {
        self.create_for_vm(size, None, report)
    }

    pub(crate) fn create_for_vm(
        &self,
        size: u64,
        owner: Option<u64>,
        report: impl FnOnce(u32, u64) -> Result<(), FsError>,
    ) -> Result<u32, FsError> {
        self.create_placed(size, owner, Placement::System, report)
    }

    /// As `create_for_vm`, in `placement`.
    pub(crate) fn create_placed(
        &self,
        size: u64,
        owner: Option<u64>,
        placement: Placement,
        report: impl FnOnce(u32, u64) -> Result<(), FsError>,
    ) -> Result<u32, FsError> {
        let kind = match placement {
            Placement::System => PageKind::WriteBack,
            Placement::SystemWc => PageKind::WriteCombined,
        };
        let pages = SystemPages::take(Self::page_aligned(size)?, kind)?;
        self.create_from(pages, owner, None, report)
    }

    /// The size of an object that a program asks for with `size`: whole pages,
    /// and at least one.
    pub(crate) fn page_aligned(size: u64) -> Result<u64, FsError> {
        size.checked_next_multiple_of(PAGE)
            .filter(|size| *size != 0)
            .ok_or(FsError::InvalidData)
    }

    /// An object of `pages`, which were taken with no lock held: the size is the
    /// caller's, and so is the time to find and clear that many. `pat`: the PAT
    /// index of the object.
    pub(crate) fn create_from(
        &self,
        pages: SystemPages,
        owner: Option<u64>,
        pat: Option<u8>,
        report: impl FnOnce(u32, u64) -> Result<(), FsError>,
    ) -> Result<u32, FsError> {
        self.register()?;
        let offset = MmapOffset::take(pages.size());
        let mut object = GemObject::from_pages(pages, offset);
        object.vm_owner = owner;
        object.pat_index = pat;
        self.report_and_publish(narf_lib::tcb_arena::TcbArc::new(object), report)
    }

    /// An i915 object of `size` bytes, whole pages, that gets them with its first
    /// use (`i915_gem_object_create_shmem`). Up to there memory is no matter, and
    /// one of more than the machine has is just never usable.
    pub(crate) fn create_unpopulated(
        &self,
        size: u64,
        pat: Option<u8>,
        report: impl FnOnce(u32, u64) -> Result<(), FsError>,
    ) -> Result<u32, FsError> {
        // __create_shmem: MAX_LFS_FILESIZE.
        if size > i64::MAX as u64 {
            return Err(FsError::ArgumentListTooLong);
        }
        self.register()?;
        let mut object = GemObject::empty(MmapOffset::take(size));
        object.size = size;
        object.pat_index = pat;
        object.unpopulated = AtomicBool::new(true);
        self.report_and_publish(narf_lib::tcb_arena::TcbArc::new(object), report)
    }

    /// `i915_gem_userptr_ioctl`: allocate a GEM buffer object over user-provided
    /// memory addresses. The range must be page-aligned and within user virtual
    /// address limits. READ_ONLY is ENODEV without `has_read_only`: the GPU
    /// could not be kept from writing the pages. UNSYNCHRONIZED always is.
    pub fn userptr(
        &self,
        user_ptr: u64,
        user_size: u64,
        flags: u32,
        has_read_only: bool,
        user: &dyn IoctlContext,
    ) -> Result<u32, FsError> {
        use crate::intel_gpu_uapi as abi;
        if flags
            & !(abi::I915_USERPTR_READ_ONLY
                | abi::I915_USERPTR_PROBE
                | abi::I915_USERPTR_UNSYNCHRONIZED)
            != 0
        {
            return Err(FsError::InvalidData);
        }
        if (user_ptr | user_size) % PAGE != 0 || user_size == 0 {
            return Err(FsError::InvalidData);
        }
        if !userptr_range_ok(user_ptr, user_size) {
            return Err(FsError::BadAddress);
        }
        // A mapping that the kernel does not follow is not offered.
        if flags & abi::I915_USERPTR_UNSYNCHRONIZED != 0 {
            return Err(FsError::NoDevice);
        }
        let read_only = flags & abi::I915_USERPTR_READ_ONLY != 0;
        if read_only && !has_read_only {
            return Err(FsError::NoDevice);
        }
        let handles = self.handles.lock();
        if !self.capacity(&handles, user_size) {
            return Err(FsError::OutOfMemory);
        }
        drop(handles);

        let pages = user_size / PAGE;

        let notifier = user
            .mmu_interval_notifier(
                user_ptr,
                user_size,
                Arc::new(crate::intel_gpu_xe_vm::UserptrNotifier),
            )
            .ok();

        // Pinning a page that a fork still shares copies it, and that moves
        // the notifier's sequence itself. The next round finds the copy.
        let mut settled = None;
        for _ in 0..crate::intel_gpu_xe_vm::USERPTR_PIN_ROUNDS {
            let seq = notifier.as_ref().map(|n| n.read_begin()).unwrap_or(0);
            let pins = match user.pin_user_pages(user_ptr, pages, !read_only) {
                Ok(pins) => pins,
                Err(FsError::Unsupported) => {
                    if let Some(space) = narf_scheduler::current_address_space() {
                        let mut pins = Vec::new();
                        pins.try_reserve_exact(pages as usize)
                            .map_err(|_| FsError::OutOfMemory)?;
                        for i in 0..pages {
                            let va = user_ptr + i * PAGE;
                            let at = narf_memory::VirtAddr::new(va);
                            let pin = if read_only {
                                space.pin_user_page(at)
                            } else {
                                // SAFETY: caller address space is active; resolving page table entry writability.
                                unsafe { space.pin_user_page_for_write(at) }
                            };
                            pins.push(pin.ok_or(FsError::BadAddress)?);
                        }
                        pins
                    } else {
                        return Err(FsError::Unsupported);
                    }
                }
                Err(e) => return Err(e),
            };
            if notifier.as_ref().is_none_or(|n| !n.read_retry(seq)) {
                settled = Some(pins);
                break;
            }
        }
        let pins = settled.ok_or(FsError::Busy)?;

        let mut retained = narf_lib::tcb_arena::TcbVec::new();
        retained
            .try_reserve_exact(pins.len())
            .map_err(|_| FsError::OutOfMemory)?;
        retained.extend(pins);
        let object = GemObject::from_userptr_pins(retained, read_only)?;
        self.report_and_publish(object, |_, _| Ok(()))
    }

    /// Reserve storage without any BAR access or public handle. Cancellation before or
    /// after submission drops only this reference; the scheduler retains its
    /// own target object through clear retirement or proven reset.
    #[cfg(any(test, feature = "kernel-test"))]
    pub(crate) fn prepare_vram(
        &self,
        size: u64,
        owner: Option<u64>,
        pool: &narf_lib::tcb_arena::TcbArc<crate::intel_gpu_vram::Vram>,
    ) -> Result<PendingVram, FsError> {
        self.prepare_vram_class(size, owner, pool, true)
    }
    pub(crate) fn prepare_vram_class(
        &self,
        size: u64,
        owner: Option<u64>,
        pool: &narf_lib::tcb_arena::TcbArc<crate::intel_gpu_vram::Vram>,
        visible: bool,
    ) -> Result<PendingVram, FsError> {
        let size = size
            .checked_add(pool.page_size() - 1)
            .ok_or(FsError::InvalidData)?
            & !(pool.page_size() - 1);
        if size == 0 {
            return Err(FsError::InvalidData);
        }
        {
            let handles = self.handles.lock();
            if !self.capacity(&handles, size) {
                return Err(FsError::OutOfMemory);
            }
        }
        let offset = MmapOffset::take(size);
        self.register()?;
        let quota = if pool.smallbar_enabled() {
            Some(self.charge_pending(size)?)
        } else {
            None
        };
        let allocation = crate::intel_gpu_vram::Vram::allocate_class(pool, size, visible)?;
        let storage = GemObject::storage_of(&allocation);
        let mut object = GemObject::empty(offset);
        *object.pending_quota.lock() = quota;
        object.backing.lock().vram = Some(allocation);
        object.storage.store(storage, Ordering::Release);
        object
            .vram_page_sz
            .store(pool.page_size(), Ordering::Release);
        object.preferred_vram.store(true, Ordering::Release);
        object.size = size;
        object.vm_owner = owner;
        object.ccs.store(1, Ordering::Release);
        Ok(PendingVram {
            object: narf_lib::tcb_arena::TcbArc::new(object),
        })
    }

    /// Reserve a private monotonic ID and charge capacity before faultable
    /// output. The token is invisible to object/close/import/mmap lookup.
    /// Its drop releases both capacity and the private graph outside IRQ locks.
    pub(crate) fn reserve_smallbar_publication(
        &self,
        pending: PendingVram,
        fence: &crate::intel_gpu_fence::CompletionFence,
    ) -> Result<VramPublication<'_>, FsError> {
        if !pending.object.initialization_complete(fence) {
            return Err(crate::intel_gpu_user::io_error());
        }
        let size = pending.object.size();
        let handle = {
            let mut handles = self.handles.lock();
            let quota = pending.object.pending_quota.lock();
            let quota = quota.as_ref().ok_or(FsError::InvalidData)?;
            if !quota.active
                || quota.size != size
                || self
                    .pending_budget
                    .lock()
                    .as_ref()
                    .is_none_or(|b| !narf_lib::tcb_arena::TcbArc::ptr_eq(b, &quota.budget))
            {
                return Err(FsError::InvalidData);
            }
            let handle = handles.next;
            handles.next = handle.checked_add(1).ok_or(FsError::OutOfMemory)?;
            assert!(handles.reserved.insert(handle, size).is_none());
            handle
        };
        Ok(VramPublication {
            gem: self,
            handle,
            size,
            object: Some(pending.object),
            settled: None,
        })
    }

    pub(crate) fn publish_vram(
        &self,
        pending: PendingVram,
        fence: &crate::intel_gpu_fence::CompletionFence,
        report: impl FnOnce(u32, u64) -> Result<(), FsError>,
    ) -> Result<u32, FsError> {
        if fence.result() != Some(Ok(())) || pending.object.ccs.load(Ordering::Acquire) != 2 {
            return Err(crate::intel_gpu_user::io_error());
        }
        let tracked = pending.object.clone();
        let handle = self.report_and_publish(pending.object, |handle, size| {
            report(handle, size)?;
            tracked.ccs.store(4, Ordering::Release);
            tracked.set_preferred_vram();
            Ok(())
        })?;
        if let Some(pool) = tracked.vram_pool() {
            pool.track(&tracked);
        }
        Ok(handle)
    }

    pub fn object(&self, handle: u32) -> Result<narf_lib::tcb_arena::TcbArc<GemObject>, FsError> {
        self.handles
            .lock()
            .objects
            .get(&handle)
            .map(HeldRef::share)
            .ok_or(FsError::NotFound)
    }

    /// `xe_gem_prime_export`'s admission. A VRAM object exports as it is:
    /// each importer's attachment decides peer-to-peer access or migration
    /// (`crate::intel_gpu_prime`). A same-card import shares the object.
    // LINUX-GAP: xe_gem_prime_export first validates the object into its
    // preferred placement; NARF leaves an evicted object where it is.
    pub(crate) fn export_object(
        &self,
        handle: u32,
    ) -> Result<narf_lib::tcb_arena::TcbArc<GemObject>, FsError> {
        let object = self.object(handle)?;
        if object.vm_owner.is_some() || object.is_userptr() {
            return Err(FsError::InvalidData);
        }
        object.check_share()?;
        Ok(object)
    }

    /// The handle this open already holds for an import of `exporter`
    /// (`drm_prime_lookup_buf_handle` on a reimport of the same dma-buf).
    pub(crate) fn imported_handle(
        &self,
        exporter: &narf_lib::tcb_arena::TcbArc<GemObject>,
    ) -> Option<u32> {
        self.handles
            .lock()
            .objects
            .iter()
            .find(|(_, object)| {
                object.import.as_ref().is_some_and(|import| {
                    narf_lib::tcb_arena::TcbArc::ptr_eq(import.exporter_object(), exporter)
                })
            })
            .map(|(handle, _)| *handle)
    }

    /// `xe_dma_buf_create_obj` + `drm_gem_handle_create` for a foreign
    /// dma-buf: a system-placed object over the attachment, sharing the
    /// exporter's reservation. Its pages appear when the attachment is mapped
    /// (first VM bind). It is never migrated or compressed, its mmap maps the
    /// exporter's object, and the exporter owns the memory.
    pub(crate) fn import_attachment(
        &self,
        import: crate::intel_gpu_prime::Import,
    ) -> Result<u32, FsError> {
        let exporter = import.exporter_object().clone();
        let size = exporter.size;
        let offset = MmapOffset::take(size);
        let mut object = GemObject::empty(offset);
        object.size = size;
        object.dma_buf = exporter.dma_buf.clone();
        object.no_compression.store(true, Ordering::Release);
        object.import = Some(import);
        let object = narf_lib::tcb_arena::TcbArc::new(object);
        let mut handles = self.handles.lock();
        let existing = handles
            .objects
            .iter()
            .find(|(_, entry)| {
                entry.import.as_ref().is_some_and(|import| {
                    narf_lib::tcb_arena::TcbArc::ptr_eq(import.exporter_object(), &exporter)
                })
            })
            .map(|(handle, _)| *handle);
        let next = handles.next.checked_add(1);
        let result = match (existing, next) {
            // A racing reimport won; this attachment detaches below.
            (Some(handle), _) => Ok(handle),
            (None, Some(next)) if self.capacity(&handles, size) => {
                let handle = handles.next;
                handles.next = next;
                handles.objects.insert(handle, HeldRef::new(object.clone()));
                Ok(handle)
            }
            (None, _) => Err(FsError::OutOfMemory),
        };
        drop(handles);
        // An unpublished import's attachment detaches outside the handle lock.
        drop(object);
        result
    }

    /// Same-card PRIME import. Reimporting the same object on an open returns
    /// its existing handle. The object retains its own allocation/accounting.
    pub fn import(&self, object: &narf_lib::tcb_arena::TcbArc<GemObject>) -> Result<u32, FsError> {
        if object.private_staging {
            return Err(FsError::Unsupported);
        }
        self.register()?;
        let mut handles = self.handles.lock();
        if let Some((handle, _)) = handles
            .objects
            .iter()
            .find(|(_, entry)| narf_lib::tcb_arena::TcbArc::ptr_eq(entry, object))
        {
            return Ok(*handle);
        }
        if !self.capacity(&handles, object.size) {
            return Err(FsError::OutOfMemory);
        }
        let handle = handles.next;
        handles.next = handle.checked_add(1).ok_or(FsError::OutOfMemory)?;
        handles.objects.insert(handle, HeldRef::new(object.clone()));
        Ok(handle)
    }

    pub fn close(&self, handle: u32) -> Result<(), FsError> {
        let mut handles = self.handles.lock();
        let object = handles.objects.remove(&handle).ok_or(FsError::NotFound)?;
        // Other owners (VMA, VM, jobs) retain this backing independently.
        drop(handles);
        if object.vm_bound() || object.held_refs.load(Ordering::Acquire) > 1 {
            // Without memory for it reclaim merely misses the object.
            let room = narf_lib::tcb_map::lock_with_chunk(
                || self.handles.lock(),
                |handles| &mut handles.closed,
            );
            if let Ok(mut handles) = room {
                handles.closed.retain(|object| object.strong_count() != 0);
                handles
                    .closed
                    .push(narf_lib::tcb_arena::TcbArc::downgrade(&object));
            }
        }
        drop(object);
        Ok(())
    }

    /// The fake mmap offset of `handle`. A foreign import has one too
    /// (`xe_gem_mmap_offset_ioctl` creates it for any BO): mapping it maps
    /// the exporter's object ([`Self::mapping_object`]).
    pub fn mmap_offset(&self, handle: u32) -> Result<u64, FsError> {
        let object = self.object(handle)?;
        if object.is_gpu_only() || object.private_staging || object.is_userptr() {
            return Err(FsError::Unsupported);
        }
        if let Some(import) = object.import() {
            let exporter = import.exporter_object();
            if exporter.is_gpu_only() || exporter.private_staging {
                return Err(FsError::Unsupported);
            }
        }
        // drm_gem_create_mmap_offset: larger than all offsets together.
        if !object.offset.maps() {
            return Err(FsError::NoSpace);
        }
        Ok(object.offset.start())
    }

    /// [`GemObject::mmap_object`] of the object at `offset`.
    pub(crate) fn mmap_object(
        &self,
        offset: u64,
        len: usize,
    ) -> Result<narf_filesystem::MmapObject, FsError> {
        let (object, within) = self.mapping_object(offset, len)?;
        GemObject::mmap_object(&object, offset - within, within, len)
    }

    pub fn mapping_object(
        &self,
        offset: u64,
        len: usize,
    ) -> Result<(narf_lib::tcb_arena::TcbArc<GemObject>, u64), FsError> {
        if len == 0 || offset % PAGE != 0 {
            return Err(FsError::InvalidData);
        }
        let handles = self.handles.lock();
        let object = handles
            .objects
            .values()
            .find(|object| {
                object.offset.maps()
                    && offset
                        .checked_sub(object.offset.start())
                        .is_some_and(|within| within < object.size)
            })
            .map(HeldRef::share)
            .ok_or(FsError::NotFound)?;
        let within = offset - object.offset.start();
        drop(handles);
        // TTM refuses to fault an imported sg BO's pages ("handled (if at all)
        // by redirecting mmap to the exporter"); NARF redirects, as
        // drm_gem_shmem_mmap does for an import: dma_buf_mmap(obj->dma_buf,
        // vma, 0) bounds the range by the buffer (-EINVAL past its end) and
        // maps the exporter's pages through the exporter's own mmap
        // (drm_gem_dmabuf_mmap -> xe_gem_object_mmap): its system pages or
        // its LMEM BAR, with the exporter's caching, alias census and
        // eviction exclusion. CPU access is ordered by DMA_BUF_IOCTL_SYNC on
        // the shared reservation (dma_buf_begin_cpu_access).
        let exporter = object
            .import()
            .map(|import| import.exporter_object().clone());
        let object = exporter.unwrap_or(object);
        object.bounds(within, len)?;
        object.check_share()?;
        Ok((object, within))
    }

    pub fn mmap_backing(&self, offset: u64, len: usize) -> Result<MmapBacking, FsError> {
        let (object, within) = self.mapping_object(offset, len)?;
        GemObject::backing(&object, within, len)
    }
}

pub(crate) struct PendingVram {
    object: narf_lib::tcb_arena::TcbArc<GemObject>,
}

/// Sequential initialization token. Its object remains private and retains
/// the VRAM reservation throughout every CPU write and cancellation point.
pub(crate) struct CpuVramClear {
    object: narf_lib::tcb_arena::TcbArc<GemObject>,
    next: u64,
    fence: narf_lib::tcb_arena::TcbArc<crate::intel_gpu_fence::CompletionFence>,
}
impl CpuVramClear {
    /// Initialize and drain at most 64 KiB. Only the final completed chunk
    /// returns the operation's successful terminal fence.
    ///
    /// # Safety
    /// The caller holds this card's runtime-PM reference and GT state mutex,
    /// and has checked its current PCI capability, D0 and pool/epoch identity
    /// before this call. That proof remains valid throughout these writes.
    pub(crate) unsafe fn clear_next(
        &mut self,
    ) -> Option<narf_lib::tcb_arena::TcbArc<crate::intel_gpu_fence::CompletionFence>> {
        if self.next == self.object.size {
            return Some(self.fence.clone());
        }
        let end = (self.next + 65536).min(self.object.size);
        let base = self
            .object
            .backing
            .lock()
            .vram
            .as_ref()
            .expect("CPU VRAM token")
            .kernel_virt()
            .expect("visible CPU VRAM token");
        for offset in (self.next..end).step_by(8) {
            // SAFETY: the token owns this private reservation; the caller
            // supplies current power/capability authority for the WC BAR.
            unsafe { core::ptr::write_volatile((base + offset) as *mut u64, 0) };
        }
        core::sync::atomic::fence(Ordering::SeqCst);
        #[cfg(target_arch = "x86_64")]
        // SAFETY: SFENCE has no memory operands or preconditions.
        unsafe {
            core::arch::asm!("sfence", options(nostack, preserves_flags))
        };
        self.next = end;
        if end == self.object.size {
            self.object.ccs.store(2, Ordering::Release);
            self.fence.signal(Ok(()));
            Some(self.fence.clone())
        } else {
            None
        }
    }
}
/// Private handle reservation; never inserted before successful copyout and
/// a second owner/VM identity validation. A nonce cannot be guessed/reused:
/// IDs are monotonically consumed even on cancellation or failed output.
#[derive(Debug)]
pub(crate) struct VramPublication<'a> {
    gem: &'a GemState,
    pub(crate) handle: u32,
    size: u64,
    object: Option<narf_lib::tcb_arena::TcbArc<GemObject>>,
    settled: Option<PendingCharge>,
}
impl VramPublication<'_> {
    pub(crate) fn commit(&mut self) -> Result<(), FsError> {
        let mut handles = self.gem.handles.lock();
        if handles.reserved.get(&self.handle) != Some(&self.size)
            || handles.objects.contains_key(&self.handle)
        {
            return Err(FsError::InvalidData);
        }
        let object = self.object.as_ref().ok_or(FsError::InvalidData)?;
        let mut quota = object.pending_quota.lock();
        let charge = quota.as_ref().ok_or(FsError::InvalidData)?;
        if !charge.active || charge.size != self.size {
            return Err(FsError::InvalidData);
        }
        let mut totals = charge.budget.totals.lock();
        if totals.count == 0 || totals.bytes < self.size {
            return Err(FsError::InvalidData);
        }
        // One transfer under handles+budget: never double charge, no gap.
        totals.count -= 1;
        totals.bytes -= self.size;
        drop(totals);
        let mut charge = quota.take().expect("verified pending charge");
        charge.active = false;
        self.settled = Some(charge); // defer Arc metadata drop until outside names
        drop(quota);
        let object = self.object.take().expect("verified private object");
        object.ccs.store(4, Ordering::Release);
        object.set_preferred_vram();
        let tracked = object.clone();
        handles.reserved.remove(&self.handle);
        handles.objects.insert(self.handle, HeldRef::new(object));
        drop(handles);
        if let Some(pool) = tracked.vram_pool() {
            pool.track(&tracked);
        }
        Ok(())
    }
}
impl Drop for VramPublication<'_> {
    fn drop(&mut self) {
        let object = self.object.take();
        if object.is_some() {
            let mut handles = self.gem.handles.lock();
            handles.reserved.remove(&self.handle);
        }
        // Pending charge stays with any scheduler/VM reference to the object;
        // abandoned output cannot reduce quota before actual GPU retirement.
        drop(object);
        drop(self.settled.take());
    }
}

impl PendingVram {
    pub(crate) fn object(&self) -> narf_lib::tcb_arena::TcbArc<GemObject> {
        self.object.clone()
    }
}

#[cfg(feature = "kernel-test")]
mod tests {
    use super::*;
    use crate::intel_gpu_fence::{CompletionFence, JobError};
    use narf_filesystem::DrmFence;
    use narf_kernel_test::{kernel_test_in, TestResult};

    fn smoke_reservations_conflicts_aliases_and_rollback() -> TestResult {
        let gem = GemState::new();
        let a = gem
            .object(gem.create(PAGE, |_, _| Ok(())).unwrap())
            .unwrap();
        let b = gem
            .object(gem.create(PAGE, |_, _| Ok(())).unwrap())
            .unwrap();
        let reader = narf_lib::tcb_arena::TcbArc::new(CompletionFence::new());
        let reader2 = narf_lib::tcb_arena::TcbArc::new(CompletionFence::new());
        let writer = narf_lib::tcb_arena::TcbArc::new(CompletionFence::new());
        reserve_gpu(&[(a.clone(), false)], &reader).unwrap();
        reserve_gpu(&[(a.clone(), false)], &reader2).unwrap();
        assert_eq!(a.busy(), 0x10000);
        assert_eq!(a.read(0, &mut [0]), Ok(()));
        assert_eq!(a.write(0, &[1]), Err(FsError::WouldBlock));
        // The first object must not acquire a fence if a later one conflicts.
        let before = b.dma_buf.resv.generation();
        assert_eq!(
            reserve_gpu(&[(b.clone(), true), (a.clone(), true)], &writer),
            Err(FsError::WouldBlock)
        );
        assert_eq!(b.dma_buf.resv.generation(), before);
        assert_eq!(b.busy(), 0);
        reader2.signal(Ok(()));
        assert_eq!(a.busy(), 0x10000, "independent contexts collapsed");
        reader.signal(Err(JobError::Reset));
        assert!(DrmFence::wait(&*reader, 0));
        // Aliases requesting different access must retain the stronger usage.
        reserve_gpu(&[(a.clone(), false), (a.clone(), true)], &writer).unwrap();
        assert_eq!(a.busy(), 0x10001);
        assert_eq!(a.read(0, &mut [0]), Err(FsError::WouldBlock));
        let importer = GemState::new();
        let imported = importer.import(&a).unwrap();
        let alias = importer.object(imported).unwrap();
        assert_eq!(alias.busy(), 0x10001);
        assert!(!DrmFence::wait(&*writer, 0));
        assert_eq!(writer.context(), None);
        writer.signal(Ok(()));
        assert_eq!(alias.busy(), 0);
        assert_eq!(alias.write(0, &[7]), Ok(()));
        // Linux parity: no 4096-object or 256 MiB-per-open cap. A fresh
        // open admits past both counts; an object that no memory would
        // do for fails ENOMEM, not EINVAL.
        let many = GemState::new();
        let mut handles = Vec::new();
        for _ in 0..4097 {
            handles.push(many.create(PAGE, |_, _| Ok(())).unwrap());
        }
        assert_eq!(handles.len(), 4097);
        for handle in handles {
            many.close(handle).unwrap();
        }
        assert_eq!(
            many.create(1 << 40, |_, _| Ok(())),
            Err(FsError::OutOfMemory)
        );
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/gpu/intel_gpu_gem",
        smoke_reservations_conflicts_aliases_and_rollback
    );

    /// Userptr `access_ok` at Linux's per-arch boundary, spelled out
    /// rather than derived from the helper: a range ending exactly on
    /// `TASK_SIZE_MAX` is admitted, one page past it is EFAULT, and a
    /// wrapping range is refused on both arches.
    fn smoke_userptr_access_ok_linux_limits() -> TestResult {
        #[cfg(not(target_arch = "aarch64"))]
        const LIMIT: u64 = (1 << 47) - 4096;
        #[cfg(target_arch = "aarch64")]
        const LIMIT: u64 = 1 << 48;
        assert!(userptr_range_ok(LIMIT - PAGE, PAGE));
        assert!(!userptr_range_ok(LIMIT - PAGE + 1, PAGE));
        assert!(userptr_range_ok(0, PAGE));
        assert!(!userptr_range_ok(u64::MAX - PAGE + 1, PAGE));
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/gpu/intel_gpu_gem",
        smoke_userptr_access_ok_linux_limits
    );

    /// Purgeable lifecycle: DONTNEED retains until the shrinker runs
    /// under allocation pressure, then WILLNEED reports retained
    /// false permanently and the reclaimed bytes admit a new object.
    fn smoke_purgeable_shrinker_reclaims_dontneed() -> TestResult {
        let gem = GemState::new();
        let handle = gem.create(PAGE, |_, _| Ok(())).unwrap();
        let object = gem.object(handle).unwrap();
        assert!(object.madvise_purgeable(true));
        assert!(object.madvise_purgeable(false));
        assert!(object.madvise_purgeable(true));
        // A second owner (this clone) keeps the shrinker off it.
        assert_eq!(gem.fixture_shrink_purgeable(), 0);
        assert!(!object.is_purged());
        drop(object);
        assert_eq!(gem.fixture_shrink_purgeable(), PAGE);
        let object = gem.object(handle).unwrap();
        assert!(object.is_purged());
        assert!(!object.madvise_purgeable(false));
        assert_eq!(object.pages().count(), 0);
        drop(object);
        gem.close(handle).unwrap();
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/gpu/intel_gpu_gem",
        smoke_purgeable_shrinker_reclaims_dontneed
    );

    /// The pages of an i915 object count in `vm_committed_as` and as shared memory, as
    /// those of its shmem file: from its first use until they are purged or the object
    /// goes. Those of TTM do not.
    fn smoke_shmem_object_counts_as_committed() -> TestResult {
        use narf_memory::commit::memory_committed;
        use narf_memory::vmstat::{node_pages, NodeItem};
        /// More than the shared memory of others may change by meanwhile.
        const PAGES: u64 = 512;
        let gem = GemState::new();
        let make = |pages: u64| {
            gem.create_unpopulated(pages * PAGE, None, |_, _| Ok(()))
                .unwrap()
        };
        let shmem = node_pages(None, NodeItem::Shmem);
        let large = make(PAGES);
        gem.object(large).unwrap().populate_now().unwrap();
        let grown = node_pages(None, NodeItem::Shmem).saturating_sub(shmem);
        gem.close(large).unwrap();
        let left = node_pages(None, NodeItem::Shmem).saturating_sub(shmem);
        if grown < PAGES / 2 || left > PAGES / 2 {
            return TestResult::Fail("a shmem object does not count as shared memory");
        }
        let before = memory_committed();
        let plain = gem.create(3 * PAGE, |_, _| Ok(())).unwrap();
        let (first, second) = (make(3), make(3));
        if memory_committed() != before {
            return TestResult::Fail("pages that are of no shmem file, or not there, count");
        }
        for handle in [first, second, second] {
            gem.object(handle).unwrap().populate_now().unwrap();
        }
        if memory_committed() != before + 6 {
            return TestResult::Fail("the pages of a shmem object do not count");
        }
        assert!(gem.object(first).unwrap().madvise_purgeable(true));
        assert_eq!(gem.fixture_shrink_purgeable(), 3 * PAGE);
        if memory_committed() != before + 3 {
            return TestResult::Fail("purged pages count");
        }
        for handle in [plain, first, second] {
            gem.close(handle).unwrap();
        }
        if memory_committed() != before {
            return TestResult::Fail("the pages of a closed object count");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/gpu/intel_gpu_gem",
        smoke_shmem_object_counts_as_committed
    );

    /// A purged object keeps its handle and size and has no pages: CPU
    /// reads and writes of it are EFAULT, a range outside it stays EINVAL and
    /// an empty one is fine. `mmap` maps it without a page, which makes an
    /// access SIGBUS. DONTNEED alone changes none of them.
    fn smoke_purged_object_refuses_cpu_access() -> TestResult {
        let gem = GemState::new();
        let handle = gem.create(2 * PAGE, |_, _| Ok(())).unwrap();
        let offset = gem.mmap_offset(handle).unwrap();
        let mut bytes = [0u8; 4];
        {
            let object = gem.object(handle).unwrap();
            assert!(object.madvise_purgeable(true));
            assert_eq!(object.write(PAGE, &[7; 4]), Ok(()));
            assert_eq!(object.read(PAGE, &mut bytes), Ok(()));
            assert_eq!(bytes, [7; 4]);
        }
        assert_eq!(gem.fixture_shrink_purgeable(), 2 * PAGE);
        let object = gem.object(handle).unwrap();
        assert_eq!(object.size(), 2 * PAGE);
        let fault = Err(FsError::BadAddress);
        for at in [0, PAGE, 2 * PAGE - 4] {
            assert_eq!(object.read(at, &mut bytes), fault);
            assert_eq!(object.write(at, &bytes), fault);
        }
        assert_eq!(object.read(2 * PAGE, &mut bytes), Err(FsError::InvalidData));
        assert_eq!(object.range(0, 0), Ok(()));
        assert!(matches!(
            gem.mmap_backing(offset + PAGE, 2 * PAGE as usize),
            Err(FsError::InvalidData)
        ));
        let mapping = gem.mmap_backing(offset, 2 * PAGE as usize).unwrap();
        assert_eq!(mapping.frames, [0, 0]);
        // The mapping holds the object, as a VMA does, after its handle.
        let weak = narf_lib::tcb_arena::TcbArc::downgrade(&object);
        drop(object);
        gem.close(handle).unwrap();
        assert!(weak.upgrade().is_some());
        drop(mapping);
        assert!(weak.upgrade().is_none());
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/gpu/intel_gpu_gem",
        smoke_purged_object_refuses_cpu_access
    );

    /// An object of Xe's GEM_CREATE is neither mapped nor exported while it
    /// is DONTNEED (EBUSY) or once it was purged (EINVAL), and is both after
    /// WILLNEED. A range outside it is EINVAL first.
    fn smoke_purgeable_xe_object_is_not_mapped_or_exported() -> TestResult {
        let gem = GemState::new();
        let handle = gem.create(PAGE, |_, _| Ok(())).unwrap();
        gem.object(handle).unwrap().mark_xe();
        let offset = gem.mmap_offset(handle).unwrap();
        let map = |len| gem.mapping_object(offset, len).map(|_| ());
        let export = || gem.export_object(handle).map(|_| ());
        let page = PAGE as usize;
        assert!(gem.object(handle).unwrap().madvise_purgeable(true));
        assert_eq!(map(page), Err(FsError::Busy));
        assert_eq!(map(2 * page), Err(FsError::InvalidData));
        assert_eq!(export(), Err(FsError::Busy));
        assert!(gem.object(handle).unwrap().madvise_purgeable(false));
        assert_eq!((map(page), export()), (Ok(()), Ok(())));
        assert!(gem.object(handle).unwrap().madvise_purgeable(true));
        assert_eq!(gem.fixture_shrink_purgeable(), PAGE);
        assert_eq!(map(page), Err(FsError::InvalidData));
        assert_eq!(export(), Err(FsError::InvalidData));
        gem.close(handle).unwrap();
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/gpu/intel_gpu_gem",
        smoke_purgeable_xe_object_is_not_mapped_or_exported
    );
}

#[cfg(feature = "kernel-test")]
#[path = "intel_gpu_prime_sync_tests.rs"]
mod prime_sync_tests;
