// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors

//! DRM devfs bridge — `/dev/dri/card<N>` + `/dev/dri/renderD<N+128>`.
//!
//! Installs a `DriDir` delegate via `narf_filesystem::devfs::register_dri_dir`
//! so that `/dev/dri/` resolves through `DirOps` backed by the DRM card
//! registry.
//!
//! A path walk finds a `DriNode`: the device inode, with its mode, owners,
//! ACL and number and no state of an open. `open(2)` makes one of two
//! `FileOps` out of it once the permission check has passed:
//!
//! - `DriCardFile`   — full DRM master access (modeset privileged).
//!   It starts `0600 root:root`; udev applies the distribution's device policy.
//! - `DriRenderFile` — render-only (no modeset; for Mesa render worker).
//!   It starts `0600 root:root`; udev applies the distribution's device policy.
//!
//! Both are placeholder FileOps for now. Real `DRM_IOCTL_*` dispatch needs
//! a kernel ioctl path which is deferred (NARF has no ioctl gate yet).
//!
//! ## Linux references
//!
//! - `drivers/gpu/drm/drm_drv.c::drm_dev_register` — minor allocation.
//! - `drivers/gpu/drm/drm_file.c::drm_open` — open dispatch.
//! - `include/uapi/linux/major.h` — DRM_MAJOR = 226.

extern crate alloc;

use alloc::boxed::Box;
use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;

use narf_filesystem::ioctl_domain::{
    shared_lifetime, shared_mmap_backing, shared_vec, InstanceOwned,
};
use narf_filesystem::{
    DirEntry, DirOps, FileOps, FileType, FsError, FsFuture, MmapLifetime, Mode, Stat,
};
use narf_lib::id::DomainId;
use narf_lib::tcb_arena::TcbArc;

/// The domain of every file here: what `ioctl_domain` answers, what each entry
/// point enters, and whose memory the files' state is.
const DRIVER_2: DomainId = DomainId::DRIVER_2;

/// Holds an arena-backed GEM mapping for the life of an mmap
/// (`MmapLifetime` is a blanket trait; the holder is the
/// trait-object payload).
#[cfg(feature = "amdgpu")]
#[derive(Debug)]
#[allow(dead_code)] // held for its Drop/lifetime, never read
struct GemMappingHold(narf_lib::tcb_arena::TcbArc<crate::amdgpu_gem::GemMapping>);

/// `st_rdev` for `/dev/dri/card<N>` — `DRM_MAJOR`(226):minor(`index`).
/// dev_t = `(major << 8) | minor` for this small-number range.
///
/// Load-bearing: logind's `TakeDevice` (and `udevadm --name`, and libdrm's
/// device matching) resolve a node via `sd_device_new_from_devnum` on the
/// node's `st_rdev`. A 0 rdev makes that lookup fail — `TakeDevice` returns
/// ENODEV, so a session compositor (kwin/weston) can never obtain the GPU fd.
pub(crate) fn card_rdev(index: u32) -> u64 {
    (226u64 << 8) | index as u64
}

/// `st_rdev` for `/dev/dri/renderD<N+128>` — minor `128 + index`.
pub(crate) fn render_rdev(index: u32) -> u64 {
    (226u64 << 8) | (128 + index as u64)
}

/// The one extended attribute a DRM node stores: the POSIX ACCESS ACL that
/// logind's udev `uaccess` builtin writes to grant the active session's user
/// read/write. Stored on the PER-DEVICE metadata so the ACL an O_PATH-fd
/// `setxattr` writes is the same one a later `open()` permission check reads.
const DRM_ACL_XATTR: &str = "system.posix_acl_access";

type DrmMeta = narf_lib::tcb_arena::TcbArc<
    narf_lib::sync::IrqSafeSpinLock<crate::drm_registry::DrmNodeMetadata>,
>;

fn drm_node_get_xattr(meta: &DrmMeta, name: &str) -> Result<Vec<u8>, FsError> {
    if name == DRM_ACL_XATTR {
        // Missing ACL is ENODATA (FsError::NotFound), NOT "no xattr support":
        // libacl's acl_get_file synthesises a base ACL from the mode on ENODATA,
        // but treats EOPNOTSUPP as "this fs has no ACLs" and gives up.
        let mut value = Vec::new();
        let meta = narf_lib::sync::lock_with_room(
            || meta.lock(),
            &mut value,
            |meta| meta.access_acl.as_ref().map_or(0, |acl| acl.len()),
        );
        value.extend_from_slice(meta.access_acl.as_ref().ok_or(FsError::NotFound)?);
        drop(meta);
        Ok(value)
    } else {
        Err(FsError::NotFound)
    }
}

fn drm_node_set_xattr(meta: &DrmMeta, name: &str, value: &[u8]) -> Result<(), FsError> {
    if name == DRM_ACL_XATTR {
        let acl = value.iter().copied().collect();
        meta.lock().access_acl = Some(acl);
        Ok(())
    } else {
        // A non-ACL name on a device node has no store — devtmpfs answers
        // EOPNOTSUPP, and libacl's ACL path never asks for anything else.
        Err(FsError::Unsupported)
    }
}

fn drm_node_list_xattr(meta: &DrmMeta) -> Vec<u8> {
    let mut out = Vec::new();
    if meta.lock().access_acl.is_some() {
        out.extend_from_slice(DRM_ACL_XATTR.as_bytes());
        out.push(0);
    }
    out
}

fn drm_node_remove_xattr(meta: &DrmMeta, name: &str) -> Result<(), FsError> {
    if name == DRM_ACL_XATTR {
        if meta.lock().access_acl.take().is_some() {
            Ok(())
        } else {
            Err(FsError::NotFound)
        }
    } else {
        Err(FsError::NotFound)
    }
}

// ── DriCardFile ────────────────────────────────────────────────────────────

/// Open file for `/dev/dri/card<N>` (DRM master node).
///
/// Flip-complete events are queued on this open file, matching Linux's
/// `struct drm_file::event_list`. The node starts at the conservative devtmpfs
/// default `0o600`; udev normally changes it to `root:video 0o660`.
///
/// Linux ref: `drivers/gpu/drm/drm_drv.c` + `include/uapi/linux/major.h`.
#[derive(Debug)]
pub struct DriCardFile(InstanceOwned<DriCardState>);

impl core::ops::Deref for DriCardFile {
    type Target = DriCardState;

    fn deref(&self) -> &DriCardState {
        &self.0
    }
}

/// What a [`DriCardFile`] keeps. Ioctls fill it in the graphics domain, so its
/// drop, the fields' included, runs there whoever closes the file.
#[derive(Debug)]
pub struct DriCardState {
    index: u32,
    /// Unique per-open identity, used for DRM master arbitration: this open
    /// holds master iff the card's `current_master` equals this id. Assigned
    /// from [`NEXT_OPEN_ID`] at open, so two compositors opening the same
    /// `card<N>` get distinct ids and only one can be master at a time.
    open_id: u64,
    metadata: narf_lib::tcb_arena::TcbArc<
        narf_lib::sync::IrqSafeSpinLock<crate::drm_registry::DrmNodeMetadata>,
    >,
    /// Per-open virtio-gpu resource namespace, mirroring [`DriRenderFile`].
    /// Every VIRTGPU ioctl is `DRM_RENDER_ALLOW` in Linux, which the PRIMARY
    /// (card) node also serves for an authenticated client — and Mesa's
    /// GBM/EGL compositor context is created on `card0`, so it issues
    /// GETPARAM/GET_CAPS/CONTEXT_INIT there. Kept even for a non-virtio card;
    /// the dispatcher is gated on the card's advertised driver name.
    virtgpu: crate::drm_ioctl_bridge::VirtGpuRenderState,
    #[cfg(feature = "intel")]
    intel: crate::intel_gpu_render::RenderFile,
    /// Per-open amdgpu GEM handle table. Linux keeps GEM handles in
    /// `struct drm_file` for a reason that matters on a render node every GL
    /// client opens: handle 3 in one client's fd must not name another
    /// client's buffer. Kept even for a non-AMD card; the dispatcher is gated
    /// on the card's advertised driver name.
    #[cfg(feature = "amdgpu")]
    amdgpu_gem: crate::amdgpu_gem::GemState,
    /// Per-open GPU address space. Linux keeps one `amdgpu_vm` per DRM file
    /// for the same reason handles are per-file: one client's GPU addresses
    /// must not resolve in another's page tables.
    #[cfg(feature = "amdgpu")]
    amdgpu_vm: crate::amdgpu_vm::VmState,
    /// Per-open submission contexts (`fpriv->ctx_mgr`).
    #[cfg(feature = "amdgpu")]
    amdgpu_ctx: crate::amdgpu_ctx::CtxState,
    /// Per-open BO lists (`fpriv->bo_list_handles`).
    #[cfg(feature = "amdgpu")]
    amdgpu_bo_lists: crate::amdgpu_bo_list::BoListTable,
    /// Per-open SET_CLIENT_CAP state, matching Linux `struct drm_file`.
    client_caps: crate::drm_ioctl_bridge::DrmClientCaps,
    /// Per-open flip-complete queue. The event's opaque `user_data` belongs to
    /// this opener's address space, so it must never be visible to another
    /// compositor across a greeter-to-session handoff.
    events: Arc<narf_lib::sync::IrqSafeSpinLock<crate::drm::card::DrmEventQueue>>,
    /// `drm_file::event_wait`: what `poll`, `epoll` and a blocking `read`
    /// wait on, woken by every transition that makes an event in `events`
    /// readable.
    event_wait: narf_lib::tcb_arena::TcbArc<crate::drm::card::DrmEventWait>,
    /// `event_wait` on the flip logs' wake list while this file is open.
    _event_wait_registration: crate::drm::card::DrmEventWaitRegistration,
    /// `OUT_FENCE_PTR` results of the last atomic commit: (user pointer,
    /// vblank deadline ns) pairs. The syscall layer drains these via
    /// [`FileOps::drm_take_out_fences`] right after the ioctl returns and
    /// mints the sync_file fds — fd tables belong to that layer, exactly
    /// like EXECBUFFER's FENCE_FD_OUT.
    pending_out_fences: narf_lib::sync::IrqSafeSpinLock<Vec<(u64, u64)>>,
    /// This open on the device's file list (`drm_file`, `dev->filelist`).
    drm_file: crate::drm_file::DrmFileHandle,
    /// Declared last so every per-file namespace drops before reconfiguration
    /// can observe this open's final client lease gone.
    #[cfg(feature = "intel")]
    _intel_client: Option<crate::intel_gpu_ccs_control::ClientLease>,
}

/// Number of live `DriCardFile` (DRM master node) handles. When it falls
/// back to zero — the last compositor's `card<N>` fd closed (typically at
/// process exit) — we hand the framebuffer back to the kernel console so
/// post-compositor kernel logs are visible again.
/// Open files per DRM device, card and render nodes alike (Linux's
/// `dev->open_count`): the last close of a device runs its lastclose.
static OPEN_COUNT: [core::sync::atomic::AtomicUsize; 16] =
    [const { core::sync::atomic::AtomicUsize::new(0) }; 16];

fn device_opened(index: u32) {
    if let Some(count) = OPEN_COUNT.get(index as usize) {
        count.fetch_add(1, core::sync::atomic::Ordering::AcqRel);
    }
}

/// drm_lastclose when device `index`'s last open goes: the console takes
/// the framebuffer back, with the text that was written meanwhile, and, as
/// drm_fb_helper restores the fbdev mode, a native display a client switched
/// off lights again for it.
fn device_closed(index: u32) {
    let Some(count) = OPEN_COUNT.get(index as usize) else {
        return;
    };
    if count.fetch_sub(1, core::sync::atomic::Ordering::AcqRel) == 1 {
        if narf_console::fb_release_from_user() {
            narf_console::notify_vt_switch(narf_console::shown_vt().0);
        }
        #[cfg(feature = "amdgpu")]
        if crate::drm_registry::driver_name(index) == Some("amdgpu") {
            crate::amdgpu_native_kms::restore_displays();
        }
    }
}

/// `drm_show_fdinfo` for an open of amdgpu card `index`: the driver, the
/// open's client id and the card's PCI address, then amdgpu_show_fdinfo's
/// memory keys (`amdgpu_gem::accounting::fdinfo`). Nothing for another
/// driver's card.
#[cfg(feature = "amdgpu")]
fn drm_show_fdinfo(index: u32, gem: &crate::amdgpu_gem::GemState, out: &mut String) {
    if crate::drm_registry::driver_name(index) != Some("amdgpu") {
        return;
    }
    let pdev = crate::drm_registry::card(index)
        .and_then(|card| crate::drm_sysfs_bridge::pci_addr_for_card(card.as_ref(), index))
        .map(|a| {
            alloc::format!(
                "{:04x}:{:02x}:{:02x}.{}",
                a.segment,
                a.bus,
                a.device,
                a.function
            )
        });
    crate::amdgpu_gem::accounting::fdinfo(gem, pdev.as_deref(), out);
}

/// Monotonically-increasing source of per-open DRM master ids. Starts at 1 so
/// 0 is reserved as a "no such open" sentinel (render nodes pass 0 — they never
/// participate in master arbitration).
static NEXT_OPEN_ID: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(1);

/// Sentinel `open_id` for opens that never hold DRM master (render nodes).
pub(crate) const NO_MASTER_OPEN_ID: u64 = 0;

impl DriCardFile {
    /// `drm_open_helper` for a primary node: a new open of card `index`,
    /// its master if no other open is. `None` while an Intel card refuses
    /// clients for a compute-slice change or a reset.
    pub(crate) fn new(index: u32) -> Option<Self> {
        let metadata = crate::drm_registry::node_metadata(index, false)?;
        #[cfg(feature = "intel")]
        let intel_client = crate::intel_gpu_ccs_control::client_open(index).ok()?;
        let open_id = NEXT_OPEN_ID.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
        device_opened(index);
        // drm_master_open: the first opener of a master-free device becomes its
        // master automatically (cards without mode_state have no master to hold).
        if let Some(ms) = crate::drm_registry::mode_state(index) {
            ms.lock().master_open(open_id);
        }
        // amdgpu_driver_open_kms: runtime-resume the card (queued; the open
        // is synchronous and the first ioctl waits for it).
        #[cfg(feature = "amdgpu")]
        crate::amdgpu_navi48_runtime_pm::on_open(index);
        let event_wait = crate::drm::card::DrmEventWait::new();
        let state = DriCardState {
            index,
            open_id,
            metadata,
            virtgpu: crate::drm_ioctl_bridge::VirtGpuRenderState::new(),
            #[cfg(feature = "intel")]
            intel: crate::intel_gpu_render::RenderFile::new(),
            #[cfg(feature = "amdgpu")]
            amdgpu_gem: crate::amdgpu_gem::GemState::for_primary_card(index),
            #[cfg(feature = "amdgpu")]
            amdgpu_vm: crate::amdgpu_vm::VmState::for_card(index),
            #[cfg(feature = "amdgpu")]
            amdgpu_ctx: crate::amdgpu_ctx::CtxState::new(),
            #[cfg(feature = "amdgpu")]
            amdgpu_bo_lists: crate::amdgpu_bo_list::BoListTable::new(),
            client_caps: crate::drm_ioctl_bridge::DrmClientCaps::new(),
            events: Arc::new(narf_lib::sync::IrqSafeSpinLock::new(
                crate::drm::card::DrmEventQueue::with_wait(event_wait.clone()),
            )),
            _event_wait_registration: crate::drm::card::DrmEventWait::register(&event_wait),
            event_wait,
            pending_out_fences: narf_lib::sync::IrqSafeSpinLock::new(Vec::new()),
            drm_file: crate::drm_file::DrmFileHandle::open(index, index, open_id),
            #[cfg(feature = "intel")]
            _intel_client: intel_client,
        };
        Some(DriCardFile(InstanceOwned::new(DRIVER_2, state)))
    }

    #[cfg(target_arch = "x86_64")]
    pub(crate) fn queue_flip_event_for_test(
        &self,
        user_data: u64,
        crtc_id: u32,
    ) -> Result<(), FsError> {
        let mode_state = crate::drm_registry::mode_state(self.index).ok_or(FsError::InvalidData)?;
        let result = mode_state
            .lock()
            .queue_flip_event(&mut self.events.lock(), user_data, crtc_id)
            .map(|_present_at| ())
            .map_err(|_| FsError::OutOfMemory);
        result
    }
}

/// Free the buffers that went with what was released, once `card` is free.
fn free_released_backing(
    mut card: narf_lib::sync::IrqSafeSpinLockGuard<'_, crate::drm::card::Card>,
) {
    let released = card.take_released_backing();
    drop(card);
    for (phys, order) in released {
        crate::drm_ioctl_bridge::free_backing_pages(phys, order);
    }
}

/// The buffer behind an mmap offset of this open. The answers are the graphics
/// domain's memory; [`FileOps`] hands out shared ones.
impl DriCardState {
    fn map_buffer(&self, offset: u64, len: usize) -> Result<narf_filesystem::MmapBacking, FsError> {
        #[cfg(feature = "intel")]
        if crate::drm_registry::driver_name(self.index) == Some("intel-gpu")
            && offset >= 0x1000_0000_0000
        {
            return self.intel.gem.mmap_backing(offset, len);
        }
        #[cfg(feature = "amdgpu")]
        if crate::drm_registry::driver_name(self.index) == Some("amdgpu")
            && offset >> 12 >= crate::amdgpu_gem::MMAP_PAGE_BASE
        {
            return self.amdgpu_gem.mmap_backing(offset, len);
        }
        match map_dumb(self.index, self.open_id, offset, len) {
            // The same fallback as `mmap_frames`: not a dumb buffer of this
            // open, so an offset of its virtio-gpu table.
            Err(dumb_miss)
                if crate::drm_registry::driver_name(self.index) == Some("virtio_gpu") =>
            {
                map_virtgpu(&self.virtgpu, offset, len).map_err(|miss| match dumb_miss {
                    FsError::PermissionDenied => dumb_miss,
                    _ => miss,
                })
            }
            mapped => mapped,
        }
    }

    fn buffer_frames(&self, offset: u64, len: usize) -> Result<Vec<u64>, FsError> {
        match crate::drm_ioctl_bridge::dispatch_mmap(self.index, self.open_id, offset, len) {
            Ok(frames) => Ok(frames),
            Err(dumb_miss) => {
                if crate::drm_registry::driver_name(self.index) == Some("virtio_gpu") {
                    // The number of another open's dumb buffer can be one of
                    // this open's resources too.
                    crate::drm_ioctl_bridge::dispatch_virtgpu_mmap(&self.virtgpu, offset, len)
                        .map_err(|miss| match dumb_miss {
                            FsError::PermissionDenied => dumb_miss,
                            _ => miss,
                        })
                } else if crate::drm_registry::driver_name(self.index) == Some("amdgpu")
                // A dumb buffer of the card this open holds no handle to.
                && dumb_miss != FsError::PermissionDenied
                {
                    // An amdgpu GEM offset, from this open's table only — a
                    // client cannot map a buffer it does not hold a handle to.
                    #[cfg(feature = "amdgpu")]
                    {
                        self.amdgpu_gem.mmap_frames(offset, len)
                    }
                    #[cfg(not(feature = "amdgpu"))]
                    {
                        Err(dumb_miss)
                    }
                } else {
                    Err(dumb_miss)
                }
            }
        }
    }

    fn mapping_owner(&self, offset: u64, len: usize) -> Option<Arc<dyn MmapLifetime>> {
        if let Some(lease) = retain_dumb_mapping(self.index, self.open_id, offset, len) {
            return Some(lease as Arc<dyn MmapLifetime>);
        }
        #[cfg(feature = "amdgpu")]
        if crate::drm_registry::driver_name(self.index) == Some("amdgpu") {
            // The mapping holds the buffer: GEM_CLOSE must not free pages a
            // process still maps.
            return self
                .amdgpu_gem
                .mapping_object(offset, len)
                .map(|object| Arc::new(GemMappingHold(object)) as Arc<dyn MmapLifetime>);
        }
        if crate::drm_registry::driver_name(self.index) != Some("virtio_gpu") {
            return None;
        }
        self.virtgpu
            .mapping_resource(offset, len)
            .map(|resource| resource as Arc<dyn MmapLifetime>)
    }
}

impl Drop for DriCardState {
    fn drop(&mut self) {
        // In the graphics domain already: `InstanceOwned`.
        #[cfg(feature = "intel")]
        self.events.lock().close();
        // Quiesce any virtio-gpu host resources this open created (Mesa may
        // build its render context + resources on the card node, not just the
        // render node — see the `virtgpu` field). Mirrors DriRenderFile::drop:
        // if teardown fails, `release_virtgpu_resource` retains the backing
        // rather than free pages a live host resource may still DMA into.
        let ctx_id = self.virtgpu.ctx_id();
        for (handle, resource, attached) in self.virtgpu.drain_resources() {
            crate::drm_ioctl_bridge::release_virtgpu_resource(ctx_id, resource, attached);
            if let Some(mode_state) = crate::drm_registry::mode_state(self.index) {
                mode_state.lock().close_virtgpu_handle(handle);
            }
        }
        // What this open has, a few at a time: it may be a lot, and the card is
        // locked meanwhile.
        #[cfg(feature = "amdgpu")]
        // Navi22 and Navi48 use the same bounded display numbering.
        // Phoenix has just display zero. Keep only the displays to unlight.
        let mut shown = [false; crate::amdgpu_navi48_kms::MAX_OUTPUTS];
        if let Some(mode) = crate::drm_registry::mode_state(self.index) {
            const STEP: usize = 64;
            #[cfg(feature = "amdgpu")]
            {
                let card = mode.lock();
                if card.driver_name == "amdgpu" {
                    for display in card
                        .showing_owner(self.open_id)
                        .filter_map(crate::amdgpu_native_kms::crtc_display)
                    {
                        shown[usize::from(display)] = true;
                    }
                }
            }
            // drm_fb_release: every framebuffer on its fb list, each
            // removed as RMFB removes it (atomic_remove_fb: the CRTC
            // showing it goes off and its connectors are detached).
            let mut from = Some(0);
            while let Some(after) = from {
                let mut card = mode.lock();
                from = card.release_some_framebuffers(self.open_id, after, STEP).1;
                free_released_backing(card);
            }
            // drm_gem_release: its dumb buffer handles.
            let mut is_more = true;
            while is_more {
                let mut card = mode.lock();
                is_more = card.release_file_dumb_handles(self.open_id, STEP);
                free_released_backing(card);
            }
            // drm_property_destroy_user_blobs.
            let mut from = Some(0);
            while let Some(after) = from {
                from = mode.lock().release_file_blobs(self.open_id, after, STEP);
            }
        }
        // drm_master_release: if this fd held DRM master, drop it so the device
        // is free for the next session's SET_MASTER (greeter→user handoff).
        let was_master = if let Some(ms) = crate::drm_registry::mode_state(self.index) {
            let mut ms = ms.lock();
            let was_master = ms.is_master(self.open_id);
            ms.release_unique(self.open_id);
            #[cfg(feature = "amdgpu")]
            if crate::drm_registry::driver_name(self.index) == Some("amdgpu") {
                let live_opens = OPEN_COUNT
                    .get(self.index as usize)
                    .map_or(0, |c| c.load(core::sync::atomic::Ordering::Acquire));
                // Only unlight the CRTCs if this was the final open of the device.
                // During greeter->user session handoff, the user session already has
                // card0 open; unlighting display causes the monitor to lose HDMI clock
                // and flash black before the user compositor takes over.
                if live_opens <= 1 {
                    for (display, lit) in shown.into_iter().enumerate() {
                        if lit {
                            crate::amdgpu_native_kms::request_display_active(display as u8, false);
                        }
                    }
                }
            }
            ms.master_release(self.open_id);
            ms.magic_release(self.open_id);
            was_master
        } else {
            false
        };
        #[cfg(feature = "intel")]
        if was_master && crate::intel_gpu_kms::active(self.index) {
            if let (Some(display), Some(mode)) = (
                crate::intel_gpu_kms::display(self.index),
                crate::drm_registry::mode_state(self.index),
            ) {
                // Drop cannot await. The display owner retains all fronts
                // until this serialized restoration proves the console latch.
                // Master assignment may race this task. Both it and the new
                // master's first transaction consume the same pending marker
                // under this session, so stale close work cannot restore over
                // a replacement master's already committed primary/color.
                // Declared DRIVER_2 (#4011 S4): KMS restore is
                // graphics-family state; the mode snapshot crosses
                // by value and completions are by value/atomic.
                let _ = narf_scheduler::spawn_stackful_in_domain(
                    async move {
                        let Ok(mut session) = display.session().await else {
                            return;
                        };
                        let _ = crate::drm_ioctl_bridge::intel_kms_restore_released_master(
                            &mut session,
                            &mode,
                        )
                        .await;
                    },
                    narf_lib::id::DomainId::DRIVER_2,
                );
            }
        }
        #[cfg(not(feature = "intel"))]
        let _ = was_master;
        device_closed(self.index);
    }
}

/// Whether Linux's driver for the device has `DRM_GEM_FOPS`, with
/// `drm_gem_get_unmapped_area`. i915, xe and amdgpu have file operations of their own.
fn has_gem_fops(index: u32) -> bool {
    !matches!(
        crate::drm_registry::driver_name(index),
        Some("intel-gpu" | "amdgpu")
    )
}

impl FileOps for DriCardFile {
    fn chooses_mmap_address(&self) -> bool {
        let _instance_scope =
            narf_filesystem::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_2);
        has_gem_fops(self.index)
    }
    fn mmap_backing(
        &self,
        offset: u64,
        len: usize,
    ) -> Result<narf_filesystem::MmapBacking, FsError> {
        let _instance_scope =
            narf_filesystem::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_2);
        shared_mmap_backing(DRIVER_2, self.map_buffer(offset, len)?)
    }
    /// An Intel buffer, whose pages come with the faults.
    #[cfg(feature = "intel")]
    fn mmap_object(
        &self,
        offset: u64,
        len: usize,
    ) -> Option<Result<narf_filesystem::MmapObject, FsError>> {
        if crate::drm_registry::driver_name(self.index) != Some("intel-gpu")
            || offset < 0x1000_0000_0000
        {
            return None;
        }
        let _instance_scope =
            narf_filesystem::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_2);
        intel_mmap_object(self.intel.gem.mmap_object(offset, len))
    }
    /// An amdgpu buffer's pending clear or move.
    #[cfg(feature = "amdgpu")]
    fn prepare_shared_mmap<'a>(&'a self, offset: u64, _len: usize) -> Option<FsFuture<'a, ()>> {
        let _instance_scope =
            narf_filesystem::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_2);
        let __inner = { self.amdgpu_gem.prepare_mmap(offset) };
        __inner.map(|__fut| {
            narf_filesystem::ioctl_domain::scope_future(narf_lib::id::DomainId::DRIVER_2, __fut)
        })
    }
    fn mmap_published(&self, lifetime: Option<&Arc<dyn MmapLifetime>>) {
        let _instance_scope =
            narf_filesystem::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_2);
        #[cfg(feature = "intel")]
        crate::intel_gpu_gem::cpu_mapping::published(
            lifetime.map(narf_filesystem::ioctl_domain::driver_lifetime),
        );
        #[cfg(feature = "amdgpu")]
        crate::amdgpu_gem::cpu_mapping::published(
            lifetime.map(narf_filesystem::ioctl_domain::driver_lifetime),
        );
        #[cfg(not(any(feature = "intel", feature = "amdgpu")))]
        let _ = lifetime;
    }
    /// Drain one pending DRM event (`drm_event_vblank`) into `buf`. The
    /// compositor render loop poll/select()s the fd then read()s the
    /// flip-complete event here. An empty queue is `WouldBlock`: `sys_read`
    /// maps that to `EAGAIN` for `O_NONBLOCK`, while a blocking fd parks on
    /// `event_wait` (`drm_read`).
    fn read<'a>(&'a self, _offset: u64, buf: &'a mut [u8]) -> FsFuture<'a, usize> {
        let _instance_scope =
            narf_filesystem::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_2);
        let __inner = {
            Box::pin(async move {
                let now = narf_time::wall::monotonic_ns();
                // Only surface a flip-complete event once its simulated-vblank
                // time has arrived. Linux returns 0 without consuming when `buf`
                // cannot hold the whole event; DrmEventQueue preserves that rule.
                if let Some(read) = self.events.lock().read_deliverable_event(now, buf) {
                    return Ok(read);
                }
                Err(FsError::WouldBlock)
            })
        };
        narf_filesystem::ioctl_domain::scope_future(narf_lib::id::DomainId::DRIVER_2, __inner)
    }

    /// `drm_poll`: `POLLIN | POLLRDNORM` while the front event is readable —
    /// its simulated vblank has arrived, its hardware flip completed or the
    /// vblank count it waits for began.
    fn poll_readiness(&self) -> u32 {
        let _instance_scope =
            narf_filesystem::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_2);
        let now = narf_time::wall::monotonic_ns();
        let (ready, flip_pending) = self.events.lock().poll(now);
        // A poller waiting on a flip that never comes is where a lost flip
        // strands a compositor: say so in the log, once.
        if flip_pending {
            crate::drm::card::note_flip_stalls(now);
        }
        ready
    }

    /// `drm_poll`'s `poll_wait(filp, &file_priv->event_wait, wait)`, then the
    /// mask: queued on `event_wait` before the queue is looked at, so an event
    /// becoming readable in between wakes this waiter.
    fn arm_readiness(
        &self,
        id: u64,
        interest: u32,
        waker: &core::task::Waker,
    ) -> Option<core::task::Poll<u32>> {
        let _instance_scope =
            narf_filesystem::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_2);
        Some(
            self.event_wait
                .queue()
                .arm(id, interest, waker, || self.poll_readiness()),
        )
    }

    /// The epoll registration (`ep_ptable_queue_proc` on `event_wait`) for
    /// the fd's lifetime in the set.
    fn arm_readiness_persistent(
        &self,
        id: u64,
        interest: u32,
        waker: &core::task::Waker,
    ) -> Option<u32> {
        let _instance_scope =
            narf_filesystem::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_2);
        Some(
            self.event_wait
                .queue()
                .arm_persistent(id, interest, waker, || self.poll_readiness()),
        )
    }

    fn disarm_readiness(&self, id: u64) -> bool {
        let _instance_scope =
            narf_filesystem::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_2);
        self.event_wait.queue().disarm(id);
        true
    }

    /// Every way an event becomes readable wakes `event_wait`.
    fn readiness_notifies(&self) -> bool {
        let _instance_scope =
            narf_filesystem::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_2);
        true
    }

    /// Drain the (user pointer, vblank deadline) pairs the last atomic
    /// commit's OUT_FENCE_PTR properties produced. See the field docs.
    fn drm_take_out_fences(&self) -> Vec<(u64, u64)> {
        let _instance_scope =
            narf_filesystem::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_2);
        let pairs = core::mem::take(&mut *self.pending_out_fences.lock());
        // The syscall layer reads and frees them. One pair a CRTC.
        narf_lib::sync::with_shared_alloc(|| pairs.clone())
    }

    /// Consume this task's pending fenced-EXECBUFFER fence for FENCE_FD_OUT.
    fn drm_execbuf_fence(&self) -> Option<TcbArc<dyn narf_filesystem::DrmFence>> {
        let _instance_scope =
            narf_filesystem::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_2);
        self.virtgpu.take_execbuf_fence()
    }

    fn drm_execbuf_context(&self, ring_idx: u32) -> Option<u64> {
        let _instance_scope =
            narf_filesystem::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_2);
        Some(self.virtgpu.execbuf_context(ring_idx))
    }

    fn write<'a>(&'a self, _offset: u64, _buf: &'a [u8]) -> FsFuture<'a, usize> {
        let _instance_scope =
            narf_filesystem::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_2);
        let __inner = { Box::pin(async move { Err(FsError::InvalidData) }) };
        narf_filesystem::ioctl_domain::scope_future(narf_lib::id::DomainId::DRIVER_2, __inner)
    }

    fn stat(&self) -> Stat {
        let _instance_scope =
            narf_filesystem::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_2);
        let perms = self.metadata.lock().perms;
        Stat {
            size: 0,
            blocks: 0,
            mode: Mode {
                file_type: FileType::Special,
                perms,
            },
            mtime_cycles: 0,
        }
    }

    /// `st_rdev` = DRM_MAJOR(226):minor(card index). See [`card_rdev`].
    fn rdev(&self) -> u64 {
        let _instance_scope =
            narf_filesystem::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_2);
        card_rdev(self.index)
    }

    /// The devtmpfs node's inode: every open of `/dev/dri/cardN` is the
    /// same inode on Linux, so it reports devfs's number for this `rdev`.
    fn ino(&self) -> u64 {
        let _instance_scope =
            narf_filesystem::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_2);
        narf_filesystem::devfs::char_device_inode(self.rdev())
    }

    fn owners(&self) -> (u32, u32) {
        let _instance_scope =
            narf_filesystem::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_2);
        let m = self.metadata.lock();
        (m.uid, m.gid)
    }

    fn set_owners<'a>(&'a self, uid: u32, gid: u32) -> FsFuture<'a, ()> {
        let _instance_scope =
            narf_filesystem::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_2);
        let __inner = {
            let mut metadata = self.metadata.lock();
            metadata.uid = uid;
            metadata.gid = gid;
            Box::pin(async { Ok(()) })
        };
        narf_filesystem::ioctl_domain::scope_future(narf_lib::id::DomainId::DRIVER_2, __inner)
    }

    fn set_perms<'a>(&'a self, perms: u16) -> FsFuture<'a, ()> {
        let _instance_scope =
            narf_filesystem::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_2);
        let __inner = {
            self.metadata.lock().perms = perms & 0o7777;
            Box::pin(async { Ok(()) })
        };
        narf_filesystem::ioctl_domain::scope_future(narf_lib::id::DomainId::DRIVER_2, __inner)
    }

    // POSIX-ACL xattr storage on the shared per-device metadata — see the
    // `drm_node_*_xattr` helpers. logind's udev `uaccess` builtin setxattr's the
    // active session's ACL here; the open-time permission check reads it back.
    fn get_xattr<'a>(&'a self, name: &'a str) -> FsFuture<'a, Vec<u8>> {
        let _instance_scope =
            narf_filesystem::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_2);
        let __inner = {
            let r = drm_node_get_xattr(&self.metadata, name)
                .and_then(|value| shared_vec(DRIVER_2, value));
            Box::pin(async move { r })
        };
        narf_filesystem::ioctl_domain::scope_future(narf_lib::id::DomainId::DRIVER_2, __inner)
    }

    fn set_xattr<'a>(&'a self, name: &'a str, value: &'a [u8], _flags: u32) -> FsFuture<'a, ()> {
        let _instance_scope =
            narf_filesystem::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_2);
        let __inner = {
            let r = drm_node_set_xattr(&self.metadata, name, value);
            Box::pin(async move { r })
        };
        narf_filesystem::ioctl_domain::scope_future(narf_lib::id::DomainId::DRIVER_2, __inner)
    }

    fn list_xattr<'a>(&'a self) -> FsFuture<'a, Vec<u8>> {
        let _instance_scope =
            narf_filesystem::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_2);
        let __inner = {
            let out = shared_vec(DRIVER_2, drm_node_list_xattr(&self.metadata));
            Box::pin(async move { out })
        };
        narf_filesystem::ioctl_domain::scope_future(narf_lib::id::DomainId::DRIVER_2, __inner)
    }

    fn remove_xattr<'a>(&'a self, name: &'a str) -> FsFuture<'a, ()> {
        let _instance_scope =
            narf_filesystem::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_2);
        let __inner = {
            let r = drm_node_remove_xattr(&self.metadata, name);
            Box::pin(async move { r })
        };
        narf_filesystem::ioctl_domain::scope_future(narf_lib::id::DomainId::DRIVER_2, __inner)
    }

    /// drm_show_fdinfo.
    fn show_fdinfo(&self, out: &mut String) {
        #[cfg(feature = "amdgpu")]
        narf_filesystem::ioctl_domain::scope_fdinfo(
            narf_lib::id::DomainId::DRIVER_2,
            out,
            |lines| drm_show_fdinfo(self.index, &self.amdgpu_gem, lines),
        );
        #[cfg(not(feature = "amdgpu"))]
        let _ = out;
    }

    /// DRM_IOCTL_* dispatch for `/dev/dri/card<N>`. Primary-node fd
    /// implies authenticated master per `DrmFileCtx::primary_master`
    /// so the modesetting ioctls are reachable.
    fn ioctl(&self, cmd: u32, arg: usize) -> Result<u64, FsError> {
        crate::drm_ioctl_bridge::reset_invalid_line();
        let result = (|| -> Result<u64, FsError> {
            #[cfg(feature = "intel")]
            if let Some(result) = self.intel.dispatch_card(
                self.index,
                cmd,
                arg as u64,
                &crate::intel_gpu_render::GuardedIoctl,
            ) {
                return result;
            }
            // A framebuffer of one of this open's Intel GEM buffers (primary node
            // only: the render node refuses KMS).
            #[cfg(feature = "intel")]
            if let Some(result) = crate::drm_ioctl_bridge::intel_addfb2_bo(
                self.index,
                self.open_id,
                cmd,
                arg,
                &self.intel.gem,
            ) {
                return result;
            }
            // Mesa's GBM/EGL compositor context is created on the PRIMARY (card)
            // node and issues the VIRTGPU driver ioctls (GETPARAM/GET_CAPS/
            // CONTEXT_INIT/RESOURCE_CREATE/EXECBUFFER/…) there — every one is
            // `DRM_RENDER_ALLOW` in Linux, which the primary node serves for an
            // authenticated client (`drivers/gpu/drm/virtio/virtgpu_ioctl.c`).
            // Route them to this open's per-open virtio-gpu dispatcher FIRST,
            // exactly as DriRenderFile does, then fall through to the card/KMS
            // path for everything else (dispatch_virtgpu_render returns
            // `Unsupported` for non-VIRTGPU cmds). Without this the card-node
            // probe returned ENOTTY and Mesa dropped every GL client to llvmpipe.
            // GEM_CLOSE goes there on every card: another driver's card may
            // hold a virtio-gpu buffer imported through PRIME in that table.
            if crate::drm_registry::driver_name(self.index) == Some("virtio_gpu")
                || cmd == crate::drm_uapi::DRM_IOCTL_GEM_CLOSE
            {
                match crate::drm_ioctl_bridge::dispatch_virtgpu_render_for_card(
                    self.index,
                    self.open_id,
                    cmd,
                    arg,
                    &self.virtgpu,
                ) {
                    Err(FsError::Unsupported) => {}
                    result => return result,
                }
            }
            // The amdgpu private UAPI is answered on the card node too: a client
            // that opened card0 rather than renderD128 asks `AMDGPU_INFO` there,
            // and Linux serves it from both (the INFO ioctl carries neither
            // DRM_AUTH nor DRM_MASTER in amdgpu's table).
            #[cfg(feature = "amdgpu")]
            if crate::drm_registry::driver_name(self.index) == Some("amdgpu") {
                // DRM syncobjs, in this open's table (the one CS signals).
                if let Some(result) =
                    crate::drm_ioctl_bridge::dispatch_syncobj(cmd, arg, &self.virtgpu, true)
                {
                    return result;
                }
                if let Some(result) =
                    crate::drm_ioctl_bridge::amdgpu_get_cap_for(Some(self.index), cmd, arg)
                {
                    return result;
                }
                if let Some(result) =
                    crate::drm_ioctl_bridge::amdgpu_dumb_metadata(self.index, cmd, arg)
                {
                    return result;
                }
                // Dumb buffers in this open's GEM table (VRAM ones on Navi48).
                if let Some(result) =
                    crate::drm_ioctl_bridge::amdgpu_dumb(self.index, cmd, arg, &self.amdgpu_gem)
                {
                    return result;
                }
                // A legacy cursor of one of them.
                if let Some(result) = crate::drm_ioctl_bridge::amdgpu_cursor_bo(
                    self.index,
                    self.open_id,
                    cmd,
                    arg,
                    &self.amdgpu_gem,
                ) {
                    return result;
                }
                // GETFB/GETFB2 with a handle in this open's GEM table.
                if let Some(result) = crate::drm_ioctl_bridge::amdgpu_getfb_bo(
                    self.index,
                    self.open_id,
                    cmd,
                    arg,
                    &self.amdgpu_gem,
                    // CAP_SYS_ADMIN = 21.
                    narf_filesystem::caller_capable(21),
                ) {
                    return result;
                }
                // A framebuffer of one of this open's amdgpu GEM buffers.
                if let Some(result) = crate::drm_ioctl_bridge::amdgpu_addfb2_bo(
                    self.index,
                    self.open_id,
                    cmd,
                    arg,
                    &self.amdgpu_gem,
                ) {
                    return result;
                }
                match crate::amdgpu_gem::dispatch(cmd, arg, &self.amdgpu_gem) {
                    Err(FsError::Unsupported) => {}
                    result => return result,
                }
                match crate::amdgpu_vm::dispatch(
                    cmd,
                    arg,
                    &self.amdgpu_vm,
                    &self.amdgpu_gem,
                    Some(self.virtgpu.syncobjs()),
                ) {
                    Err(FsError::Unsupported) => {}
                    result => return result,
                }
                match crate::amdgpu_bo_list::dispatch(
                    cmd,
                    arg,
                    &self.amdgpu_bo_lists,
                    &self.amdgpu_gem,
                ) {
                    Err(FsError::Unsupported) => {}
                    result => return result,
                }
                match crate::amdgpu_cs::dispatch(cmd, arg, &self.amdgpu_vm, &self.amdgpu_ctx) {
                    Err(FsError::Unsupported) => {}
                    result => return result,
                }
                match crate::amdgpu_ctx::dispatch(
                    cmd,
                    arg,
                    &self.amdgpu_ctx,
                    // `drm_is_current_master(filp)`: whether THIS open holds it.
                    crate::drm_registry::mode_state(self.index)
                        .is_some_and(|m| m.lock().is_master(self.open_id)),
                ) {
                    Err(FsError::Unsupported) => {}
                    result => return result,
                }
                match crate::amdgpu_info::dispatch_for(cmd, arg, Some(&self.amdgpu_vm)) {
                    Err(FsError::Unsupported) => {}
                    result => return result,
                }
                if let Some(result) = crate::drm_ioctl_bridge::without_kms(self.index, cmd, arg) {
                    return result;
                }
            }
            crate::drm_ioctl_bridge::dispatch_card_for_file(
                self.index,
                self.open_id,
                cmd,
                arg,
                /*render*/ false,
                &self.client_caps,
                Some(&self.events),
                Some(&self.pending_out_fences),
            )
        })();
        crate::drm_ioctl_bridge::note_drm_fd_einval(cmd, &result);
        result
    }

    fn ioctl_domain(&self) -> narf_lib::id::DomainId {
        narf_lib::id::DomainId::DRIVER_2
    }

    fn ioctl_user<'a>(
        &'a self,
        cmd: u32,
        arg: u64,
        context: &'a dyn narf_filesystem::IoctlContext,
    ) -> FsFuture<'a, u64> {
        Box::pin(async move {
            crate::drm_ioctl_bridge::reset_invalid_line();
            let result = async move {
                // drm_ioctl: drm_file_update_pid, then the core table.
                self.drm_file.file().update_pid();
                if cmd == crate::drm_file::DRM_IOCTL_SET_CLIENT_NAME {
                    return crate::drm_file::set_client_name_ioctl(
                        self.drm_file.file(),
                        arg,
                        context,
                    );
                }
                // drm_setmaster_ioctl and drm_dropmaster_ioctl ask who the
                // caller is before they look at the master. An unplugged
                // device is ENODEV to everyone, from the dispatcher.
                if matches!(
                    crate::drm::ioctl::IoctlCmd::from_raw(crate::drm_uapi::ioc_nr(cmd)),
                    crate::drm::ioctl::IoctlCmd::SetMaster
                        | crate::drm::ioctl::IoctlCmd::DropMaster
                ) && crate::drm_registry::is_present(self.index)
                {
                    self.drm_file
                        .file()
                        .check_master_perm(context.capable(crate::drm_file::CAP_SYS_ADMIN))?;
                }
                #[cfg(feature = "intel")]
                if let Some(result) = self
                    .intel
                    .dispatch_card_user(self.index, cmd, arg, context)
                    .await
                {
                    return result;
                }
                #[cfg(feature = "intel")]
                if let Some(result) = crate::drm_ioctl_bridge::intel_kms_async(
                    self.index,
                    self.open_id,
                    cmd,
                    arg,
                    context,
                    Some(&self.events),
                    Some(&self.pending_out_fences),
                    &self.intel.gem,
                )
                .await
                {
                    return result;
                }
                // amdgpu_drm_ioctl: pm_runtime_get_sync … put_autosuspend.
                #[cfg(feature = "amdgpu")]
                #[cfg(feature = "amdgpu")]
                let _rpm = crate::amdgpu_navi48_runtime_pm::ioctl_enter(self.index).await?;
                #[cfg(not(feature = "amdgpu"))]
                let _rpm = ();
                #[cfg(not(feature = "amdgpu"))]
                let _rpm = ();
                if crate::drm_registry::driver_name(self.index) == Some("virtio_gpu")
                    && crate::drm_ioctl_bridge::is_virtgpu_wait_ioctl(cmd)
                {
                    return crate::drm_ioctl_bridge::wait_virtgpu_render(
                        arg as usize,
                        &self.virtgpu,
                    )
                    .await;
                }
                // Atomic KMS commits consume their explicit sync_file dependency
                // before taking the DRM mode-state lock. The helper either parks
                // this syscall for a device-fence re-poll (with no side effect),
                // or completes the bounded kernel-only fallback wait. This keeps
                // a render submission from deadlocking behind the scanout path.
                if crate::drm_registry::driver_name(self.index) == Some("virtio_gpu")
                && cmd == crate::drm_uapi::DRM_IOCTL_MODE_ATOMIC
                // Preserve DRM_MASTER errno precedence: an unprivileged
                // primary open reaches the normal dispatcher, which returns
                // EACCES without first importing user fence descriptors.
                && crate::drm_registry::mode_state(self.index)
                    .is_some_and(|state| state.lock().is_master(self.open_id))
                {
                    crate::drm_ioctl_bridge::wait_atomic_in_fences(arg, context)?;
                }
                // DRM syncobjs from a user open: fd export/import and waits
                // that park this syscall. amdgpu has timelines, virtio-gpu not.
                let driver = crate::drm_registry::driver_name(self.index);
                if matches!(driver, Some("amdgpu") | Some("virtio_gpu")) {
                    if let Some(result) = crate::drm_ioctl_bridge::dispatch_syncobj_user(
                        cmd,
                        arg as usize,
                        &self.virtgpu,
                        driver == Some("amdgpu"),
                        context,
                    )
                    .await
                    {
                        return result;
                    }
                }
                // drm_getclient, which libdrm's amdgpu_get_auth issues on every
                // primary node before anything else.
                if cmd == crate::drm_ioctl_bridge::DRM_IOCTL_GET_CLIENT {
                    let authenticated = crate::drm_registry::mode_state(self.index)
                        .is_some_and(|m| m.lock().is_master(self.open_id));
                    return crate::drm_ioctl_bridge::get_client(arg, context, authenticated);
                }
                // A blocking vblank wait sleeps until its vblank.
                if crate::drm_ioctl_bridge::is_wait_vblank_ioctl(cmd) {
                    return crate::drm_ioctl_bridge::wait_vblank_for_file(
                        self.index,
                        arg as usize,
                        &self.events,
                    )
                    .await;
                }
                #[cfg(feature = "amdgpu")]
                #[cfg(feature = "amdgpu")]
                if crate::drm_registry::driver_name(self.index) == Some("amdgpu") {
                    if let Some(result) =
                        crate::amdgpu_info::dispatch_live(self.index, cmd, arg as usize).await
                    {
                        return result;
                    }
                }
                #[cfg(feature = "amdgpu")]
                #[cfg(feature = "amdgpu")]
                if crate::drm_registry::driver_name(self.index) == Some("amdgpu") {
                    if let Some(result) =
                        crate::amdgpu_gem::dispatch_async(cmd, arg as usize, &self.amdgpu_gem).await
                    {
                        return result;
                    }
                    // Closing a handle ends the buffer's mappings.
                    if let Some(handle) =
                        crate::amdgpu_vm::closed_handle(cmd, arg as usize, /*dumb*/ true)
                    {
                        let handle = handle?;
                        if !self.virtgpu.holds(handle)
                            && crate::amdgpu_vm::close_handle(
                                handle,
                                &self.amdgpu_vm,
                                &self.amdgpu_gem,
                            )
                            .await
                        {
                            return Ok(0);
                        }
                    }
                    if let Some(result) = crate::drm_ioctl_bridge::amdgpu_create_dumb_async(
                        self.index,
                        cmd,
                        arg as usize,
                        &self.amdgpu_gem,
                    )
                    .await
                    {
                        return result;
                    }
                    if let Some(result) = crate::drm_ioctl_bridge::amdgpu_kms_async(
                        self.index,
                        self.open_id,
                        cmd,
                        arg as usize,
                        &self.amdgpu_gem,
                        Some(&self.events),
                        Some(&self.pending_out_fences),
                    )
                    .await
                    {
                        return result;
                    }
                    if let Some(result) = crate::amdgpu_vm::dispatch_async(
                        cmd,
                        arg as usize,
                        &self.amdgpu_vm,
                        &self.amdgpu_gem,
                        Some(self.virtgpu.syncobjs()),
                    )
                    .await
                    {
                        return result;
                    }
                }
                // amdgpu CS and WAIT_CS park on a card whose queue runs them.
                #[cfg(feature = "amdgpu")]
                #[cfg(feature = "amdgpu")]
                if crate::drm_registry::driver_name(self.index) == Some("amdgpu")
                    && crate::amdgpu_cs::is_async_ioctl(cmd)
                {
                    let open = crate::amdgpu_cs::CsOpen {
                        vm: &self.amdgpu_vm,
                        gem: &self.amdgpu_gem,
                        ctx: &self.amdgpu_ctx,
                        syncobjs: self.virtgpu.syncobjs(),
                        bo_lists: &self.amdgpu_bo_lists,
                        files: Some(context),
                    };
                    match crate::amdgpu_cs::dispatch_async(self.index, cmd, arg as usize, &open)
                        .await
                    {
                        Err(FsError::Unsupported) => {}
                        result => return result,
                    }
                }
                self.ioctl(cmd, arg as usize)
            }
            .await;
            crate::drm_ioctl_bridge::note_drm_fd_einval(cmd, &result);
            result
        })
    }

    /// DRM dumb-buffer mmap: resolve a MAP_DUMB fake offset to the
    /// physical frames of the dumb buffer. Called by `sys_mmap` for
    /// MAP_SHARED on this fd.
    ///
    /// `offset` is the value returned by DRM_IOCTL_MODE_MAP_DUMB
    /// (`gem_handle << 12`). `len` must be ≤ the buffer's allocation.
    ///
    /// A Linux primary-node `drm_file` has ONE mmap-offset namespace: the
    /// fake offset a VIRTGPU_MAP hands out is mmap'd on the same card fd.
    /// Mesa's GBM/EGL stack runs its whole virgl winsys on `card0` (it
    /// never switches to the render node when the caller handed it a
    /// card fd), so a dumb-table miss must fall through to this open's
    /// virtio-gpu resource namespace — exactly what `DriRenderFile`
    /// serves. Without the fallback, kmscube's first buffer map produced
    /// an unbackable mapping and a fatal fault at first write.
    fn mmap_frames(&self, offset: u64, len: usize) -> Result<Vec<u64>, FsError> {
        let _instance_scope =
            narf_filesystem::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_2);
        shared_vec(DRIVER_2, self.buffer_frames(offset, len)?)
    }

    fn mmap_lifetime(&self, offset: u64, len: usize) -> Option<Arc<dyn MmapLifetime>> {
        let _instance_scope =
            narf_filesystem::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_2);
        self.mapping_owner(offset, len)
            .map(|owner| shared_lifetime(DRIVER_2, owner))
    }

    /// This IS a DRM master card node — hand back its index so
    /// `sys_ioctl(DRM_IOCTL_PRIME_HANDLE_TO_FD)` can export a GEM handle
    /// on this card as a fresh dma-buf fd.
    fn as_drm_card_index(&self) -> Option<u32> {
        let _instance_scope =
            narf_filesystem::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_2);
        Some(self.index)
    }

    fn drm_prime_export_file(&self, gem_handle: u32) -> Result<TcbArc<dyn FileOps>, FsError> {
        let _instance_scope =
            narf_filesystem::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_2);
        #[cfg(feature = "intel")]
        if crate::drm_registry::driver_name(self.index) == Some("intel-gpu") {
            return Ok(intel_dma_buf_file(
                self.index,
                self.intel.gem.export_object(gem_handle)?,
            ));
        }
        #[cfg(feature = "amdgpu")]
        #[cfg(feature = "amdgpu")]
        if let Some(object) = self.amdgpu_gem.object(gem_handle) {
            return amdgpu_dma_buf_file(object);
        }
        if let Some(resource) = self.virtgpu.export_resource(gem_handle) {
            return Ok(narf_filesystem::ioctl_domain::shared_file(
                VirtGpuPrimeDmaBufFile {
                    resource: InstanceOwned::new(DRIVER_2, resource),
                    inode: dma_buf_inode(),
                },
            ));
        }
        // A dumb buffer of the card, by this open's handle; ENOENT for any
        // other number (drm_gem_object_lookup in the calling file's table).
        prime_export_dumb(self.index, self.open_id, gem_handle).ok_or(FsError::NotFound)
    }

    fn drm_prime_import_file(&self, dmabuf: &TcbArc<dyn FileOps>) -> Result<u32, FsError> {
        let _instance_scope =
            narf_filesystem::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_2);
        #[cfg(feature = "intel")]
        if crate::drm_registry::driver_name(self.index) == Some("intel-gpu") {
            return intel_prime_import(self.index, &self.intel.gem, dmabuf);
        }
        #[cfg(feature = "amdgpu")]
        if crate::drm_registry::driver_name(self.index) == Some("amdgpu") {
            return amdgpu_prime_import(&self.amdgpu_gem, dmabuf);
        }
        #[cfg(feature = "amdgpu")]
        if let Some(amdgpu) = dmabuf
            .as_any()
            .and_then(|any| any.downcast_ref::<AmdgpuDmaBufFile>())
        {
            return self.amdgpu_gem.import(&amdgpu.object);
        }
        // Legacy KMS dumb buffers use the card-global GEM numbers. They
        // are not VirtIO resources: resolve their existing handle before the
        // VirtIO downcast. The exported lease pins the backing; do not grant
        // another card a coincidentally equal handle. This open gets a handle
        // of its own, with its own reference, unless it has one already.
        if let Some(prime) = dmabuf
            .as_any()
            .and_then(|any| any.downcast_ref::<PrimeDmaBufFile>())
        {
            if prime.backing.card_index != self.index {
                return Err(FsError::InvalidData);
            }
            if !crate::drm_registry::is_present(self.index) {
                return Err(FsError::NoDevice);
            }
            let mode_state =
                crate::drm_registry::mode_state(self.index).ok_or(FsError::NoDevice)?;
            let mut card = mode_state.lock();
            let live =
                card.gem.lookup(prime.gem_handle).is_some_and(|object| {
                    object.phys == prime.phys && object.size == prime.byte_len
                }) && card.dumb_backing(prime.gem_handle).is_some_and(|backing| {
                    backing.phys == prime.phys && backing.byte_len == prime.byte_len
                });
            return if live && card.open_dumb_handle(self.open_id, prime.gem_handle) {
                Ok(prime.gem_handle)
            } else {
                Err(FsError::InvalidData)
            };
        }
        let prime = dmabuf
            .as_any()
            .and_then(|any| any.downcast_ref::<VirtGpuPrimeDmaBufFile>())
            .ok_or(FsError::InvalidData)?;
        if let Some(handle) = self.virtgpu.handle_for_resource(&prime.resource) {
            return Ok(handle);
        }
        let mode_state = crate::drm_registry::mode_state(self.index).ok_or(FsError::InvalidData)?;
        let handle = loop {
            let candidate = self.virtgpu.allocate_handle();
            if mode_state.lock().gem.lookup(candidate).is_none() {
                break candidate;
            }
        };
        mode_state
            .lock()
            .register_virtgpu_import(self.open_id, handle, Arc::clone(&prime.resource))
            .map_err(|_| FsError::OutOfMemory)?;
        if let Err(error) = self
            .virtgpu
            .import_resource(handle, Arc::clone(&prime.resource))
        {
            mode_state.lock().close_virtgpu_handle(handle);
            return Err(error);
        }
        Ok(handle)
    }
}

// ── PrimeDmaBufFile ─────────────────────────────────────────────────────────

/// Linux `dma_buf_poll` for a dma-buf file, whose type provides
/// `dma_buf_object`: every dma-buf file polls its buffer's reservation and
/// waits on the buffer's `dmabuf->poll`, which its fence callbacks wake.
macro_rules! dma_buf_poll_ops {
    () => {
        fn poll_readiness(&self) -> u32 {
            let _instance_scope = narf_filesystem::ioctl_domain::enter_instance(DRIVER_2);
            self.dma_buf_object().poll_readiness()
        }

        fn arm_readiness(
            &self,
            id: u64,
            interest: u32,
            waker: &core::task::Waker,
        ) -> Option<core::task::Poll<u32>> {
            let _instance_scope = narf_filesystem::ioctl_domain::enter_instance(DRIVER_2);
            Some(self.dma_buf_object().arm_readiness(id, interest, waker))
        }

        fn arm_readiness_persistent(
            &self,
            id: u64,
            interest: u32,
            waker: &core::task::Waker,
        ) -> Option<u32> {
            let _instance_scope = narf_filesystem::ioctl_domain::enter_instance(DRIVER_2);
            Some(
                self.dma_buf_object()
                    .arm_readiness_persistent(id, interest, waker),
            )
        }

        fn disarm_readiness(&self, id: u64) -> bool {
            let _instance_scope = narf_filesystem::ioctl_domain::enter_instance(DRIVER_2);
            self.dma_buf_object().disarm_readiness(id);
            true
        }

        /// A fence callback wakes the buffer's pollers as each fence signals.
        fn readiness_notifies(&self) -> bool {
            true
        }
    };
}

/// The fd handed back by `DRM_IOCTL_PRIME_HANDLE_TO_FD` — a dma-buf
/// exporting a dumb buffer's physical frames. Mesa GBM's `gbm_bo_get_fd`
/// needs this fd to CPU-mmap the buffer it renders into (the kwin QPainter
/// swapchain). The frames are the SAME contiguous pages the GEM handle's
/// dumb backing owns, so a client's writes land exactly where the scanout
/// blit (SETCRTC / page-flip) reads from.
///
/// The file owns one reference to the Card's `DumbBacking`. Closing the GEM
/// handle therefore cannot recycle the frames while this dma-buf fd or one of
/// its mappings remains live.
#[derive(Debug)]
pub struct PrimeDmaBufFile {
    /// Physical base of the contiguous dumb allocation.
    phys: u64,
    /// Byte length (page-rounded).
    byte_len: usize,
    /// The GEM handle this dma-buf was exported from. `PRIME_FD_TO_HANDLE`
    /// re-imports the fd back to this same handle (single-card round-trip:
    /// a compositor exports its render buffer, then imports it to build a
    /// KMS framebuffer to scan out).
    gem_handle: u32,
    /// Pins the backing from PRIME export through final fd/mapping teardown.
    /// Shared memory, and its drop enters the graphics domain.
    backing: Arc<DumbBackingLease>,
    /// The dumb buffer's reservation and name, shared with every other
    /// export of the same handle (it lives on the card's `DumbBacking`).
    dma_buf: InstanceOwned<Arc<narf_filesystem::dma_buf::DmaBufObject>>,
    /// This dma-buf's inode. See [`dma_buf_inode`].
    inode: narf_filesystem::inode_id::InodeId,
}

// LINUX-GAP: Linux caches the dma_buf on the GEM object
// (`drm_gem_prime_handle_to_dmabuf` reuses `obj->dma_buf`), so exporting one
// handle twice yields the same inode; NARF mints a file, and an inode, per
// export.
use narf_filesystem::dma_buf::dma_buf_inode;

/// Intel PRIME export of system or VRAM storage. The same card imports the
/// object itself; another Intel card attaches through `intel_gpu_prime`
/// (peer-to-peer or migration). Sync-file imports join the shared
/// reservation independently of current backend readiness.
#[cfg(feature = "intel")]
#[derive(Debug)]
struct IntelPrimeDmaBufFile {
    card: u32,
    object: InstanceOwned<crate::intel_gpu_gem::ExportRef>,
    inode: narf_filesystem::inode_id::InodeId,
}

/// `FileOps::mmap_object` for a buffer. One that the CPU does not reach leaves the
/// `mmap` to the path that refuses it.
#[cfg(feature = "intel")]
fn intel_mmap_object(
    object: Result<narf_filesystem::MmapObject, FsError>,
) -> Option<Result<narf_filesystem::MmapObject, FsError>> {
    match object {
        Err(FsError::Unsupported) => None,
        object => Some(object),
    }
}

/// A dma-buf of `object` on `card`. Re-exporting a foreign import names the
/// original buffer and card (`drm_gem_prime_handle_to_dmabuf` returns
/// `import_attach->dmabuf`).
#[cfg(feature = "intel")]
pub(crate) fn intel_dma_buf_file(
    card: u32,
    object: narf_lib::tcb_arena::TcbArc<crate::intel_gpu_gem::GemObject>,
) -> TcbArc<dyn FileOps> {
    let (card, object) = object.prime_origin().unwrap_or((card, object));
    // Shared header: the syscall layer installs this into the
    // caller's fd table after the instance scope closes.
    narf_filesystem::ioctl_domain::shared_file(IntelPrimeDmaBufFile {
        card,
        object: InstanceOwned::new(DRIVER_2, crate::intel_gpu_gem::ExportRef::new(object)),
        inode: dma_buf_inode(),
    })
}

#[cfg(feature = "intel")]
pub(crate) fn intel_prime_import(
    card: u32,
    gem: &crate::intel_gpu_gem::GemState,
    dmabuf: &TcbArc<dyn FileOps>,
) -> Result<u32, FsError> {
    let prime = dmabuf
        .as_any()
        .and_then(|any| any.downcast_ref::<IntelPrimeDmaBufFile>())
        .ok_or(FsError::InvalidData)?;
    if prime.card != card {
        return crate::intel_gpu_prime::import_foreign(card, gem, prime.card, &prime.object);
    }
    gem.import(&prime.object)
}

#[cfg(feature = "intel")]
impl IntelPrimeDmaBufFile {
    fn dma_buf_object(&self) -> &narf_filesystem::dma_buf::DmaBufObject {
        &self.object.dma_buf
    }
}

#[cfg(feature = "intel")]
impl FileOps for IntelPrimeDmaBufFile {
    dma_buf_poll_ops!();

    fn as_any(&self) -> Option<&dyn core::any::Any> {
        Some(self)
    }
    fn ino(&self) -> u64 {
        let _instance_scope =
            narf_filesystem::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_2);
        self.inode.ino
    }
    fn inode_attrs(&self) -> narf_filesystem::InodeAttrs {
        let _instance_scope =
            narf_filesystem::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_2);
        self.inode.attrs()
    }
    fn read<'a>(&'a self, _offset: u64, _buf: &'a mut [u8]) -> FsFuture<'a, usize> {
        let _instance_scope =
            narf_filesystem::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_2);
        let __inner = { Box::pin(async { Err(FsError::InvalidData) }) };
        narf_filesystem::ioctl_domain::scope_future(narf_lib::id::DomainId::DRIVER_2, __inner)
    }
    fn write<'a>(&'a self, _offset: u64, _buf: &'a [u8]) -> FsFuture<'a, usize> {
        let _instance_scope =
            narf_filesystem::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_2);
        let __inner = { Box::pin(async { Err(FsError::InvalidData) }) };
        narf_filesystem::ioctl_domain::scope_future(narf_lib::id::DomainId::DRIVER_2, __inner)
    }
    fn stat(&self) -> Stat {
        let _instance_scope =
            narf_filesystem::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_2);
        Stat {
            size: self.object.size(),
            blocks: self.object.size().div_ceil(512),
            mode: Mode {
                file_type: FileType::Special,
                perms: 0o600,
            },
            mtime_cycles: 0,
        }
    }
    fn mmap_backing(
        &self,
        offset: u64,
        len: usize,
    ) -> Result<narf_filesystem::MmapBacking, FsError> {
        let _instance_scope =
            narf_filesystem::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_2);
        let backing = crate::intel_gpu_gem::GemObject::backing(&self.object, offset, len)?;
        shared_mmap_backing(DRIVER_2, backing)
    }
    /// `drm_gem_dmabuf_mmap`: the buffer, whose pages come with the faults.
    fn mmap_object(
        &self,
        offset: u64,
        len: usize,
    ) -> Option<Result<narf_filesystem::MmapObject, FsError>> {
        let _instance_scope =
            narf_filesystem::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_2);
        intel_mmap_object(crate::intel_gpu_gem::GemObject::mmap_object(
            &self.object,
            0,
            offset,
            len,
        ))
    }
    fn dma_buf_vmap<'a>(
        &'a self,
    ) -> Option<FsFuture<'a, Arc<dyn narf_filesystem::dma_buf::DmaBufVmap>>> {
        let _instance_scope =
            narf_filesystem::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_2);
        let __inner = {
            Some(Box::pin(crate::intel_gpu_gem::cpu_mapping::vmap(
                self.card,
                self.object.share(),
            )))
        };
        __inner.map(|__fut| {
            narf_filesystem::ioctl_domain::scope_vmap(narf_lib::id::DomainId::DRIVER_2, __fut)
        })
    }
    fn mmap_published(&self, lifetime: Option<&Arc<dyn MmapLifetime>>) {
        let _instance_scope =
            narf_filesystem::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_2);
        crate::intel_gpu_gem::cpu_mapping::published(
            lifetime.map(narf_filesystem::ioctl_domain::driver_lifetime),
        );
    }
    fn mmap_frames(&self, offset: u64, len: usize) -> Result<Vec<u64>, FsError> {
        let _instance_scope =
            narf_filesystem::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_2);
        let backing = crate::intel_gpu_gem::GemObject::backing(&self.object, offset, len)?;
        shared_vec(DRIVER_2, backing.frames)
    }
    fn mmap_lifetime(&self, offset: u64, len: usize) -> Option<Arc<dyn MmapLifetime>> {
        let _instance_scope =
            narf_filesystem::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_2);
        crate::intel_gpu_gem::GemObject::backing(&self.object, offset, len)
            .ok()?
            .lifetime
            .map(|owner| shared_lifetime(DRIVER_2, owner))
    }
    fn ioctl_domain(&self) -> narf_lib::id::DomainId {
        narf_lib::id::DomainId::DRIVER_2
    }

    fn ioctl_user<'a>(
        &'a self,
        cmd: u32,
        arg: u64,
        context: &'a dyn narf_filesystem::IoctlContext,
    ) -> FsFuture<'a, u64> {
        Box::pin(async move {
            use narf_filesystem::dma_buf::*;
            if matches!(
                cmd,
                DMA_BUF_SET_NAME_A | DMA_BUF_SET_NAME_B | DMA_BUF_IOCTL_EXPORT_SYNC_FILE
            ) {
                return dma_buf_ioctl(&self.object.dma_buf, cmd, arg, context);
            }
            if cmd == DMA_BUF_IOCTL_IMPORT_SYNC_FILE {
                let mut raw = [0; 8];
                context.read(arg, &mut raw)?;
                let flags = u32::from_le_bytes(raw[..4].try_into().unwrap()) as u64;
                if flags & !DMA_BUF_SYNC_RW != 0 || flags & DMA_BUF_SYNC_RW == 0 {
                    return Err(FsError::InvalidData);
                }
                let fd = i32::from_le_bytes(raw[4..].try_into().unwrap());
                let fences = context.sync_file_fences(fd).ok_or(FsError::InvalidData)?;
                self.object
                    .import_fences(fences, flags & DMA_BUF_SYNC_WRITE != 0);
                return Ok(0);
            }
            if cmd != DMA_BUF_IOCTL_SYNC {
                return Err(FsError::Unsupported);
            }
            let mut bytes = [0; 8];
            context.read(arg, &mut bytes)?;
            let flags = u64::from_le_bytes(bytes);
            if flags & !7 != 0 || flags & 3 == 0 {
                return Err(FsError::InvalidData);
            }
            if flags & DMA_BUF_SYNC_END == 0 {
                if !self.object.idle(flags & DMA_BUF_SYNC_WRITE != 0)
                    && context.restart_after(1_000_000)
                {
                    return Err(FsError::WouldBlock);
                }
                self.object
                    .wait_idle(flags & DMA_BUF_SYNC_WRITE != 0, None)
                    .await?;
                // The exporter's begin_cpu_access, on the idle buffer (so a
                // busy one still parks above): xe's migration for reads.
                if let Some(direction) = DmaDataDirection::from_sync_flags(flags) {
                    crate::intel_gpu_prime::CpuAccess::new(self.card, &self.object)
                        .begin_cpu_access(direction)
                        .await?;
                }
            }
            core::sync::atomic::fence(core::sync::atomic::Ordering::SeqCst);
            Ok(0)
        })
    }
}

/// One reference in [`crate::drm::card::DumbBacking::refcount`].
///
/// A lease is shared by the exporting dma-buf file and all mappings created
/// from it. A direct primary-node mmap receives its own lease. The final Arc
/// drop balances the single retain that created the lease.
#[derive(Debug)]
struct DumbBackingLease {
    card_index: u32,
    gem_handle: u32,
}

impl Drop for DumbBackingLease {
    fn drop(&mut self) {
        let _instance_scope =
            narf_filesystem::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_2);
        crate::drm_ioctl_bridge::release_dumb_backing_ref(self.card_index, self.gem_handle);
    }
}

fn retain_dumb_mapping(
    card_index: u32,
    open_id: u64,
    offset: u64,
    len: usize,
) -> Option<Arc<DumbBackingLease>> {
    let mode_state = crate::drm_registry::mode_state(card_index)?;
    let gem_handle = mode_state
        .lock()
        .retain_dumb_backing_by_offset(open_id, offset, len)?;
    Some(narf_lib::sync::shared_arc(DumbBackingLease {
        card_index,
        gem_handle,
    }))
}

/// The mapping of open `open_id`'s dumb buffer at `offset`: its frames and the
/// reference that keeps them, taken in one lock hold. The errors are
/// [`dispatch_mmap`](crate::drm_ioctl_bridge::dispatch_mmap)'s.
fn map_dumb(
    card_index: u32,
    open_id: u64,
    offset: u64,
    len: usize,
) -> Result<narf_filesystem::MmapBacking, FsError> {
    let mode_state = crate::drm_registry::mode_state(card_index).ok_or(FsError::Unsupported)?;
    let (frames, gem_handle) = {
        let mut card = mode_state.lock();
        let frames = crate::drm_ioctl_bridge::dumb_frames(&card, open_id, offset, len)?;
        let gem_handle = card
            .retain_dumb_backing_by_offset(open_id, offset, len)
            .ok_or(FsError::InvalidData)?;
        (frames, gem_handle)
    };
    Ok(narf_filesystem::MmapBacking {
        frames,
        lifetime: Some(narf_lib::sync::shared_arc(DumbBackingLease {
            card_index,
            gem_handle,
        })),
        memory_type: narf_memory::MemoryType::WriteBack,
    })
}

/// The mapping of the virtio-gpu resource at `offset` of the open owning
/// `state`: its frames, and the reference to it that keeps them.
fn map_virtgpu(
    state: &crate::drm_ioctl_bridge::VirtGpuRenderState,
    offset: u64,
    len: usize,
) -> Result<narf_filesystem::MmapBacking, FsError> {
    let resource = state
        .mapping_resource(offset, len)
        .ok_or(FsError::InvalidData)?;
    Ok(narf_filesystem::MmapBacking {
        frames: crate::drm_ioctl_bridge::virtgpu_frames(&resource, len)?,
        lifetime: Some(resource),
        memory_type: narf_memory::MemoryType::WriteBack,
    })
}

impl PrimeDmaBufFile {
    fn dma_buf_object(&self) -> &narf_filesystem::dma_buf::DmaBufObject {
        &self.dma_buf
    }
}

impl FileOps for PrimeDmaBufFile {
    dma_buf_poll_ops!();

    fn as_any(&self) -> Option<&dyn core::any::Any> {
        Some(self)
    }

    fn ino(&self) -> u64 {
        let _instance_scope =
            narf_filesystem::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_2);
        self.inode.ino
    }

    fn inode_attrs(&self) -> narf_filesystem::InodeAttrs {
        let _instance_scope =
            narf_filesystem::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_2);
        self.inode.attrs()
    }

    fn read<'a>(&'a self, _offset: u64, _buf: &'a mut [u8]) -> FsFuture<'a, usize> {
        let _instance_scope =
            narf_filesystem::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_2);
        let __inner = {
            // A dma-buf is not byte-readable; it is mmap'd. read() → 0 (EOF).
            Box::pin(async move { Ok(0) })
        };
        narf_filesystem::ioctl_domain::scope_future(narf_lib::id::DomainId::DRIVER_2, __inner)
    }

    fn write<'a>(&'a self, _offset: u64, _buf: &'a [u8]) -> FsFuture<'a, usize> {
        let _instance_scope =
            narf_filesystem::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_2);
        let __inner = { Box::pin(async move { Err(FsError::InvalidData) }) };
        narf_filesystem::ioctl_domain::scope_future(narf_lib::id::DomainId::DRIVER_2, __inner)
    }

    fn stat(&self) -> Stat {
        let _instance_scope =
            narf_filesystem::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_2);
        Stat {
            size: self.byte_len as u64,
            blocks: (self.byte_len as u64).div_ceil(512),
            mode: Mode {
                file_type: FileType::Special,
                perms: 0o600,
            },
            mtime_cycles: 0,
        }
    }

    /// Alias the dumb buffer's contiguous frames into the caller's AS.
    /// `sys_mmap(MAP_SHARED)` calls this; the compositor then CPU-draws
    /// straight into the scanout-source frames. `offset` is a byte offset
    /// into the buffer (0 for a whole-buffer map, as gbm/kwin issue).
    fn mmap_frames(&self, offset: u64, len: usize) -> Result<Vec<u64>, FsError> {
        let _instance_scope =
            narf_filesystem::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_2);
        // The range's end is computed without wrapping: every frame handed out
        // lies inside the buffer.
        if offset % 4096 != 0
            || offset
                .checked_add(len as u64)
                .is_none_or(|end| end > self.byte_len as u64)
        {
            return Err(FsError::InvalidData);
        }
        let pages = len / 4096;
        let base = self.phys + offset;
        let frames = (0..pages as u64).map(|i| base + i * 4096).collect();
        shared_vec(DRIVER_2, frames)
    }

    fn mmap_lifetime(&self, _offset: u64, _len: usize) -> Option<Arc<dyn MmapLifetime>> {
        let _instance_scope =
            narf_filesystem::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_2);
        Some(shared_lifetime(DRIVER_2, self.backing.clone()))
    }

    /// Linux `dma_buf_ioctl` against the buffer's shared reservation.
    fn ioctl_domain(&self) -> narf_lib::id::DomainId {
        narf_lib::id::DomainId::DRIVER_2
    }

    fn ioctl_user<'a>(
        &'a self,
        cmd: u32,
        arg: u64,
        context: &'a dyn narf_filesystem::IoctlContext,
    ) -> FsFuture<'a, u64> {
        Box::pin(async move {
            narf_filesystem::dma_buf::dma_buf_ioctl(&self.dma_buf, cmd, arg, context)
        })
    }

    /// This fd is an exported DRM buffer — hand back the GEM handle it
    /// wraps so `PRIME_FD_TO_HANDLE` can re-import it.
    fn as_prime_gem_handle(&self) -> Option<u32> {
        let _instance_scope =
            narf_filesystem::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_2);
        Some(self.gem_handle)
    }
}

/// A dma-buf exporting a real VirtIO-GPU resource. Unlike the legacy dumb
/// buffer wrapper above, this carries the shared host resource identity so an
/// importing DRM open can attach that exact object to its own VirGL context.
#[derive(Debug)]
struct VirtGpuPrimeDmaBufFile {
    resource: InstanceOwned<Arc<crate::drm_ioctl_bridge::VirtGpuResource>>,
    /// This dma-buf's inode. See [`dma_buf_inode`].
    inode: narf_filesystem::inode_id::InodeId,
}

impl VirtGpuPrimeDmaBufFile {
    fn dma_buf_object(&self) -> &narf_filesystem::dma_buf::DmaBufObject {
        &self.resource.dma_buf
    }
}

impl FileOps for VirtGpuPrimeDmaBufFile {
    dma_buf_poll_ops!();

    fn ino(&self) -> u64 {
        let _instance_scope =
            narf_filesystem::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_2);
        self.inode.ino
    }

    fn inode_attrs(&self) -> narf_filesystem::InodeAttrs {
        let _instance_scope =
            narf_filesystem::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_2);
        self.inode.attrs()
    }

    fn read<'a>(&'a self, _offset: u64, _buf: &'a mut [u8]) -> FsFuture<'a, usize> {
        let _instance_scope =
            narf_filesystem::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_2);
        let __inner = { Box::pin(async move { Ok(0) }) };
        narf_filesystem::ioctl_domain::scope_future(narf_lib::id::DomainId::DRIVER_2, __inner)
    }

    fn write<'a>(&'a self, _offset: u64, _buf: &'a [u8]) -> FsFuture<'a, usize> {
        let _instance_scope =
            narf_filesystem::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_2);
        let __inner = { Box::pin(async move { Err(FsError::InvalidData) }) };
        narf_filesystem::ioctl_domain::scope_future(narf_lib::id::DomainId::DRIVER_2, __inner)
    }

    fn stat(&self) -> Stat {
        let _instance_scope =
            narf_filesystem::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_2);
        let size = self.resource.len() as u64;
        Stat {
            size,
            blocks: size.div_ceil(512),
            mode: Mode {
                file_type: FileType::Special,
                perms: 0o600,
            },
            mtime_cycles: 0,
        }
    }

    fn mmap_frames(&self, offset: u64, len: usize) -> Result<Vec<u64>, FsError> {
        let _instance_scope =
            narf_filesystem::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_2);
        if !self.resource.is_cpu_mappable()
            || offset & 0xfff != 0
            || len == 0
            || len & 0xfff != 0
            || (offset as usize).saturating_add(len) > self.resource.len()
        {
            return Err(FsError::InvalidData);
        }
        let first = offset as usize / 4096;
        let frames = (0..len / 4096)
            .map(|page| self.resource.page_phys(first + page))
            .collect();
        shared_vec(DRIVER_2, frames)
    }

    fn mmap_lifetime(&self, _offset: u64, _len: usize) -> Option<Arc<dyn MmapLifetime>> {
        let _instance_scope =
            narf_filesystem::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_2);
        Some(shared_lifetime(DRIVER_2, self.resource.clone()))
    }

    /// Linux `dma_buf_ioctl` against the resource's shared reservation, which
    /// also holds the WRITE fence of every EXECBUFFER that referenced it.
    fn ioctl_domain(&self) -> narf_lib::id::DomainId {
        narf_lib::id::DomainId::DRIVER_2
    }

    fn ioctl_user<'a>(
        &'a self,
        cmd: u32,
        arg: u64,
        context: &'a dyn narf_filesystem::IoctlContext,
    ) -> FsFuture<'a, u64> {
        Box::pin(async move {
            narf_filesystem::dma_buf::dma_buf_ioctl(&self.resource.dma_buf, cmd, arg, context)
        })
    }

    fn as_any(&self) -> Option<&dyn core::any::Any> {
        Some(self)
    }
}

/// A dma-buf exporting an amdgpu GEM buffer (`drm_gem_prime_export`). It
/// holds the buffer, so the pages outlive every handle while the fd or a
/// mapping of it lives; an open of the same card imports it back to that
/// buffer (`GemState::import`).
///
/// LINUX-GAP: a buffer exported to another device or imported from one
/// (a foreign dma-buf attached as GTT) is refused.
#[derive(Debug)]
#[cfg(feature = "amdgpu")]
pub(crate) struct AmdgpuDmaBufFile {
    object: InstanceOwned<narf_lib::tcb_arena::TcbArc<crate::amdgpu_gem::GemObject>>,
    /// This dma-buf's inode. See [`dma_buf_inode`].
    inode: narf_filesystem::inode_id::InodeId,
}

/// `amdgpu_gem_prime_import` on an amdgpu card: a buffer of this card is
/// the same object; another card's GTT buffer or any card's dumb buffer is
/// attached as GTT over the exporter's pages (`dma_buf_dynamic_attach` with
/// the exporter pinned: the importer holds its placement or dumb lease and
/// shares its reservation). Another card's VRAM would need PCIe peer-to-peer
/// and is refused (EINVAL), as is any other exporter.
#[cfg(feature = "amdgpu")]
pub(crate) fn amdgpu_prime_import(
    gem: &crate::amdgpu_gem::GemState,
    dmabuf: &TcbArc<dyn FileOps>,
) -> Result<u32, FsError> {
    use crate::amdgpu_gem::ForeignLease;
    let any = dmabuf.as_any().ok_or(FsError::InvalidData)?;
    if let Some(amdgpu) = any.downcast_ref::<AmdgpuDmaBufFile>() {
        let exporter = amdgpu.object.card();
        if exporter.is_none() || exporter == gem.card() {
            return gem.import(&amdgpu.object);
        }
        let lease = amdgpu.object.placement();
        if !lease.system || !lease.cpu_visible() {
            return Err(FsError::InvalidData);
        }
        let frames = lease.frames(0, lease.byte_len as usize)?;
        return gem.import_foreign(
            frames.into_iter().collect(),
            ForeignLease(alloc::boxed::Box::new(lease)),
            Arc::clone(amdgpu.object.dma_buf()),
        );
    }
    if let Some(prime) = any.downcast_ref::<PrimeDmaBufFile>() {
        let pages = (prime.byte_len as u64).div_ceil(4096);
        let frames = (0..pages).map(|i| prime.phys + i * 4096).collect();
        return gem.import_foreign(
            frames,
            ForeignLease(alloc::boxed::Box::new(prime.backing.clone())),
            Arc::clone(&prime.dma_buf),
        );
    }
    Err(FsError::InvalidData)
}

/// A new dma-buf file exporting `object`. amdgpu_gem_prime_export refuses
/// (EPERM) a `VM_ALWAYS_VALID` buffer: it lives in its address space's
/// reservation and cannot be shared.
#[cfg(feature = "amdgpu")]
pub(crate) fn amdgpu_dma_buf_file(
    object: narf_lib::tcb_arena::TcbArc<crate::amdgpu_gem::GemObject>,
) -> Result<TcbArc<dyn FileOps>, FsError> {
    // ...and a userptr (amdgpu_ttm_tt_get_usermm).
    if object.is_userptr()
        || object.flags & u64::from(crate::amdgpu_uapi::AMDGPU_GEM_CREATE_VM_ALWAYS_VALID) != 0
    {
        return Err(FsError::OperationNotPermitted);
    }
    // Shared header: installed by the syscall layer (see above).
    Ok(narf_filesystem::ioctl_domain::shared_file(
        AmdgpuDmaBufFile {
            object: InstanceOwned::new(DRIVER_2, object),
            inode: dma_buf_inode(),
        },
    ))
}

#[cfg(feature = "amdgpu")]
impl AmdgpuDmaBufFile {
    fn dma_buf_object(&self) -> &narf_filesystem::dma_buf::DmaBufObject {
        self.object.dma_buf()
    }
}

#[cfg(feature = "amdgpu")]
impl FileOps for AmdgpuDmaBufFile {
    dma_buf_poll_ops!();

    fn mmap_backing(
        &self,
        offset: u64,
        len: usize,
    ) -> Result<narf_filesystem::MmapBacking, FsError> {
        let _instance_scope =
            narf_filesystem::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_2);
        let backing = crate::amdgpu_gem::cpu_mapping::backing(self.object.clone(), offset, len)?;
        shared_mmap_backing(DRIVER_2, backing)
    }
    fn dma_buf_vmap<'a>(
        &'a self,
    ) -> Option<FsFuture<'a, Arc<dyn narf_filesystem::dma_buf::DmaBufVmap>>> {
        let _instance_scope =
            narf_filesystem::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_2);
        let __inner = {
            Some(Box::pin(crate::amdgpu_gem::cpu_mapping::vmap(
                self.object.clone(),
            )))
        };
        __inner.map(|__fut| {
            narf_filesystem::ioctl_domain::scope_vmap(narf_lib::id::DomainId::DRIVER_2, __fut)
        })
    }
    /// The buffer's pending clear or move.
    fn prepare_shared_mmap<'a>(&'a self, _offset: u64, _len: usize) -> Option<FsFuture<'a, ()>> {
        let _instance_scope =
            narf_filesystem::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_2);
        let __inner = { crate::amdgpu_gem::cpu_mapping::prepare(&self.object) };
        __inner.map(|__fut| {
            narf_filesystem::ioctl_domain::scope_future(narf_lib::id::DomainId::DRIVER_2, __fut)
        })
    }
    fn mmap_published(&self, lifetime: Option<&Arc<dyn MmapLifetime>>) {
        let _instance_scope =
            narf_filesystem::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_2);
        #[cfg(feature = "amdgpu")]
        crate::amdgpu_gem::cpu_mapping::published(
            lifetime.map(narf_filesystem::ioctl_domain::driver_lifetime),
        );
        #[cfg(not(feature = "amdgpu"))]
        let _ = lifetime;
    }
    fn ino(&self) -> u64 {
        let _instance_scope =
            narf_filesystem::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_2);
        self.inode.ino
    }

    fn inode_attrs(&self) -> narf_filesystem::InodeAttrs {
        let _instance_scope =
            narf_filesystem::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_2);
        self.inode.attrs()
    }

    fn read<'a>(&'a self, _offset: u64, _buf: &'a mut [u8]) -> FsFuture<'a, usize> {
        let _instance_scope =
            narf_filesystem::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_2);
        let __inner = { Box::pin(async move { Ok(0) }) };
        narf_filesystem::ioctl_domain::scope_future(narf_lib::id::DomainId::DRIVER_2, __inner)
    }

    fn write<'a>(&'a self, _offset: u64, _buf: &'a [u8]) -> FsFuture<'a, usize> {
        let _instance_scope =
            narf_filesystem::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_2);
        let __inner = { Box::pin(async move { Err(FsError::InvalidData) }) };
        narf_filesystem::ioctl_domain::scope_future(narf_lib::id::DomainId::DRIVER_2, __inner)
    }

    fn stat(&self) -> Stat {
        let _instance_scope =
            narf_filesystem::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_2);
        Stat {
            size: self.object.byte_len,
            blocks: self.object.byte_len.div_ceil(512),
            mode: Mode {
                file_type: FileType::Special,
                perms: 0o600,
            },
            mtime_cycles: 0,
        }
    }

    fn mmap_frames(&self, offset: u64, len: usize) -> Result<Vec<u64>, FsError> {
        let _instance_scope =
            narf_filesystem::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_2);
        if self.object.flags & u64::from(crate::amdgpu_uapi::AMDGPU_GEM_CREATE_NO_CPU_ACCESS) != 0 {
            return Err(FsError::OperationNotPermitted);
        }
        shared_vec(DRIVER_2, self.object.frames(offset, len)?)
    }

    fn mmap_lifetime(&self, _offset: u64, _len: usize) -> Option<Arc<dyn MmapLifetime>> {
        let _instance_scope =
            narf_filesystem::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_2);
        if self.object.flags & u64::from(crate::amdgpu_uapi::AMDGPU_GEM_CREATE_NO_CPU_ACCESS) != 0 {
            return None;
        }
        let hold = GemMappingHold(crate::amdgpu_gem::GemObject::mapping(&self.object));
        Some(shared_lifetime(DRIVER_2, Arc::new(hold)))
    }

    /// Linux `dma_buf_ioctl` against the buffer's shared reservation.
    fn ioctl_domain(&self) -> narf_lib::id::DomainId {
        narf_lib::id::DomainId::DRIVER_2
    }

    fn ioctl_user<'a>(
        &'a self,
        cmd: u32,
        arg: u64,
        context: &'a dyn narf_filesystem::IoctlContext,
    ) -> FsFuture<'a, u64> {
        Box::pin(async move {
            narf_filesystem::dma_buf::dma_buf_ioctl(self.object.dma_buf(), cmd, arg, context)
        })
    }

    fn as_any(&self) -> Option<&dyn core::any::Any> {
        Some(self)
    }
}

/// A PRIME dma-buf file for `resource`, as `drm_prime_export_file` mints
/// one, for tests that have no live render-node open.
#[cfg(all(feature = "kernel-test", target_arch = "x86_64"))]
pub(crate) fn test_virtgpu_dma_buf_file(
    resource: Arc<crate::drm_ioctl_bridge::VirtGpuResource>,
) -> TcbArc<dyn FileOps> {
    TcbArc::new(VirtGpuPrimeDmaBufFile {
        resource: InstanceOwned::new(DRIVER_2, resource),
        inode: dma_buf_inode(),
    })
}

/// Export the dumb buffer that open `open_id` of card `card_index` names by
/// `gem_handle` as an mmap-able dma-buf `FileOps` (the
/// `DRM_IOCTL_PRIME_HANDLE_TO_FD` export side; the syscall layer, which owns
/// the fd table, installs it as a real fd). Returns `None` when the open
/// holds no such handle.
pub(crate) fn prime_export_dumb(
    card_index: u32,
    open_id: u64,
    gem_handle: u32,
) -> Option<TcbArc<dyn FileOps>> {
    let ms = crate::drm_registry::mode_state(card_index)?;
    let (phys, byte_len, dma_buf) = {
        let mut card = ms.lock();
        if !card.holds_dumb_handle(open_id, gem_handle) {
            return None;
        }
        card.retain_dumb_backing(gem_handle)?
    };
    let backing = narf_lib::sync::shared_arc(DumbBackingLease {
        card_index,
        gem_handle,
    });
    // Shared header: installed by the syscall layer (see above).
    Some(narf_filesystem::ioctl_domain::shared_file(
        PrimeDmaBufFile {
            phys,
            byte_len,
            gem_handle,
            backing,
            dma_buf: InstanceOwned::new(DRIVER_2, dma_buf),
            inode: dma_buf_inode(),
        },
    ))
}

// ── DriRenderFile ──────────────────────────────────────────────────────────

/// Placeholder file for `/dev/dri/renderD<N+128>` (render-only node).
///
/// Mesa opens this for compute and render without needing DRM master.
/// Mode and ownership are shared across lookups so udev policy persists.
///
/// Linux ref: `drivers/gpu/drm/drm_drv.c::drm_dev_register` render branch.
#[derive(Debug)]
pub struct DriRenderFile(InstanceOwned<DriRenderState>);

impl core::ops::Deref for DriRenderFile {
    type Target = DriRenderState;

    fn deref(&self) -> &DriRenderState {
        &self.0
    }
}

/// What a [`DriRenderFile`] keeps, dropped in the graphics domain as
/// [`DriCardState`] is.
#[derive(Debug)]
pub struct DriRenderState {
    index: u32,
    metadata: narf_lib::tcb_arena::TcbArc<
        narf_lib::sync::IrqSafeSpinLock<crate::drm_registry::DrmNodeMetadata>,
    >,
    /// Per-open virtio-gpu resource namespace. Kept even for a non-virtio
    /// card; its dispatcher is selected by the DRM driver's advertised name.
    virtgpu: crate::drm_ioctl_bridge::VirtGpuRenderState,
    #[cfg(feature = "intel")]
    intel: crate::intel_gpu_render::RenderFile,
    /// Per-open amdgpu GEM handle table. Linux keeps GEM handles in
    /// `struct drm_file` for a reason that matters on a render node every GL
    /// client opens: handle 3 in one client's fd must not name another
    /// client's buffer. Kept even for a non-AMD card; the dispatcher is gated
    /// on the card's advertised driver name.
    #[cfg(feature = "amdgpu")]
    amdgpu_gem: crate::amdgpu_gem::GemState,
    /// Per-open GPU address space. Linux keeps one `amdgpu_vm` per DRM file
    /// for the same reason handles are per-file: one client's GPU addresses
    /// must not resolve in another's page tables.
    #[cfg(feature = "amdgpu")]
    amdgpu_vm: crate::amdgpu_vm::VmState,
    /// Per-open submission contexts (`fpriv->ctx_mgr`).
    #[cfg(feature = "amdgpu")]
    amdgpu_ctx: crate::amdgpu_ctx::CtxState,
    /// Per-open BO lists (`fpriv->bo_list_handles`).
    #[cfg(feature = "amdgpu")]
    amdgpu_bo_lists: crate::amdgpu_bo_list::BoListTable,
    /// Per-open SET_CLIENT_CAP state, matching Linux `struct drm_file`.
    client_caps: crate::drm_ioctl_bridge::DrmClientCaps,
    /// This open on the device's file list (`drm_file`, `dev->filelist`).
    drm_file: crate::drm_file::DrmFileHandle,
    /// `drm_file::event_wait`. No KMS ioctl is `DRM_RENDER_ALLOW`, so a
    /// render open never has an event and nothing wakes this; `poll` and a
    /// blocking `read` wait on it as on Linux.
    event_wait: narf_lib::readiness::WaitQueue,
    /// Outlives GEM/VM/queue namespaces, including their destructor work.
    #[cfg(feature = "intel")]
    _intel_client: Option<crate::intel_gpu_ccs_control::ClientLease>,
}

impl DriRenderFile {
    /// `drm_open_helper` for a render node: a new open of card `index`.
    /// `None` when [`DriCardFile::new`] is.
    fn new(index: u32) -> Option<Self> {
        let metadata = crate::drm_registry::node_metadata(index, true)?;
        #[cfg(feature = "intel")]
        let intel_client = crate::intel_gpu_ccs_control::client_open(index).ok()?;
        #[cfg(feature = "amdgpu")]
        crate::amdgpu_navi48_runtime_pm::on_open(index);
        device_opened(index);
        let state = DriRenderState {
            index,
            metadata,
            virtgpu: crate::drm_ioctl_bridge::VirtGpuRenderState::new(),
            #[cfg(feature = "intel")]
            intel: crate::intel_gpu_render::RenderFile::new(),
            #[cfg(feature = "amdgpu")]
            amdgpu_gem: crate::amdgpu_gem::GemState::for_card(index),
            #[cfg(feature = "amdgpu")]
            amdgpu_vm: crate::amdgpu_vm::VmState::for_card(index),
            #[cfg(feature = "amdgpu")]
            amdgpu_ctx: crate::amdgpu_ctx::CtxState::new(),
            #[cfg(feature = "amdgpu")]
            amdgpu_bo_lists: crate::amdgpu_bo_list::BoListTable::new(),
            client_caps: crate::drm_ioctl_bridge::DrmClientCaps::new(),
            drm_file: crate::drm_file::DrmFileHandle::open(index, index + 128, NO_MASTER_OPEN_ID),
            event_wait: narf_lib::readiness::WaitQueue::new(),
            #[cfg(feature = "intel")]
            _intel_client: intel_client,
        };
        Some(DriRenderFile(InstanceOwned::new(DRIVER_2, state)))
    }
}

/// The buffer behind an mmap offset of this open. The answers are the graphics
/// domain's memory; [`FileOps`] hands out shared ones.
impl DriRenderState {
    fn map_buffer(&self, offset: u64, len: usize) -> Result<narf_filesystem::MmapBacking, FsError> {
        #[cfg(feature = "intel")]
        if crate::drm_registry::driver_name(self.index) == Some("intel-gpu") {
            return self.intel.gem.mmap_backing(offset, len);
        }
        #[cfg(feature = "amdgpu")]
        if crate::drm_registry::driver_name(self.index) == Some("amdgpu") {
            return self.amdgpu_gem.mmap_backing(offset, len);
        }
        if crate::drm_registry::driver_name(self.index) != Some("virtio_gpu") {
            return Err(FsError::Unsupported);
        }
        map_virtgpu(&self.virtgpu, offset, len)
    }

    fn buffer_frames(&self, offset: u64, len: usize) -> Result<Vec<u64>, FsError> {
        if crate::drm_registry::driver_name(self.index) == Some("virtio_gpu") {
            return crate::drm_ioctl_bridge::dispatch_virtgpu_mmap(&self.virtgpu, offset, len);
        }
        #[cfg(feature = "amdgpu")]
        if crate::drm_registry::driver_name(self.index) == Some("amdgpu") {
            // As on the card node: this open's GEM table and no other.
            return self.amdgpu_gem.mmap_frames(offset, len);
        }
        Err(FsError::Unsupported)
    }

    fn mapping_owner(&self, offset: u64, len: usize) -> Option<Arc<dyn MmapLifetime>> {
        #[cfg(feature = "amdgpu")]
        if crate::drm_registry::driver_name(self.index) == Some("amdgpu") {
            // As on the card node: the mapping holds the buffer.
            return self
                .amdgpu_gem
                .mapping_object(offset, len)
                .map(|object| Arc::new(GemMappingHold(object)) as Arc<dyn MmapLifetime>);
        }
        if crate::drm_registry::driver_name(self.index) != Some("virtio_gpu") {
            return None;
        }
        self.virtgpu
            .mapping_resource(offset, len)
            .map(|resource| resource as Arc<dyn MmapLifetime>)
    }
}

impl Drop for DriRenderState {
    fn drop(&mut self) {
        // In the graphics domain already: `InstanceOwned`.
        device_closed(self.index);
        // Quiesce the host resource before `DmaBuffer::drop` releases its
        // pages. If the device is already gone or rejects teardown, retain
        // the backing instead: a bounded process-exit leak is preferable to a
        // host DMA use-after-free into another process's pages.
        let ctx_id = self.virtgpu.ctx_id();
        for (_handle, resource, attached) in self.virtgpu.drain_resources() {
            crate::drm_ioctl_bridge::release_virtgpu_resource(ctx_id, resource, attached);
        }
    }
}

impl FileOps for DriRenderFile {
    fn chooses_mmap_address(&self) -> bool {
        let _instance_scope =
            narf_filesystem::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_2);
        has_gem_fops(self.index)
    }
    /// drm_show_fdinfo.
    fn show_fdinfo(&self, out: &mut String) {
        #[cfg(feature = "amdgpu")]
        narf_filesystem::ioctl_domain::scope_fdinfo(
            narf_lib::id::DomainId::DRIVER_2,
            out,
            |lines| drm_show_fdinfo(self.index, &self.amdgpu_gem, lines),
        );
        #[cfg(not(feature = "amdgpu"))]
        let _ = out;
    }
    fn mmap_backing(
        &self,
        offset: u64,
        len: usize,
    ) -> Result<narf_filesystem::MmapBacking, FsError> {
        let _instance_scope =
            narf_filesystem::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_2);
        shared_mmap_backing(DRIVER_2, self.map_buffer(offset, len)?)
    }
    /// An Intel buffer, whose pages come with the faults.
    #[cfg(feature = "intel")]
    fn mmap_object(
        &self,
        offset: u64,
        len: usize,
    ) -> Option<Result<narf_filesystem::MmapObject, FsError>> {
        if crate::drm_registry::driver_name(self.index) != Some("intel-gpu") {
            return None;
        }
        let _instance_scope =
            narf_filesystem::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_2);
        intel_mmap_object(self.intel.gem.mmap_object(offset, len))
    }
    /// An amdgpu buffer's pending clear or move.
    #[cfg(feature = "amdgpu")]
    fn prepare_shared_mmap<'a>(&'a self, offset: u64, _len: usize) -> Option<FsFuture<'a, ()>> {
        let _instance_scope =
            narf_filesystem::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_2);
        let __inner = { self.amdgpu_gem.prepare_mmap(offset) };
        __inner.map(|__fut| {
            narf_filesystem::ioctl_domain::scope_future(narf_lib::id::DomainId::DRIVER_2, __fut)
        })
    }
    fn mmap_published(&self, lifetime: Option<&Arc<dyn MmapLifetime>>) {
        let _instance_scope =
            narf_filesystem::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_2);
        #[cfg(feature = "intel")]
        crate::intel_gpu_gem::cpu_mapping::published(
            lifetime.map(narf_filesystem::ioctl_domain::driver_lifetime),
        );
        #[cfg(feature = "amdgpu")]
        crate::amdgpu_gem::cpu_mapping::published(
            lifetime.map(narf_filesystem::ioctl_domain::driver_lifetime),
        );
        #[cfg(not(any(feature = "intel", feature = "amdgpu")))]
        let _ = lifetime;
    }
    /// `drm_read` on a file with no event: `EAGAIN` for `O_NONBLOCK`,
    /// otherwise it waits on `event_wait`.
    fn read<'a>(&'a self, _offset: u64, _buf: &'a mut [u8]) -> FsFuture<'a, usize> {
        let _instance_scope =
            narf_filesystem::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_2);
        let __inner = { Box::pin(async move { Err(FsError::WouldBlock) }) };
        narf_filesystem::ioctl_domain::scope_future(narf_lib::id::DomainId::DRIVER_2, __inner)
    }

    /// `drm_poll`: an empty `event_list` is not readable (and a DRM file is
    /// never writable).
    fn poll_readiness(&self) -> u32 {
        let _instance_scope =
            narf_filesystem::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_2);
        0
    }

    fn arm_readiness(
        &self,
        id: u64,
        interest: u32,
        waker: &core::task::Waker,
    ) -> Option<core::task::Poll<u32>> {
        let _instance_scope =
            narf_filesystem::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_2);
        Some(
            self.event_wait
                .arm(id, interest, waker, || self.poll_readiness()),
        )
    }

    fn arm_readiness_persistent(
        &self,
        id: u64,
        interest: u32,
        waker: &core::task::Waker,
    ) -> Option<u32> {
        let _instance_scope =
            narf_filesystem::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_2);
        Some(
            self.event_wait
                .arm_persistent(id, interest, waker, || self.poll_readiness()),
        )
    }

    fn disarm_readiness(&self, id: u64) -> bool {
        let _instance_scope =
            narf_filesystem::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_2);
        self.event_wait.disarm(id);
        true
    }

    fn write<'a>(&'a self, _offset: u64, _buf: &'a [u8]) -> FsFuture<'a, usize> {
        let _instance_scope =
            narf_filesystem::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_2);
        let __inner = { Box::pin(async move { Err(FsError::InvalidData) }) };
        narf_filesystem::ioctl_domain::scope_future(narf_lib::id::DomainId::DRIVER_2, __inner)
    }

    fn stat(&self) -> Stat {
        let _instance_scope =
            narf_filesystem::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_2);
        let perms = self.metadata.lock().perms;
        Stat {
            size: 0,
            blocks: 0,
            mode: Mode {
                file_type: FileType::Special,
                perms,
            },
            mtime_cycles: 0,
        }
    }

    /// `st_rdev` = DRM_MAJOR(226):minor(128 + card index). See [`render_rdev`].
    fn rdev(&self) -> u64 {
        let _instance_scope =
            narf_filesystem::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_2);
        render_rdev(self.index)
    }

    /// See `DriCardFile::ino`: the devtmpfs node's inode for this `rdev`.
    fn ino(&self) -> u64 {
        let _instance_scope =
            narf_filesystem::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_2);
        narf_filesystem::devfs::char_device_inode(self.rdev())
    }

    fn owners(&self) -> (u32, u32) {
        let _instance_scope =
            narf_filesystem::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_2);
        let m = self.metadata.lock();
        (m.uid, m.gid)
    }

    fn set_owners<'a>(&'a self, uid: u32, gid: u32) -> FsFuture<'a, ()> {
        let _instance_scope =
            narf_filesystem::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_2);
        let __inner = {
            let mut metadata = self.metadata.lock();
            metadata.uid = uid;
            metadata.gid = gid;
            Box::pin(async { Ok(()) })
        };
        narf_filesystem::ioctl_domain::scope_future(narf_lib::id::DomainId::DRIVER_2, __inner)
    }

    fn set_perms<'a>(&'a self, perms: u16) -> FsFuture<'a, ()> {
        let _instance_scope =
            narf_filesystem::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_2);
        let __inner = {
            self.metadata.lock().perms = perms & 0o7777;
            Box::pin(async { Ok(()) })
        };
        narf_filesystem::ioctl_domain::scope_future(narf_lib::id::DomainId::DRIVER_2, __inner)
    }

    // POSIX-ACL xattr storage on the shared per-device metadata — see the
    // `drm_node_*_xattr` helpers. logind's udev `uaccess` builtin setxattr's the
    // active session's ACL here; the open-time permission check reads it back.
    fn get_xattr<'a>(&'a self, name: &'a str) -> FsFuture<'a, Vec<u8>> {
        let _instance_scope =
            narf_filesystem::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_2);
        let __inner = {
            let r = drm_node_get_xattr(&self.metadata, name)
                .and_then(|value| shared_vec(DRIVER_2, value));
            Box::pin(async move { r })
        };
        narf_filesystem::ioctl_domain::scope_future(narf_lib::id::DomainId::DRIVER_2, __inner)
    }

    fn set_xattr<'a>(&'a self, name: &'a str, value: &'a [u8], _flags: u32) -> FsFuture<'a, ()> {
        let _instance_scope =
            narf_filesystem::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_2);
        let __inner = {
            let r = drm_node_set_xattr(&self.metadata, name, value);
            Box::pin(async move { r })
        };
        narf_filesystem::ioctl_domain::scope_future(narf_lib::id::DomainId::DRIVER_2, __inner)
    }

    fn list_xattr<'a>(&'a self) -> FsFuture<'a, Vec<u8>> {
        let _instance_scope =
            narf_filesystem::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_2);
        let __inner = {
            let out = shared_vec(DRIVER_2, drm_node_list_xattr(&self.metadata));
            Box::pin(async move { out })
        };
        narf_filesystem::ioctl_domain::scope_future(narf_lib::id::DomainId::DRIVER_2, __inner)
    }

    fn remove_xattr<'a>(&'a self, name: &'a str) -> FsFuture<'a, ()> {
        let _instance_scope =
            narf_filesystem::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_2);
        let __inner = {
            let r = drm_node_remove_xattr(&self.metadata, name);
            Box::pin(async move { r })
        };
        narf_filesystem::ioctl_domain::scope_future(narf_lib::id::DomainId::DRIVER_2, __inner)
    }

    /// DRM_IOCTL_* dispatch for `/dev/dri/renderD<N+128>`. Render-node
    /// fd implies `DrmFileCtx::render_client` so the dispatcher rejects
    /// modesetting ioctls with PermissionDenied (→ EACCES at the
    /// syscall layer).
    fn ioctl(&self, cmd: u32, arg: usize) -> Result<u64, FsError> {
        crate::drm_ioctl_bridge::reset_invalid_line();
        let result = (|| -> Result<u64, FsError> {
            #[cfg(feature = "intel")]
            if let Some(result) = self.intel.dispatch_card(
                self.index,
                cmd,
                arg as u64,
                &crate::intel_gpu_render::GuardedIoctl,
            ) {
                return result;
            }
            if crate::drm_registry::driver_name(self.index) == Some("virtio_gpu") {
                match crate::drm_ioctl_bridge::dispatch_virtgpu_render(cmd, arg, &self.virtgpu) {
                    Err(FsError::Unsupported) => {}
                    result => return result,
                }
            }
            // The amdgpu private UAPI, on the render node. `AMDGPU_INFO` is what
            // `libdrm_amdgpu`'s `amdgpu_device_initialize` calls first, and it
            // calls it on whichever node it opened — Mesa uses the render node.
            // Unimplemented commands return `Unsupported` and fall through to the
            // generic DRM path, as the virtio-gpu dispatcher above does.
            #[cfg(feature = "amdgpu")]
            if crate::drm_registry::driver_name(self.index) == Some("amdgpu") {
                // DRM syncobjs, in this open's table (the one CS signals).
                if let Some(result) =
                    crate::drm_ioctl_bridge::dispatch_syncobj(cmd, arg, &self.virtgpu, true)
                {
                    return result;
                }
                if let Some(result) =
                    crate::drm_ioctl_bridge::amdgpu_get_cap_for(Some(self.index), cmd, arg)
                {
                    return result;
                }
                if let Some(result) =
                    crate::drm_ioctl_bridge::amdgpu_dumb_metadata(self.index, cmd, arg)
                {
                    return result;
                }
                match crate::amdgpu_gem::dispatch(cmd, arg, &self.amdgpu_gem) {
                    Err(FsError::Unsupported) => {}
                    result => return result,
                }
                match crate::amdgpu_vm::dispatch(
                    cmd,
                    arg,
                    &self.amdgpu_vm,
                    &self.amdgpu_gem,
                    Some(self.virtgpu.syncobjs()),
                ) {
                    Err(FsError::Unsupported) => {}
                    result => return result,
                }
                match crate::amdgpu_bo_list::dispatch(
                    cmd,
                    arg,
                    &self.amdgpu_bo_lists,
                    &self.amdgpu_gem,
                ) {
                    Err(FsError::Unsupported) => {}
                    result => return result,
                }
                match crate::amdgpu_cs::dispatch(cmd, arg, &self.amdgpu_vm, &self.amdgpu_ctx) {
                    Err(FsError::Unsupported) => {}
                    result => return result,
                }
                match crate::amdgpu_ctx::dispatch(
                    cmd,
                    arg,
                    &self.amdgpu_ctx,
                    // A render node never holds DRM master, so a client here needs
                    // CAP_SYS_NICE for an above-normal priority.
                    false,
                ) {
                    Err(FsError::Unsupported) => {}
                    result => return result,
                }
                match crate::amdgpu_info::dispatch_for(cmd, arg, Some(&self.amdgpu_vm)) {
                    Err(FsError::Unsupported) => {}
                    result => return result,
                }
                if let Some(result) = crate::drm_ioctl_bridge::without_kms(self.index, cmd, arg) {
                    return result;
                }
            }
            crate::drm_ioctl_bridge::dispatch_card_for_file(
                self.index,
                NO_MASTER_OPEN_ID,
                cmd,
                arg,
                /*render*/ true,
                &self.client_caps,
                None,
                None,
            )
        })();
        crate::drm_ioctl_bridge::note_drm_fd_einval(cmd, &result);
        result
    }

    fn ioctl_domain(&self) -> narf_lib::id::DomainId {
        narf_lib::id::DomainId::DRIVER_2
    }

    fn ioctl_user<'a>(
        &'a self,
        cmd: u32,
        arg: u64,
        context: &'a dyn narf_filesystem::IoctlContext,
    ) -> FsFuture<'a, u64> {
        Box::pin(async move {
            crate::drm_ioctl_bridge::reset_invalid_line();
            let result = async move {
                // drm_ioctl: drm_file_update_pid, then the core table.
                self.drm_file.file().update_pid();
                if cmd == crate::drm_file::DRM_IOCTL_SET_CLIENT_NAME {
                    return crate::drm_file::set_client_name_ioctl(
                        self.drm_file.file(),
                        arg,
                        context,
                    );
                }
                #[cfg(feature = "intel")]
                if let Some(result) = self
                    .intel
                    .dispatch_card_user(self.index, cmd, arg, context)
                    .await
                {
                    return result;
                }
                // amdgpu_drm_ioctl: pm_runtime_get_sync … put_autosuspend.
                #[cfg(feature = "amdgpu")]
                let _rpm = crate::amdgpu_navi48_runtime_pm::ioctl_enter(self.index).await?;
                // DRM syncobjs from a user open: fd export/import and waits
                // that park this syscall. amdgpu has timelines, virtio-gpu not.
                let driver = crate::drm_registry::driver_name(self.index);
                if matches!(driver, Some("amdgpu") | Some("virtio_gpu")) {
                    if let Some(result) = crate::drm_ioctl_bridge::dispatch_syncobj_user(
                        cmd,
                        arg as usize,
                        &self.virtgpu,
                        driver == Some("amdgpu"),
                        context,
                    )
                    .await
                    {
                        return result;
                    }
                }
                if crate::drm_registry::driver_name(self.index) == Some("virtio_gpu")
                    && crate::drm_ioctl_bridge::is_virtgpu_wait_ioctl(cmd)
                {
                    return crate::drm_ioctl_bridge::wait_virtgpu_render(
                        arg as usize,
                        &self.virtgpu,
                    )
                    .await;
                }
                #[cfg(feature = "amdgpu")]
                if crate::drm_registry::driver_name(self.index) == Some("amdgpu") {
                    if let Some(result) =
                        crate::amdgpu_info::dispatch_live(self.index, cmd, arg as usize).await
                    {
                        return result;
                    }
                }
                #[cfg(feature = "amdgpu")]
                if crate::drm_registry::driver_name(self.index) == Some("amdgpu") {
                    if let Some(result) =
                        crate::amdgpu_gem::dispatch_async(cmd, arg as usize, &self.amdgpu_gem).await
                    {
                        return result;
                    }
                    // Closing a handle ends the buffer's mappings.
                    if let Some(handle) =
                        crate::amdgpu_vm::closed_handle(cmd, arg as usize, /*dumb*/ false)
                    {
                        if crate::amdgpu_vm::close_handle(
                            handle?,
                            &self.amdgpu_vm,
                            &self.amdgpu_gem,
                        )
                        .await
                        {
                            return Ok(0);
                        }
                    }
                    if let Some(result) = crate::amdgpu_vm::dispatch_async(
                        cmd,
                        arg as usize,
                        &self.amdgpu_vm,
                        &self.amdgpu_gem,
                        Some(self.virtgpu.syncobjs()),
                    )
                    .await
                    {
                        return result;
                    }
                }
                // amdgpu CS and WAIT_CS park on a card whose queue runs them.
                #[cfg(feature = "amdgpu")]
                if crate::drm_registry::driver_name(self.index) == Some("amdgpu")
                    && crate::amdgpu_cs::is_async_ioctl(cmd)
                {
                    let open = crate::amdgpu_cs::CsOpen {
                        vm: &self.amdgpu_vm,
                        gem: &self.amdgpu_gem,
                        ctx: &self.amdgpu_ctx,
                        syncobjs: self.virtgpu.syncobjs(),
                        bo_lists: &self.amdgpu_bo_lists,
                        files: Some(context),
                    };
                    match crate::amdgpu_cs::dispatch_async(self.index, cmd, arg as usize, &open)
                        .await
                    {
                        Err(FsError::Unsupported) => {}
                        result => return result,
                    }
                }
                // GET_CLIENT carries no DRM_RENDER_ALLOW (drm_ioctl_permit).
                if cmd == crate::drm_ioctl_bridge::DRM_IOCTL_GET_CLIENT {
                    return Err(FsError::PermissionDenied);
                }
                self.ioctl(cmd, arg as usize)
            }
            .await;
            crate::drm_ioctl_bridge::note_drm_fd_einval(cmd, &result);
            result
        })
    }

    /// Render node for card `self.index`. Lets `sys_ioctl` service the PRIME
    /// import/export ioctls Mesa issues on the render fd (it opens the render
    /// node, not the card node, for its GBM/EGL context).
    fn as_drm_render_index(&self) -> Option<u32> {
        let _instance_scope =
            narf_filesystem::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_2);
        Some(self.index)
    }

    /// Consume this task's pending fenced-EXECBUFFER fence for FENCE_FD_OUT.
    fn drm_execbuf_fence(&self) -> Option<TcbArc<dyn narf_filesystem::DrmFence>> {
        let _instance_scope =
            narf_filesystem::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_2);
        self.virtgpu.take_execbuf_fence()
    }

    fn drm_execbuf_context(&self, ring_idx: u32) -> Option<u64> {
        let _instance_scope =
            narf_filesystem::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_2);
        Some(self.virtgpu.execbuf_context(ring_idx))
    }

    fn drm_prime_export_file(&self, gem_handle: u32) -> Result<TcbArc<dyn FileOps>, FsError> {
        let _instance_scope =
            narf_filesystem::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_2);
        #[cfg(feature = "intel")]
        if crate::drm_registry::driver_name(self.index) == Some("intel-gpu") {
            return Ok(intel_dma_buf_file(
                self.index,
                self.intel.gem.export_object(gem_handle)?,
            ));
        }
        #[cfg(feature = "amdgpu")]
        if let Some(object) = self.amdgpu_gem.object(gem_handle) {
            return amdgpu_dma_buf_file(object);
        }
        let Some(resource) = self.virtgpu.export_resource(gem_handle) else {
            return Err(FsError::NotFound);
        };
        Ok(narf_filesystem::ioctl_domain::shared_file(
            VirtGpuPrimeDmaBufFile {
                resource: InstanceOwned::new(DRIVER_2, resource),
                inode: dma_buf_inode(),
            },
        ))
    }

    fn drm_prime_import_file(&self, dmabuf: &TcbArc<dyn FileOps>) -> Result<u32, FsError> {
        let _instance_scope =
            narf_filesystem::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_2);
        #[cfg(feature = "intel")]
        if crate::drm_registry::driver_name(self.index) == Some("intel-gpu") {
            return intel_prime_import(self.index, &self.intel.gem, dmabuf);
        }
        #[cfg(feature = "amdgpu")]
        if crate::drm_registry::driver_name(self.index) == Some("amdgpu") {
            return amdgpu_prime_import(&self.amdgpu_gem, dmabuf);
        }
        #[cfg(feature = "amdgpu")]
        if let Some(amdgpu) = dmabuf
            .as_any()
            .and_then(|any| any.downcast_ref::<AmdgpuDmaBufFile>())
        {
            return self.amdgpu_gem.import(&amdgpu.object);
        }
        let prime = dmabuf
            .as_any()
            .and_then(|any| any.downcast_ref::<VirtGpuPrimeDmaBufFile>())
            .ok_or(FsError::InvalidData)?;
        self.virtgpu
            .import_resource_new_handle(Arc::clone(&prime.resource))
    }

    fn mmap_frames(&self, offset: u64, len: usize) -> Result<Vec<u64>, FsError> {
        let _instance_scope =
            narf_filesystem::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_2);
        shared_vec(DRIVER_2, self.buffer_frames(offset, len)?)
    }

    fn mmap_lifetime(&self, offset: u64, len: usize) -> Option<Arc<dyn MmapLifetime>> {
        let _instance_scope =
            narf_filesystem::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_2);
        self.mapping_owner(offset, len)
            .map(|owner| shared_lifetime(DRIVER_2, owner))
    }
}

// ── DriNode ────────────────────────────────────────────────────────────────

/// The device node `/dev/dri/card<N>` or `renderD<N+128>` as a path walk
/// finds it. `stat`, `chmod`, an ACL change and an `O_PATH` descriptor work
/// on this and leave the device alone: only `open(2)`, after its permission
/// check, makes a `drm_file` ([`DriCardFile`], [`DriRenderFile`]), which can
/// become master and counts for the device's last close.
#[derive(Debug)]
struct DriNode {
    index: u32,
    render: bool,
    metadata: DrmMeta,
}

impl DriNode {
    fn find(index: u32, render: bool) -> Option<TcbArc<dyn FileOps>> {
        let metadata = crate::drm_registry::node_metadata(index, render)?;
        Some(TcbArc::new(Self {
            index,
            render,
            metadata,
        }))
    }

    /// A new `drm_file` of the node; `None` while the driver refuses clients.
    fn new_file(&self) -> Option<TcbArc<dyn FileOps>> {
        if self.render {
            DriRenderFile::new(self.index).map(|file| TcbArc::new(file) as TcbArc<dyn FileOps>)
        } else {
            DriCardFile::new(self.index).map(|file| TcbArc::new(file) as TcbArc<dyn FileOps>)
        }
    }
}

impl FileOps for DriNode {
    /// `drm_open`: ENODEV for a device unplugged since the walk
    /// (`drm_minor_acquire`). An Intel card's start, or a change of its
    /// compute slices with the recovery after one, keeps the caller waiting
    /// (`WouldBlock`), as `drm_open_helper` waits for `filelist_mutex`; EBUSY
    /// where a failure left the card without clients.
    fn open_instance_checked(&self, _write: bool) -> Result<Option<TcbArc<dyn FileOps>>, FsError> {
        if !crate::drm_registry::is_present(self.index) {
            return Err(FsError::NoDevice);
        }
        // Twice: what refused the first try may have ended before the look
        // at the gate.
        for _ in 0..2 {
            if let Some(file) = self.new_file() {
                return Ok(Some(file));
            }
            #[cfg(feature = "intel")]
            if crate::intel_gpu_ccs_control::reopening(self.index) {
                return Err(FsError::WouldBlock);
            }
        }
        Err(FsError::Busy)
    }

    /// `drm_open_helper`: "No exclusive opens".
    fn open_with(
        &self,
        flags: u32,
        _context: &dyn narf_filesystem::IoctlContext,
    ) -> Result<Option<TcbArc<dyn FileOps>>, FsError> {
        const O_EXCL: u32 = 0o200;
        if flags & O_EXCL != 0 && crate::drm_registry::is_present(self.index) {
            return Err(FsError::Busy);
        }
        self.open_instance_checked(flags & 3 != 0)
    }

    fn read<'a>(&'a self, _offset: u64, _buf: &'a mut [u8]) -> FsFuture<'a, usize> {
        Box::pin(async move { Err(FsError::InvalidData) })
    }

    fn write<'a>(&'a self, _offset: u64, _buf: &'a [u8]) -> FsFuture<'a, usize> {
        Box::pin(async move { Err(FsError::InvalidData) })
    }

    fn stat(&self) -> Stat {
        let perms = self.metadata.lock().perms;
        Stat {
            size: 0,
            blocks: 0,
            mode: Mode {
                file_type: FileType::Special,
                perms,
            },
            mtime_cycles: 0,
        }
    }

    fn rdev(&self) -> u64 {
        if self.render {
            render_rdev(self.index)
        } else {
            card_rdev(self.index)
        }
    }

    /// The inode an open file of this node reports too.
    fn ino(&self) -> u64 {
        narf_filesystem::devfs::char_device_inode(self.rdev())
    }

    fn owners(&self) -> (u32, u32) {
        let m = self.metadata.lock();
        (m.uid, m.gid)
    }

    fn set_owners<'a>(&'a self, uid: u32, gid: u32) -> FsFuture<'a, ()> {
        let mut metadata = self.metadata.lock();
        metadata.uid = uid;
        metadata.gid = gid;
        Box::pin(async { Ok(()) })
    }

    fn set_perms<'a>(&'a self, perms: u16) -> FsFuture<'a, ()> {
        self.metadata.lock().perms = perms & 0o7777;
        Box::pin(async { Ok(()) })
    }

    fn get_xattr<'a>(&'a self, name: &'a str) -> FsFuture<'a, Vec<u8>> {
        let r = drm_node_get_xattr(&self.metadata, name);
        Box::pin(async move { r })
    }

    fn set_xattr<'a>(&'a self, name: &'a str, value: &'a [u8], _flags: u32) -> FsFuture<'a, ()> {
        let r = drm_node_set_xattr(&self.metadata, name, value);
        Box::pin(async move { r })
    }

    fn list_xattr<'a>(&'a self) -> FsFuture<'a, Vec<u8>> {
        let out = drm_node_list_xattr(&self.metadata);
        Box::pin(async move { Ok(out) })
    }

    fn remove_xattr<'a>(&'a self, name: &'a str) -> FsFuture<'a, ()> {
        let r = drm_node_remove_xattr(&self.metadata, name);
        Box::pin(async move { r })
    }
}

/// `open(2)` of a node [`DriDir`] found, for kernel tests: `None` when the
/// device refuses it.
#[cfg(any(test, feature = "kernel-test"))]
#[doc(hidden)]
pub fn open_node(node: TcbArc<dyn FileOps>) -> Option<TcbArc<dyn FileOps>> {
    node.open_instance_checked(true).ok().flatten()
}

// ── DriDir ─────────────────────────────────────────────────────────────────

/// The `/dev/dri/` directory delegate.
///
/// `lookup("card0")` → the node a `DriCardFile { index: 0 }` is opened from
/// `lookup("renderD128")` → the node of a `DriRenderFile { index: 0 }`
///
/// Linux ref: `drivers/gpu/drm/drm_drv.c::drm_dev_register` allocates
/// `DRM_MINOR_PRIMARY` at index N and `DRM_MINOR_RENDER` at N+128.
#[derive(Debug)]
pub struct DriDir;

impl DirOps for DriDir {
    fn lookup(&self, name: &str) -> Option<TcbArc<dyn FileOps>> {
        #[cfg(feature = "intel")]
        if let Some(file) = crate::intel_gpu_guc_log::stream::lookup(name) {
            return Some(file);
        }
        #[cfg(feature = "intel")]
        if let Some(file) = crate::intel_gpu_error::coredump::lookup(name) {
            return Some(file);
        }
        #[cfg(feature = "intel")]
        if let Some(file) = crate::intel_gpu_guc_log::lookup(name) {
            return Some(file);
        }
        // card<N>
        if let Some(rest) = name.strip_prefix("card") {
            if let Ok(idx) = rest.parse::<u32>() {
                // Only expose registered cards that are still plugged in.
                if crate::drm_registry::is_present(idx) {
                    return DriNode::find(idx, false);
                }
            }
        }
        // renderD<N+128>
        if let Some(rest) = name.strip_prefix("renderD") {
            if let Ok(render_idx) = rest.parse::<u32>() {
                if render_idx >= 128 {
                    let idx = render_idx - 128;
                    // A driver without DRIVER_RENDER (simpledrm) has no
                    // render minor at all.
                    if crate::drm_registry::has_render_node(idx) {
                        return DriNode::find(idx, true);
                    }
                }
            }
        }
        None
    }

    fn iter<'a>(&'a self) -> Box<dyn Iterator<Item = DirEntry> + 'a> {
        // `iter` only works with `&'static str` names; use `enumerate`
        // for dynamic entries. Return empty iterator here.
        Box::new(core::iter::empty())
    }

    fn enumerate(&self, cursor: usize, max: usize) -> Vec<(String, FileType)> {
        let count = crate::drm_registry::count();
        let mut all: Vec<(String, FileType)> = Vec::with_capacity(count * 2);
        for idx in 0..count as u32 {
            if !crate::drm_registry::is_present(idx) {
                continue;
            }
            all.push((format!("card{}", idx), FileType::Special));
            if crate::drm_registry::has_render_node(idx) {
                all.push((format!("renderD{}", idx + 128), FileType::Special));
            }
            #[cfg(feature = "intel")]
            if crate::intel_gpu_guc_log::visible(idx) {
                all.push((format!("guc-log{idx}"), FileType::File));
                all.push((format!("guc-log-lfd{idx}"), FileType::File));
            }
            #[cfg(feature = "intel")]
            if crate::intel_gpu_error::coredump::visible(idx) {
                all.push((format!("devcoredump{idx}"), FileType::File));
            }
            #[cfg(feature = "intel")]
            if crate::intel_gpu_guc_log::stream::visible(idx) {
                all.push((format!("guc-log-stream{idx}"), FileType::Special));
            }
        }
        all.into_iter().skip(cursor).take(max).collect()
    }

    fn enumerate_async<'a>(
        &'a self,
        cursor: usize,
        max: usize,
    ) -> FsFuture<'a, Vec<(String, FileType)>> {
        let v = self.enumerate(cursor, max);
        Box::pin(async move { Ok(v) })
    }
}

// ── BochsCard ─────────────────────────────────────────────────────────────

/// `DrmCard` implementation for the bochs-display driver.
///
/// Populated from `narf_drivers_graphics::bochs` at probe success.
#[derive(Debug)]
pub struct BochsCard {
    pub name_str: String,
}

impl BochsCard {
    pub fn new(card_name: String) -> Self {
        BochsCard {
            name_str: card_name,
        }
    }
}

impl crate::drm_registry::DrmCard for BochsCard {
    fn name(&self) -> &str {
        &self.name_str
    }
    fn driver(&self) -> &str {
        "bochs"
    }
    fn vendor_id(&self) -> u16 {
        0x1234
    }
    fn device_id(&self) -> u16 {
        0x1111
    }
    fn subsystem_vendor(&self) -> u16 {
        // QEMU bochs-display: Red Hat, Inc. PCI subsystem vendor.
        // cfg+0x2C = 0x1AF4 on all QEMU bochs-display instances.
        0x1AF4
    }
    fn subsystem_device(&self) -> u16 {
        // QEMU bochs-display subsystem device ID.
        // cfg+0x2E = 0x1100 on all QEMU bochs-display instances.
        0x1100
    }
    fn vbios_version(&self) -> Option<&str> {
        None
    }
    fn gpu_busy_percent(&self) -> Option<u32> {
        None
    }
    fn power_state(&self) -> &str {
        "D0"
    }
}

/// `DrmCard` metadata for the VirtIO-GPU transport.
///
/// The short driver name is intentionally Linux-compatible: Mesa uses the
/// `DRM_IOCTL_VERSION` name to select its `virtio_gpu` backend before it
/// opens the render node and issues the VIRTGPU-specific ioctls.
#[derive(Debug)]
pub struct VirtioGpuCard {
    pub name_str: String,
}

impl VirtioGpuCard {
    pub fn new(card_name: String) -> Self {
        Self {
            name_str: card_name,
        }
    }
}

impl crate::drm_registry::DrmCard for VirtioGpuCard {
    fn name(&self) -> &str {
        &self.name_str
    }
    fn driver(&self) -> &str {
        "virtio_gpu"
    }
    fn vendor_id(&self) -> u16 {
        0x1AF4
    }
    fn device_id(&self) -> u16 {
        0x1050
    }
    fn subsystem_vendor(&self) -> u16 {
        0x1AF4
    }
    fn subsystem_device(&self) -> u16 {
        0x1050
    }
    fn vbios_version(&self) -> Option<&str> {
        None
    }
    fn gpu_busy_percent(&self) -> Option<u32> {
        None
    }
    fn power_state(&self) -> &str {
        "D0"
    }
}

// ── AmdgpuCard ────────────────────────────────────────────────────────────

/// `DrmCard` implementation for the AMDGPU driver.
///
/// Populated from `amdgpu::probe` at probe success.
#[derive(Debug)]
#[cfg(feature = "amdgpu")]
pub struct AmdgpuCard {
    pub name_str: String,
    pub vid: u16,
    pub did: u16,
    pub subsystem_vid: u16,
    pub subsystem_did: u16,
    pub vbios_ver: Option<String>,
}

#[cfg(feature = "amdgpu")]
impl AmdgpuCard {
    /// An RX 6000 (RDNA2 discrete) card, served by the RDNA2 controls.
    fn rdna2(&self) -> bool {
        crate::amdgpu_rdna2::for_pci_id(self.vid, self.did).is_some()
    }
    /// An RX 7000 (RDNA3) card, served by the RDNA3 controls.
    fn rdna3(&self) -> bool {
        self.vid == crate::amdgpu::AMD_VENDOR
            && (crate::amdgpu_rdna3::known_device(self.did).is_some()
                || (crate::amdgpu::pci_device()
                    .is_some_and(|d| d.id.vendor == self.vid && d.id.device == self.did)
                    && crate::amdgpu::is_navi31()))
    }
    /// A Renoir/Rembrandt/Raphael/Phoenix/Strix APU, served by the APU
    /// telemetry and perf-level owner (`amdgpu_apu_platform`). RDNA2 APUs
    /// match the APU profile list; Renoir/Phoenix/Strix match the family
    /// fallback. Phoenix registers no DRM card, so it never reaches here.
    fn apu(&self) -> bool {
        crate::amdgpu::is_apu_pci_id(self.vid, self.did)
            || crate::amdgpu::family_for_pci_id(self.vid, self.did).is_some_and(|f| f.is_apu())
    }
    /// RX 9000 controls include discovery-supported OEM device IDs.
    fn rdna4(&self) -> bool {
        self.vid == crate::amdgpu::AMD_VENDOR
            && (crate::amdgpu_rdna4::known_device(self.did).is_some()
                || (crate::amdgpu::pci_device()
                    .is_some_and(|d| d.id.vendor == self.vid && d.id.device == self.did)
                    && crate::amdgpu::is_navi48()))
    }
    pub fn new(
        card_name: String,
        vid: u16,
        did: u16,
        subsystem_vid: u16,
        subsystem_did: u16,
        vbios_ver: Option<String>,
    ) -> Self {
        AmdgpuCard {
            name_str: card_name,
            vid,
            did,
            subsystem_vid,
            subsystem_did,
            vbios_ver,
        }
    }
}

/// A cached busy% is only a fallback while it is fresh: a stale value
/// under load would mislead the measurement this file exists for.
/// `metrics` is the last read's timestamp (monotonic ns) and its
/// `AverageGfxActivity`.
#[cfg(feature = "amdgpu")]
pub(crate) fn fresh_busy(metrics: Option<(u64, u16)>) -> Option<u32> {
    const MAX_AGE_NS: u64 = 5_000_000_000;
    let (at, busy) = metrics?;
    let now = narf_time::wall::monotonic_ns();
    now.checked_sub(at)
        .is_some_and(|age| age <= MAX_AGE_NS)
        .then_some(u32::from(busy))
}

#[cfg(feature = "amdgpu")]
impl crate::drm_registry::DrmCard for AmdgpuCard {
    fn name(&self) -> &str {
        &self.name_str
    }
    fn driver(&self) -> &str {
        "amdgpu"
    }
    fn vendor_id(&self) -> u16 {
        self.vid
    }
    fn device_id(&self) -> u16 {
        self.did
    }
    fn subsystem_vendor(&self) -> u16 {
        self.subsystem_vid
    }
    fn subsystem_device(&self) -> u16 {
        self.subsystem_did
    }
    fn vbios_version(&self) -> Option<&str> {
        self.vbios_ver.as_deref()
    }
    fn gpu_busy_available(&self) -> bool {
        true
    }
    fn mem_busy_available(&self) -> bool {
        // Only the RDNA3/RDNA4 metrics tables carry a decoded
        // `AverageUclkActivity` today; other families get no file
        // rather than a fabricated value.
        self.rdna3() || self.rdna4()
    }
    fn mem_busy_percent(&self) -> Option<u32> {
        // Linux `amdgpu_sysfs_get_mem_busy_percent`: a live metrics
        // read, falling back to a fresh snapshot, never a fake zero.
        if self.rdna4() {
            if let Ok(m) = narf_filesystem::wait_sync(crate::amdgpu_navi48_power::read_metrics()) {
                return Some(u32::from(m.mem_activity));
            }
            return fresh_busy(
                crate::amdgpu_navi48_power::snapshot()
                    .and_then(|s| s.metrics)
                    .map(|(at, m)| (at, m.mem_activity)),
            );
        }
        if self.rdna3() {
            if let Ok(m) = narf_filesystem::wait_sync(crate::amdgpu_navi31_power::read_metrics()) {
                return Some(u32::from(m.mem_activity));
            }
            return fresh_busy(
                crate::amdgpu_navi31_power::snapshot()
                    .and_then(|s| s.metrics)
                    .map(|(at, m)| (at, m.mem_activity)),
            );
        }
        None
    }
    fn gpu_busy_percent(&self) -> Option<u32> {
        // A live metrics read, as Linux's getter takes it: the cached
        // snapshot only covers reads another reader already asked for,
        // and a benchmark sampling this file is usually the only reader.
        // A failed live read falls back to a fresh snapshot, never to a
        // fabricated zero.
        if self.rdna4() {
            if let Ok(m) = narf_filesystem::wait_sync(crate::amdgpu_navi48_power::read_metrics()) {
                return Some(u32::from(m.gfx_activity));
            }
            return fresh_busy(
                crate::amdgpu_navi48_power::snapshot()
                    .and_then(|s| s.metrics)
                    .map(|(at, m)| (at, m.gfx_activity)),
            );
        }
        if self.rdna2() {
            if let Ok(crate::amdgpu_smu_navi22::Value::Metrics(m)) = narf_filesystem::wait_sync(
                crate::amdgpu_navi22_power::read(crate::amdgpu_smu_navi22::Sensor::Metrics),
            ) {
                return Some(u32::from(m.gfx_activity));
            }
            return fresh_busy(
                crate::amdgpu_navi22_power::snapshot()
                    .and_then(|s| s.metrics)
                    .map(|(at, m)| (at, m.gfx_activity)),
            );
        }
        if self.apu() {
            if let Ok(m) = narf_filesystem::wait_sync(crate::amdgpu_apu_platform::read_metrics()) {
                return Some(u32::from(m.gfx_activity_percent()));
            }
            return fresh_busy(
                crate::amdgpu_smu_apu_telemetry::snapshot()
                    .and_then(|s| s.metrics)
                    .map(|(at, m)| (at, m.gfx_activity_percent())),
            );
        }
        if self.rdna3() {
            // Live once the ColdBoot SMU stage installed the SMU13
            // owner; the Navi32/33 skeleton has no owner, so its
            // read fails and only a fresh snapshot could answer.
            if let Ok(m) = narf_filesystem::wait_sync(crate::amdgpu_navi31_power::read_metrics()) {
                return Some(u32::from(m.gfx_activity));
            }
            return fresh_busy(
                crate::amdgpu_navi31_power::snapshot()
                    .and_then(|s| s.metrics)
                    .map(|(at, m)| (at, m.gfx_activity)),
            );
        }
        None
    }
    fn power_state(&self) -> &str {
        "D0"
    }
    fn dpm_state(&self) -> Option<&'static str> {
        Some(crate::amdgpu_pp_dpm::dpm_state().name())
    }
    fn set_dpm_state(&self, state: &str) -> Result<(), FsError> {
        crate::amdgpu_pp_dpm::set_dpm_state(state)
    }
    // Each native family reports its own last applied performance level.
    fn performance_level(&self) -> &'static str {
        if self.rdna4() {
            crate::amdgpu_navi48_power::level()
        } else if self.rdna2() {
            crate::amdgpu_rdna2_power_controls::level()
        } else if self.rdna3() {
            crate::amdgpu_navi31_power::level()
        } else if self.apu() {
            crate::amdgpu_apu_platform::performance_level()
        } else {
            "auto"
        }
    }
    fn set_performance_level(&self, level: &str) -> Result<(), FsError> {
        if self.rdna4() {
            crate::amdgpu_navi48_power::request_level(level)
        } else if self.rdna2() {
            crate::amdgpu_rdna2_power_controls::request_level(level)
        } else if self.rdna3() {
            crate::amdgpu_navi31_power::request_level(level)
        } else if self.apu() {
            crate::amdgpu_apu_platform::request_level(level)
        } else {
            Err(FsError::Unsupported)
        }
    }
    fn pp_features(&self) -> Option<String> {
        if self.rdna2() {
            Some(crate::amdgpu_rdna2_power_controls::features())
        } else if self.rdna3() {
            // SMU13 running mask; empty until the ColdBoot SMU stage
            // installs the owner (Navi32/33 skeleton included).
            Some(crate::amdgpu_navi31_power::features())
        } else {
            None
        }
    }
    fn power_profiles(&self) -> Option<String> {
        if self.rdna4() {
            Some(crate::amdgpu_navi48_power::profiles())
        } else if self.rdna2() {
            Some(crate::amdgpu_rdna2_power_controls::profiles())
        } else {
            None
        }
    }
    fn set_power_profile(&self, profile: &str) -> Result<(), FsError> {
        if self.rdna4() {
            crate::amdgpu_navi48_power::request_profile(profile)
        } else if self.rdna2() {
            crate::amdgpu_rdna2_power_controls::request_profile(profile)
        } else {
            Err(FsError::Unsupported)
        }
    }
    fn set_pp_features(&self, mask: &str) -> Result<(), FsError> {
        if self.rdna2() {
            crate::amdgpu_rdna2_power_controls::request_features(mask)
        } else if self.rdna3() {
            crate::amdgpu_navi31_power::request_features(mask)
        } else {
            Err(FsError::Unsupported)
        }
    }
    fn pp_dpm_names(&self) -> &'static [&'static str] {
        if self.rdna3() || self.rdna4() {
            // SMU13/SMU14 PPCLK_DCLK_0/VCLK_0 are grounded in Linux;
            // SMU11's are not, so RDNA2 publishes no vclk/dclk.
            &[
                "pp_dpm_sclk",
                "pp_dpm_mclk",
                "pp_dpm_fclk",
                "pp_dpm_socclk",
                "pp_dpm_vclk",
                "pp_dpm_dclk",
            ]
        } else if self.rdna2() {
            &["pp_dpm_sclk", "pp_dpm_mclk", "pp_dpm_fclk", "pp_dpm_socclk"]
        } else if self.apu() {
            // The APU perf-level owner's files for the discovered MP1.
            crate::amdgpu_apu_platform::pp_dpm_names()
        } else {
            &[]
        }
    }
    fn pp_dpm(&self, name: &str) -> Result<String, FsError> {
        use crate::amdgpu_pp_dpm::Clock;
        let clock = Clock::parse(name).ok_or(FsError::InvalidData)?;
        if self.rdna4() {
            narf_filesystem::wait_sync(crate::amdgpu_navi48_power::pp_dpm(clock))
        } else if self.rdna2() {
            narf_filesystem::wait_sync(crate::amdgpu_navi22_power::pp_dpm(clock))
        } else if self.rdna3() {
            narf_filesystem::wait_sync(crate::amdgpu_navi31_power::pp_dpm(clock))
        } else if self.apu() {
            crate::amdgpu_apu_platform::pp_dpm(clock)
        } else {
            Err(FsError::Unsupported)
        }
    }
    fn set_pp_dpm(&self, name: &str, text: &str) -> Result<(), FsError> {
        if self.rdna4() {
            crate::amdgpu_navi48_power::request_dpm_level(name, text)
        } else if self.rdna2() {
            crate::amdgpu_rdna2_power_controls::request_dpm_level(name, text)
        } else if self.rdna3() {
            crate::amdgpu_navi31_power::request_dpm_level(name, text)
        } else {
            Err(FsError::Unsupported)
        }
    }
    fn pp_dpm_clocks(&self) -> bool {
        self.rdna2() || self.rdna3() || self.rdna4()
    }
    fn pp_dpm_sclk(&self) -> Result<String, FsError> {
        if self.rdna4() {
            return narf_filesystem::wait_sync(crate::amdgpu_navi48_platform::pp_dpm_sclk());
        }
        if self.rdna3() {
            return narf_filesystem::wait_sync(crate::amdgpu_navi31_power::pp_dpm(
                crate::amdgpu_pp_dpm::Clock::Sclk,
            ));
        }
        if !self.rdna2() {
            return Err(FsError::Unsupported);
        }
        narf_filesystem::wait_sync(crate::amdgpu_navi22_platform::pp_dpm_sclk())
    }
    fn pp_dpm_mclk(&self) -> Result<String, FsError> {
        if self.rdna4() {
            return narf_filesystem::wait_sync(crate::amdgpu_navi48_platform::pp_dpm_mclk());
        }
        if self.rdna3() {
            return narf_filesystem::wait_sync(crate::amdgpu_navi31_power::pp_dpm(
                crate::amdgpu_pp_dpm::Clock::Mclk,
            ));
        }
        if !self.rdna2() {
            return Err(FsError::Unsupported);
        }
        narf_filesystem::wait_sync(crate::amdgpu_navi22_platform::pp_dpm_mclk())
    }
    fn populate_hwmon_device_dir(&self, dev_kobj: &TcbArc<narf_filesystem::sysfs::Kobject>) {
        if self.rdna4() {
            crate::amdgpu_navi48_power::publish_device_hwmon(dev_kobj);
        } else if self.rdna2() {
            crate::amdgpu_navi22_power::publish_device_hwmon(dev_kobj);
        } else if self.rdna3() {
            // Live with measurements and a writable power1_cap once
            // the ColdBoot SMU stage installed the SMU13 owner;
            // empty for the Navi32/33 skeleton.
            crate::amdgpu_navi31_power::publish_device_hwmon(dev_kobj);
        } else if self.apu() {
            // The Linux APU set (temp1/in0/in1/freq1/power1), mirroring
            // the class node. No power caps on an APU.
            crate::amdgpu_apu_platform::publish_device_hwmon(dev_kobj);
        }
        // Vega/Navi1 have no SMU owner at all, so no class node to mirror
        // under the device.
    }
}

// ── Installation helper ────────────────────────────────────────────────────

/// Install the DRI directory delegate into devfs.
///
/// Called once from the GPU driver initcall so `/dev/dri/` becomes
/// accessible after probe.
///
/// Linux ref: `drm_dev_register` (drivers/gpu/drm/drm_drv.c).
pub fn install_dri_dir() {
    narf_filesystem::devfs::register_dri_dir(TcbArc::new(DriDir));
}
// ── IntelGpuCard ──────────────────────────────────────────────────────────

/// `DrmCard` implementation for the intel-gpu driver.
///
/// Populated from `intel_gpu::probe` at probe success.
#[derive(Debug)]
#[cfg(feature = "intel")]
pub struct IntelGpuCard {
    pub name_str: String,
    pub vid: u16,
    pub did: u16,
    pub subsystem_vid: u16,
    pub subsystem_did: u16,
    hwconfig:
        narf_lib::sync::IrqSafeSpinLock<Option<Arc<crate::intel_gpu_hwconfig::HardwareConfig>>>,
    topology: narf_lib::sync::IrqSafeSpinLock<Option<Arc<crate::intel_gpu_topology::GtTopology>>>,
    backend:
        narf_lib::sync::IrqSafeSpinLock<Option<TcbArc<dyn crate::intel_gpu_user::UserBackend>>>,
    /// The function's LMEM BAR, mapped write-combining at discrete probe.
    lmem_bar: narf_lib::sync::IrqSafeSpinLock<Option<narf_bus::MmioRegion>>,
    vram: narf_lib::sync::IrqSafeSpinLock<
        Option<narf_lib::tcb_arena::TcbArc<crate::intel_gpu_vram::Vram>>,
    >,
}

#[cfg(feature = "intel")]
impl IntelGpuCard {
    pub fn new(
        card_name: String,
        vid: u16,
        did: u16,
        subsystem_vid: u16,
        subsystem_did: u16,
    ) -> Self {
        IntelGpuCard {
            name_str: card_name,
            vid,
            did,
            subsystem_vid,
            subsystem_did,
            hwconfig: narf_lib::sync::IrqSafeSpinLock::new(None),
            topology: narf_lib::sync::IrqSafeSpinLock::new(None),
            backend: narf_lib::sync::IrqSafeSpinLock::new(None),
            lmem_bar: narf_lib::sync::IrqSafeSpinLock::new(None),
            vram: narf_lib::sync::IrqSafeSpinLock::new(None),
        }
    }

    /// # Safety
    /// `bar` is this card's own LMEM BAR (BAR2), mapped write-combining,
    /// exclusively owned by this driver apart from the boot framebuffer.
    pub(crate) unsafe fn install_lmem_bar(&self, bar: narf_bus::MmioRegion) {
        self.lmem_bar.lock().get_or_insert(bar);
    }

    pub(crate) fn local_bar(&self) -> Option<narf_bus::MmioRegion> {
        *self.lmem_bar.lock()
    }
    pub(crate) fn publish_smallbar_vram<M, A>(
        &self,
        gt: &crate::intel_gpu_guc_gt::GuCGt<M, A>,
        grant: Arc<crate::intel_gpu_gt::smallbar::DpaGrant>,
    ) -> Result<(), FsError>
    where
        M: crate::intel_gpu_aux::MmioWindow,
        A: crate::intel_gpu_guc_boot::BootAllocator,
    {
        let layout = gt.vram_layout().ok_or(FsError::NoDevice)?;
        let bar = self.local_bar().ok_or(FsError::NoDevice)?;
        if !grant.matches(bar, layout) || gt.vram_needs_ccs_clear() {
            return Err(FsError::NoDevice);
        }
        let mut slot = self.vram.lock();
        if let Some(pool) = slot.as_ref() {
            if !pool.matches_smallbar(&grant) {
                return Err(FsError::NoDevice);
            }
        } else {
            // SAFETY: the grant was derived from this retained fresh full-device
            // incarnation, source geometry and current physical PF/BAR owner.
            *slot = Some(
                unsafe { crate::intel_gpu_vram::Vram::new_smallbar(bar, layout, grant) }
                    .map_err(|_| FsError::NoDevice)?,
            );
        }
        Ok(())
    }
    /// Bytes currently allocated from this card's VRAM pool, if published.
    pub(crate) fn intel_vram_used(&self) -> Option<u64> {
        self.vram.lock().as_ref().map(|vram| vram.used())
    }

    /// Build the VRAM pool once from the GT's probed layout. The pool, and
    /// every allocation in it, outlives GT resets: local memory persists.
    pub fn publish_gt_vram<M, A>(
        &self,
        gt: &crate::intel_gpu_guc_gt::GuCGt<M, A>,
    ) -> Result<(), FsError>
    where
        M: crate::intel_gpu_aux::MmioWindow,
        A: crate::intel_gpu_guc_boot::BootAllocator,
    {
        let mut slot = self.vram.lock();
        if slot.as_ref().is_some_and(|old| {
            Some(old.layout) != gt.vram_layout()
                || old.requires_ccs_clear() != gt.vram_needs_ccs_clear()
        }) {
            // Old GEM/VM objects can survive reset. Refuse the new execution
            // epoch too: allocation-only refusal cannot protect their fetches.
            return Err(FsError::NoDevice);
        }
        let Some(layout) = gt.vram_layout() else {
            return Ok(());
        };
        let Some(bar) = *self.lmem_bar.lock() else {
            return Ok(());
        };
        if slot.is_none() {
            // SAFETY: install_lmem_bar's ownership contract for this card.
            *slot = unsafe {
                if gt.vram_needs_ccs_clear() {
                    crate::intel_gpu_vram::Vram::new_dg2(bar, layout)
                } else {
                    crate::intel_gpu_vram::Vram::new(bar, layout)
                }
            }
            .ok();
        }
        Ok(())
    }

    pub(crate) fn install_user_backend(
        &self,
        backend: TcbArc<dyn crate::intel_gpu_user::UserBackend>,
    ) -> Result<(), FsError> {
        let mut slot = self.backend.lock();
        if slot.is_some() {
            return Err(FsError::AlreadyExists);
        }
        *slot = Some(backend);
        Ok(())
    }

    /// Publish static capabilities once, after this function's GT acquired and
    /// validated HWCONFIG. The PCI owner must supply this card's own GT, including
    /// when several functions have identical device IDs. No DMA backing escapes.
    /// The immutable CPU snapshot remains valid across shutdown of that GT.
    pub fn publish_gt_hwconfig<M, A>(
        &self,
        gt: &mut crate::intel_gpu_guc_gt::GuCGt<M, A>,
    ) -> Result<(), crate::intel_gpu_guc_gt::GtError>
    where
        M: crate::intel_gpu_aux::MmioWindow,
        A: crate::intel_gpu_guc_boot::BootAllocator,
    {
        use crate::intel_gpu_guc_gt::GtError;
        if self.vid != 0x8086 {
            return Err(GtError::Boot(crate::intel_gpu_guc_boot::BootError::Device));
        }
        let snapshot = gt.hwconfig_for_device(self.did)?;
        let mut slot = self.hwconfig.lock();
        if slot.is_some() {
            return Err(GtError::Busy);
        }
        *slot = Some(snapshot);
        Ok(())
    }

    /// Publish only a validated snapshot from this function's live GT owner.
    /// A resume may revalidate identical immutable fuses; changed fuses refuse
    /// restart instead of silently keeping an incompatible published snapshot.
    pub fn publish_gt_topology<M, A>(
        &self,
        gt: &mut crate::intel_gpu_guc_gt::GuCGt<M, A>,
    ) -> Result<(), crate::intel_gpu_guc_gt::GtError>
    where
        M: crate::intel_gpu_aux::MmioWindow,
        A: crate::intel_gpu_guc_boot::BootAllocator,
    {
        use crate::intel_gpu_guc_gt::GtError;
        if self.vid != 0x8086 {
            return Err(GtError::Boot(crate::intel_gpu_guc_boot::BootError::Device));
        }
        let snapshot = gt.topology_for_device(self.did)?;
        let mut slot = self.topology.lock();
        if slot.as_ref().is_some_and(|old| **old != *snapshot) {
            return Err(GtError::Topology(
                crate::intel_gpu_topology::TopologyError::Unstable,
            ));
        }
        if slot.is_none() {
            *slot = Some(snapshot);
        }
        Ok(())
    }
}

#[cfg(feature = "intel")]
impl crate::drm_registry::DrmCard for IntelGpuCard {
    fn name(&self) -> &str {
        &self.name_str
    }
    fn driver(&self) -> &str {
        "intel-gpu"
    }
    fn vendor_id(&self) -> u16 {
        self.vid
    }
    fn device_id(&self) -> u16 {
        self.did
    }
    fn intel_hwconfig(&self) -> Option<Arc<crate::intel_gpu_hwconfig::HardwareConfig>> {
        self.hwconfig.lock().clone()
    }
    fn intel_topology(&self) -> Option<Arc<crate::intel_gpu_topology::GtTopology>> {
        self.topology.lock().clone()
    }
    fn intel_vram(&self) -> Option<narf_lib::tcb_arena::TcbArc<crate::intel_gpu_vram::Vram>> {
        self.vram.lock().clone()
    }
    fn intel_user_backend(
        &self,
    ) -> Option<narf_lib::tcb_arena::TcbArc<dyn crate::intel_gpu_user::UserBackend>> {
        self.backend.lock().clone()
    }
    fn subsystem_vendor(&self) -> u16 {
        self.subsystem_vid
    }
    fn subsystem_device(&self) -> u16 {
        self.subsystem_did
    }
    fn vbios_version(&self) -> Option<&str> {
        None
    }
    fn gpu_busy_percent(&self) -> Option<u32> {
        None
    }
    fn power_state(&self) -> &str {
        // The tracked D-state from the PM module (Q9, #1015):
        // refreshed from PMCSR at registration and updated on
        // every transition the module performs — no longer a
        // hardcoded "D0".
        crate::intel_gpu_pm::power_state_str()
    }
}

#[cfg(feature = "kernel-test")]
#[path = "drm_event_wait_tests.rs"]
mod event_wait_tests;
#[cfg(feature = "kernel-test")]
#[path = "drm_node_open_tests.rs"]
mod node_open_tests;
