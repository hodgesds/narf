// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Native Xe per-open VM/queue ABI over the owned GuC RCS0/BCS0 backend.
//! MIT Linux b90c984d615e8ce2af96f5b1411a962d83fed2ad: xe_vm.c,
//! xe_exec_queue.c, xe_exec.c, xe_sync.c and xe_wait_user_fence.c.
use crate::{
    drm::syncobj::{self as so, SyncObjTable},
    intel_gpu_exec::{ResidentBatch, VmMapping},
    intel_gpu_gem::{
        pages::{PageKind, SystemPages},
        GemObject, GemState,
    },
    intel_gpu_render::DeviceInfo,
    intel_gpu_uapi::{put32, put64, u32_at, u64_at},
    intel_gpu_user::{UserBackend, UserBatch, UserContext},
    intel_gpu_vram::Vram,
    intel_gpu_xe_sync::Sync,
    intel_gpu_xe_uapi as abi,
    intel_gpu_xe_vm::{read, zero, Bind, Vm},
};
use alloc::{boxed::Box, collections::BTreeSet, sync::Arc, vec::Vec};
use core::sync::atomic::{AtomicBool, Ordering};
use narf_filesystem::{FsError, IoctlContext};
use narf_lib::sync::IrqSafeSpinLock;

/// Run the flat-CCS clear for `object` once, holding its CCS state across
/// the clear so concurrent first compressed binds wait for the same one.
async fn ensure_system_ccs(
    info: &DeviceInfo,
    object: narf_lib::tcb_arena::TcbArc<GemObject>,
) -> Result<(), FsError> {
    let mut cleared = object.system_ccs().lock().await;
    if *cleared {
        return Ok(());
    }
    let backend = info.backend.as_ref().ok_or(FsError::NoDevice)?;
    let epoch = backend
        .status()
        .filter(|s| s.platform == info.platform && s.epoch != 0)
        .ok_or(FsError::NoDevice)?
        .epoch;
    if let Some(fence) = backend.clear_system_ccs(object.clone(), epoch).await? {
        fence
            .wait()
            .await
            .map_err(|_| crate::intel_gpu_user::io_error())?;
    }
    *cleared = true;
    Ok(())
}

async fn ensure_vram_residency(
    backend: &dyn UserBackend,
    pool: &narf_lib::tcb_arena::TcbArc<Vram>,
    mappings: &[VmMapping],
    epoch: u64,
    range: Option<(u64, u64)>,
) {
    let visible = !pool.smallbar_enabled();
    for obj in mappings
        .iter()
        .filter(|m| range.is_none_or(|(start, len)| m.va < start + len && start < m.va + m.length))
        .filter_map(|m| m.object.as_ref())
        .filter(|obj| obj.preferred_vram() && !obj.is_vram())
    {
        if matches!(
            crate::intel_gpu_gem::GemObject::migrate_to_vram(obj, backend, pool, visible, epoch)
                .await,
            Err(FsError::OutOfMemory)
        ) {
            let _ = evict_vram_for(backend, pool, visible, obj.size(), epoch, false).await;
            let _ = crate::intel_gpu_gem::GemObject::migrate_to_vram(
                obj, backend, pool, visible, epoch,
            )
            .await;
        }
    }
}

/// xe_exec_queue_device_get_max_priority: CAP_SYS_NICE in the initial user
/// namespace admits HIGH. No userspace queue can request GuC KMD_HIGH (0).
pub(crate) fn max_queue_priority() -> u64 {
    if narf_filesystem::caller_capable(23) {
        2
    } else {
        1
    }
}

/// Source Xe emits this KLV for all supported IPs. GuCBoot::stage_image
/// validates each profile's authenticated CSS firmware minimum, and its
/// scheduler/reload gates submission ABI major 1 before the live owner can
/// publish engines/epoch. UserStatus carries that 1.x ABI, not CSS 70.x.
/// The hint changes no owner-wide SLPC min/max or power profile.
pub(crate) fn low_latency_supported(info: &DeviceInfo) -> bool {
    info.platform.guc().is_some()
        && info
            .backend
            .as_ref()
            .and_then(|backend| backend.status())
            .is_some_and(|status| {
                status.epoch != 0
                    && status.platform == info.platform
                    && status.submission_version.0 == 1
                    && status.engines.iter().next().is_some()
            })
}

/// DRM_XE_EXEC_QUEUE_SET_PROPERTY_PXP_TYPE and enum drm_xe_pxp_session_type.
const PXP_TYPE: u32 = 2;
const PXP_TYPE_NONE: u64 = crate::intel_gpu_gt::media::pxp::TYPE_NONE;
const PXP_TYPE_HWDRM: u64 = crate::intel_gpu_gt::media::pxp::TYPE_HWDRM;
/// DRM_XE_VM_BIND_FLAG_CHECK_PXP.
const BIND_CHECK_PXP: u32 = 1 << 4;
type Pxp = crate::intel_gpu_gt::media::pxp::Pxp;
/// MAX_USER_EXTENSIONS of xe_bo.c::gem_create_user_extensions and
/// xe_exec_queue.c::__exec_queue_user_extensions (each defines it as 16).
const MAX_USER_EXTENSIONS: usize = 16;

/// xe_pxp_is_enabled(xe->pxp) is false unless `narf.intel.pxp=1` published
/// `xe->pxp` (UserBackend::pxp): every protected request is then -ENODEV,
/// as Linux without CONFIG_INTEL_MEI_GSC_PROXY answers.
fn pxp_disabled() -> FsError {
    FsError::NoDevice
}

/// `xe->pxp`, when PXP is enabled on this device.
fn pxp_of(info: &DeviceInfo) -> Option<Arc<Pxp>> {
    info.backend.as_ref().and_then(|backend| backend.pxp())
}

/// xe_pxp_bo_key_check's refusal as an ioctl error. Linux answers -ENOEXEC,
/// which `FsError` cannot carry: NARF answers EINVAL, as it did for E2BIG
/// before `ArgumentListTooLong` existed.
fn key_refused(_: crate::intel_gpu_gt::media::pxp::KeyError) -> FsError {
    FsError::InvalidData
}

/// xe_vm.c::xe_vm_validate_protected: every protected object `mappings`
/// name must still carry the current PXP key.
fn validate_protected(pxp: &Pxp, mappings: &[VmMapping]) -> Result<(), FsError> {
    for object in mappings
        .iter()
        .filter_map(|mapping| mapping.object.as_ref())
    {
        let key = object.pxp_key();
        if key != 0 {
            pxp.key_check(key).map_err(key_refused)?;
        }
    }
    Ok(())
}

/// A queue on `xe->pxp`'s list (xe_pxp_exec_queue_add), removed with the
/// queue or with a creation that fails after the add
/// (xe_pxp_exec_queue_remove).
#[derive(Debug)]
struct PxpMembership {
    pxp: Arc<Pxp>,
    context: narf_lib::tcb_arena::TcbArc<UserContext>,
}
impl Drop for PxpMembership {
    fn drop(&mut self) {
        self.pxp.exec_queue_remove(&self.context);
    }
}

/// What a GEM_CREATE in system memory asks for.
struct CreateRequest {
    wire: Vec<u8>,
    size: u64,
    kind: PageKind,
    /// The verdict on the extension chain.
    extensions: Result<(), FsError>,
    key: u32,
    owner: Option<u64>,
    scanout: bool,
    no_compression: bool,
    wc_caching: bool,
}

impl CreateRequest {
    /// Make the object of `pages` and report it at `address`.
    fn publish(
        self,
        gem: &GemState,
        pages: SystemPages,
        address: u64,
        user: &dyn IoctlContext,
    ) -> Result<(), FsError> {
        let Self {
            mut wire,
            extensions,
            ..
        } = self;
        let handle = gem.create_from(pages, self.owner, None, |handle, _| {
            // A refused extension drops the new object unpublished.
            extensions?;
            put32(&mut wire, 28, handle);
            user.write(address, &wire)
        })?;
        if let Ok(object) = gem.object(handle) {
            object.mark_xe();
            if self.key != 0 {
                object.set_pxp_key(self.key);
            }
            if self.scanout {
                // XE_BO_FLAG_SCANOUT; ADDFB may also set it later.
                object.mark_scanout();
            }
            if self.no_compression {
                object.mark_no_compression();
            }
            if self.wc_caching {
                object.mark_wc_caching();
            }
        }
        Ok(())
    }
}

/// xe_bo.c::gem_create_user_extensions over DRM_XE_GEM_CREATE_EXTENSION_
/// SET_PROPERTY chains, in its check order: the extension-count bound, the
/// user extension header (copy, pad, name), the set-property body (copy,
/// property, pad), then gem_create_set_pxp_type. The result is applied after
/// the object exists, as xe_gem_create_ioctl runs the chain after
/// xe_bo_create_user.
/// Returns the key iteration a HWDRM extension assigned (0 for none).
fn gem_create_extensions(
    user: &dyn IoctlContext,
    mut next: u64,
    pxp: Option<&Pxp>,
) -> Result<u32, FsError> {
    let mut key = 0;
    let mut count = 0;
    while next != 0 {
        // `if (ext_number >= MAX_USER_EXTENSIONS) return -E2BIG;` comes
        // before copy_from_user, so the seventeenth extension is refused
        // without being read: its address, header and body never matter.
        if count >= MAX_USER_EXTENSIONS {
            return Err(FsError::ArgumentListTooLong);
        }
        let base = read(user, next, 16)?;
        // struct drm_xe_user_extension: name 8, pad 12.
        if u32_at(&base, 12) != 0 || u32_at(&base, 8) >= 1 {
            return Err(FsError::InvalidData);
        }
        // struct drm_xe_ext_set_property: property 16, pad 20, value 24.
        let ext = read(user, next, 48)?;
        if u32_at(&ext, 16) >= 1 || u32_at(&ext, 20) != 0 {
            return Err(FsError::InvalidData);
        }
        // gem_create_set_pxp_type, then xe_pxp_key_assign: -ENODEV without
        // PXP, else the current key iteration.
        match u64_at(&ext, 24) {
            PXP_TYPE_NONE => {}
            PXP_TYPE_HWDRM => key = pxp.ok_or_else(pxp_disabled)?.key_assign(),
            _ => return Err(FsError::InvalidData),
        }
        next = u64_at(&base, 0);
        count += 1;
    }
    Ok(key)
}

/// DRM_XE_EXEC_QUEUE_SET_PROPERTY_*: the indices of xe_exec_queue.c's
/// exec_queue_set_property_funcs, whose ARRAY_SIZE is QUEUE_PROPERTIES.
const PRIORITY: u32 = 0;
const TIMESLICE: u32 = 1;
const HANG_REPLAY_STATE: u32 = 3;
const MULTI_GROUP: u32 = 4;
const MULTI_QUEUE_PRIORITY: u32 = 5;
const QUEUE_PROPERTIES: u32 = 6;
/// XE_EXEC_QUEUE_PRIORITY_HIGH and XE_MULTI_QUEUE_PRIORITY_HIGH.
const PRIORITY_HIGH: u64 = 2;
/// xe_hw_engine.h XE_HW_ENGINE_TIMESLICE_MIN/MAX: the Kconfig.profile
/// defaults DRM_XE_TIMESLICE_MIN=1 and DRM_XE_TIMESLICE_MAX=10000000 (us).
/// hw_engine_init_early installs them as every class's
/// sched_props.timeslice_min/max, which NARF exposes no sysfs to retune, so
/// xe_exec_queue_get_prop_minmax yields them with or without CAP_SYS_NICE.
pub(crate) const TIMESLICE_MIN_US: u64 = 1;
pub(crate) const TIMESLICE_MAX_US: u64 = 10_000_000;

/// What an EXEC_QUEUE_CREATE extension chain configured.
struct QueueProperties {
    /// GuC priority: Xe LOW/NORMAL/HIGH map to 3/2/1.
    priority: u32,
    timeslice: u32,
    /// DRM_XE_EXEC_QUEUE_SET_HANG_REPLAY_STATE copied an LRC image.
    replay: Option<Vec<u8>>,
    /// xe_pxp_exec_queue_set_type: a HWDRM session queue.
    pxp: bool,
}

/// xe_lrc.c::xe_gt_lrc_hang_replay_size for a UAPI engine class. A VM_BIND
/// queue's xe_exec_queue_create_bind queue is a COPY-class queue.
fn hang_replay_size(class: u16, xe2: bool) -> usize {
    4096 * match class {
        0 if xe2 => 3,
        4 if xe2 => 2,
        0 | 4 => 13,
        _ => 1,
    }
}

/// xe_exec_queue.c::exec_queue_user_extensions, in its check order. Per
/// extension (__exec_queue_user_extensions): the MAX_USER_EXTENSIONS bound,
/// the 16-byte drm_xe_user_extension copy, its pad and name; then
/// exec_queue_user_ext_set_property: the 48-byte drm_xe_ext_set_property
/// copy, the property-index bound and its pad (reserved[] is not checked),
/// then the property's setter. Finally exec_queue_user_ext_check_final.
fn exec_queue_extensions(
    user: &dyn IoctlContext,
    mut next: u64,
    class: u16,
    xe2: bool,
    pxp: bool,
) -> Result<QueueProperties, FsError> {
    let mut queue = QueueProperties {
        priority: 2,
        timeslice: 1000,
        replay: None,
        pxp: false,
    };
    let mut properties = 0u64;
    let mut ext_number = 0;
    while next != 0 {
        // `if (ext_number >= MAX_USER_EXTENSIONS) return -E2BIG;` before
        // copy_from_user. Linux keeps no visited set: a chain that revisits
        // an extension applies it again and ends at this bound.
        if ext_number >= MAX_USER_EXTENSIONS {
            return Err(FsError::ArgumentListTooLong);
        }
        ext_number += 1;
        // struct drm_xe_user_extension: next_extension 0, name 8, pad 12.
        // It is copied and refused on its own, before the property body.
        let header = read(user, next, 16)?;
        if u32_at(&header, 12) != 0 || u32_at(&header, 8) >= 1 {
            return Err(FsError::InvalidData);
        }
        // struct drm_xe_ext_set_property: property 16, pad 20, value 24.
        let ext = read(user, next, 48)?;
        let property = u32_at(&ext, 16);
        if property >= QUEUE_PROPERTIES || u32_at(&ext, 20) != 0 {
            return Err(FsError::InvalidData);
        }
        // `*properties |= BIT_ULL(idx)` precedes the setter. Its
        // exec_queue_user_ext_check concerns multi-queue secondaries, which
        // no NARF queue can become (MULTI_GROUP below never succeeds).
        properties |= 1 << property;
        let value = u64_at(&ext, 24);
        match property {
            // exec_queue_set_priority.
            PRIORITY => {
                if value > PRIORITY_HIGH {
                    return Err(FsError::InvalidData);
                }
                if value == PRIORITY_HIGH && max_queue_priority() < value {
                    return Err(FsError::OperationNotPermitted);
                }
                queue.priority = 3 - value as u32;
            }
            // exec_queue_set_timeslice: with the default
            // CONFIG_DRM_XE_ENABLE_SCHEDTIMEOUT_LIMIT=y the limit is always
            // enforced, by xe_hw_engine_timeout_in_range's inclusive u64
            // compare.
            TIMESLICE if (TIMESLICE_MIN_US..=TIMESLICE_MAX_US).contains(&value) => {
                queue.timeslice = value as u32
            }
            TIMESLICE => return Err(FsError::InvalidData),
            // xe_exec_queue.c::exec_queue_set_pxp_type: NONE is the
            // default (and never clears an earlier HWDRM); only HWDRM is a
            // session type, and without an enabled PXP (xe->pxp is NULL) it
            // is -ENODEV.
            PXP_TYPE if value == PXP_TYPE_NONE => {}
            PXP_TYPE if value != PXP_TYPE_HWDRM => return Err(FsError::InvalidData),
            PXP_TYPE if !pxp => return Err(pxp_disabled()),
            PXP_TYPE => queue.pxp = true,
            // exec_queue_set_hang_replay_state: vmemdup_user of the class's
            // replay size, so an unreadable image is -EFAULT here.
            HANG_REPLAY_STATE => {
                let bytes = read(user, value, hang_replay_size(class, xe2))?;
                queue.replay = Some(bytes);
            }
            // exec_queue_set_multi_group opens with
            // `if (!xe_exec_queue_supports_multi_queue(q)) return -ENODEV;`
            // and every pinned graphics descriptor's
            // multi_queue_engine_class_mask is zero.
            MULTI_GROUP => return Err(FsError::NoDevice),
            // exec_queue_set_multi_queue_priority: a creation-time value
            // (q->xef is still NULL) is range-checked and stored.
            MULTI_QUEUE_PRIORITY if value > PRIORITY_HIGH => {
                return Err(FsError::InvalidData);
            }
            _ => {}
        }
        next = u64_at(&header, 0);
    }
    // exec_queue_user_ext_check_final: MULTI_QUEUE_PRIORITY applies only
    // to a multi-queue group queue.
    if properties & 1 << MULTI_QUEUE_PRIORITY != 0 && properties & 1 << MULTI_GROUP == 0 {
        return Err(FsError::InvalidData);
    }
    Ok(queue)
}

#[derive(Debug)]
struct Queue {
    vm: narf_lib::tcb_arena::TcbArc<Vm>,
    context: narf_lib::tcb_arena::TcbArc<UserContext>,
    bind: bool,
    dead: AtomicBool,
    /// A PXP queue on `xe->pxp`'s list.
    pxp: Option<PxpMembership>,
}

/// An EXEC_QUEUE_CREATE whose arguments, extensions and context are ready,
/// before xe_pxp_exec_queue_add and the queue's publication.
struct PreparedQueue {
    wire: Vec<u8>,
    context: narf_lib::tcb_arena::TcbArc<UserContext>,
    class: u16,
    priority: u32,
    low_latency: bool,
    pxp: Option<Arc<Pxp>>,
}
impl Queue {
    fn check(&self) -> Result<(), FsError> {
        self.vm.check()?;
        if self.dead.load(Ordering::Acquire) {
            Err(FsError::NotFound)
        } else {
            Ok(())
        }
    }
}
#[derive(Debug)]
struct Names {
    next_vm: u32,
    next_queue: u32,
    vms: crate::tcb_map::TcbSortedMap<u32, narf_lib::tcb_arena::TcbArc<Vm>>,
    queues: crate::tcb_map::TcbSortedMap<u32, narf_lib::tcb_arena::TcbArc<Queue>>,
}
impl Names {
    /// Reserve an ID, for what is reported to the caller before it can be
    /// looked up. No copy to or from the caller runs under the names' lock: it
    /// can fault, and wait.
    fn take_id(next: &mut u32) -> Result<u32, FsError> {
        let id = *next;
        *next = id.checked_add(1).ok_or(FsError::OutOfMemory)?;
        Ok(id)
    }

    /// Give back an ID that came to nothing. It is the next one again unless
    /// another was taken meanwhile.
    fn return_id(next: &mut u32, id: u32) {
        if *next == id + 1 {
            *next = id;
        }
    }
}
#[derive(Debug)]
pub(crate) struct XeFile {
    names: IrqSafeSpinLock<Names>,
}
impl XeFile {
    pub const fn new() -> Self {
        Self {
            names: IrqSafeSpinLock::new(Names {
                next_vm: 1,
                next_queue: 1,
                vms: crate::tcb_map::TcbSortedMap::new(),
                queues: crate::tcb_map::TcbSortedMap::new(),
            }),
        }
    }
    fn vm(&self, id: u32) -> Result<narf_lib::tcb_arena::TcbArc<Vm>, FsError> {
        self.names
            .lock()
            .vms
            .get(&id)
            .cloned()
            .ok_or(FsError::NotFound)
    }
    fn queue(&self, id: u32) -> Result<narf_lib::tcb_arena::TcbArc<Queue>, FsError> {
        self.names
            .lock()
            .queues
            .get(&id)
            .cloned()
            .ok_or(FsError::NotFound)
    }

    pub fn dispatch(
        &self,
        info: &DeviceInfo,
        cmd: u32,
        address: u64,
        user: &dyn IoctlContext,
        gem: &GemState,
    ) -> Option<Result<u64, FsError>> {
        let nr = crate::drm_uapi::ioc_nr(cmd);
        if crate::drm_uapi::ioc_type(cmd) != b'd' as u32 || (nr != 9 && !(0x40..0xa0).contains(&nr))
        {
            return None;
        }
        Some(self.ioctl(info, cmd, address, user, gem).map(|_| 0))
    }
    fn ioctl(
        &self,
        info: &DeviceInfo,
        cmd: u32,
        address: u64,
        user: &dyn IoctlContext,
        gem: &GemState,
    ) -> Result<(), FsError> {
        match cmd {
            abi::DEVICE_QUERY => crate::intel_gpu_xe_query::query(info, address, user),
            abi::GEM_CREATE => {
                let request = self.create_request(info, address, user)?;
                let pages = SystemPages::take(request.size, request.kind)?;
                request.publish(gem, pages, address, user)
            }
            abi::GEM_MMAP_OFFSET => {
                let mut wire = read(user, address, 40)?;
                zero(&wire[..8])?;
                zero(&wire[12..16])?;
                zero(&wire[24..40])?;
                let offset = gem.mmap_offset(u32_at(&wire, 8))?;
                put64(&mut wire, 16, offset);
                user.write(address, &wire)
            }
            crate::intel_gpu_uapi::GEM_CLOSE => {
                let wire = read(user, address, 8)?;
                zero(&wire[4..8])?;
                gem.close(u32_at(&wire, 0))
            }
            abi::VM_CREATE => {
                let mut wire = read(user, address, 32)?;
                zero(&wire[..8])?;
                zero(&wire[16..32])?;
                let flags = u32_at(&wire, 8);
                if flags & !7 != 0 || flags & 4 != 0 && flags & 2 == 0 {
                    return Err(FsError::InvalidData);
                }
                if self.names.lock().vms.len() >= 64 {
                    return Err(FsError::OutOfMemory);
                }
                // xe_svm_init: a fault-mode VM mirrors its creator's address
                // space (current->mm) once GPUSVM is admitted.
                let fault = flags & 4 != 0;
                // The creator's address space is grabbed for the GPU fault
                // service (gpusvm->mm).
                let mirror = (fault && crate::intel_gpu_xe_vm::svm::admitted(info))
                    .then(|| {
                        user.address_space_identity().map(|space| {
                            crate::intel_gpu_xe_vm::svm::Mirror {
                                space,
                                remote: user.remote_mm(),
                                discrete: info.platform.is_discrete(),
                            }
                        })
                    })
                    .flatten();
                let vm = Vm::with_svm(
                    flags & 1 != 0 || info.platform == crate::intel_gpu_gt::GtPlatform::Battlemage,
                    flags & 2 != 0,
                    fault,
                    mirror,
                )?;
                // xe_vm_create: every userspace VM of a has_asid device takes
                // an ASID (-EBUSY once all are taken).
                if let Some(usm) = crate::intel_gpu_xe_usm::for_device(info) {
                    crate::intel_gpu_xe_vm::Vm::assign_asid(&vm, &usm)?;
                }
                let id = Names::take_id(&mut self.names.lock().next_vm)?;
                put32(&mut wire, 12, id);
                let created = user.write(address, &wire).and_then(|()| {
                    let mut names = self.names.lock();
                    // Others may have been made during the copy.
                    if names.vms.len() >= 64 {
                        return Err(FsError::OutOfMemory);
                    }
                    names.vms.insert(id, vm);
                    Ok(())
                });
                if created.is_err() {
                    Names::return_id(&mut self.names.lock().next_vm, id);
                }
                created
            }
            abi::VM_DESTROY => {
                let wire = read(user, address, 24)?;
                zero(&wire[4..24])?;
                let mut names = self.names.lock();
                let id = u32_at(&wire, 0);
                let vm = names.vms.get(&id).ok_or(FsError::NotFound)?;
                if names
                    .queues
                    .values()
                    .any(|q| narf_lib::tcb_arena::TcbArc::ptr_eq(&q.vm, vm))
                {
                    return Err(FsError::Busy);
                }
                let vm = names.vms.remove(&id).expect("retained VM");
                vm.dead.store(true, Ordering::Release);
                vm.release_asid();
                Ok(())
            }
            abi::EXEC_QUEUE_CREATE => self.create_queue(info, address, user),
            abi::EXEC_QUEUE_DESTROY => {
                let wire = read(user, address, 24)?;
                zero(&wire[4..24])?;
                let queue = self
                    .names
                    .lock()
                    .queues
                    .remove(&u32_at(&wire, 0))
                    .ok_or(FsError::NotFound)?;
                queue.dead.store(true, Ordering::Release);
                queue.context.request_ban();
                Ok(())
            }
            abi::EXEC_QUEUE_GET_PROPERTY => {
                let wire = read(user, address, 40)?;
                zero(&wire[..8])?;
                zero(&wire[24..40])?;
                if u32_at(&wire, 12) != 0 {
                    return Err(FsError::InvalidData);
                }
                let queue = self.queue(u32_at(&wire, 8))?;
                user.write(
                    address.checked_add(16).ok_or(FsError::BadAddress)?,
                    &u64::from(queue.context.banned()).to_le_bytes(),
                )
            }
            abi::VM_BIND | abi::EXEC | abi::WAIT_USER_FENCE | abi::MADVISE => {
                Err(FsError::WouldBlock)
            }
            abi::OBSERVATION => Err(FsError::NotImplemented),
            _ => Err(FsError::InvalidData),
        }
    }
    /// EXEC_QUEUE_CREATE without waiting: a PXP queue gets one step of
    /// xe_pxp_exec_queue_add, and a session start still running is EBUSY
    /// ("try again later"). Native Xe files reach `create_queue_user`.
    fn create_queue(
        &self,
        info: &DeviceInfo,
        address: u64,
        user: &dyn IoctlContext,
    ) -> Result<(), FsError> {
        let prepared = self.prepare_queue(info, address, user)?;
        let membership = match &prepared.pxp {
            Some(pxp) => {
                let mut add =
                    crate::intel_gpu_gt::media::pxp::QueueAdd::new(&prepared.context, Box::new(()));
                match pxp.add_step(&mut add, narf_time::monotonic_ns()) {
                    core::task::Poll::Ready(Ok(())) => Some(PxpMembership {
                        pxp: pxp.clone(),
                        context: prepared.context.clone(),
                    }),
                    core::task::Poll::Ready(Err(error)) => return Err(error.fs()),
                    core::task::Poll::Pending => return Err(FsError::Busy),
                }
            }
            None => None,
        };
        self.publish_queue(info, address, user, prepared, membership)
    }

    /// EXEC_QUEUE_CREATE, waiting as xe_pxp_exec_queue_add does for a PXP
    /// queue: under a runtime-PM reference the default session is started
    /// if needed (pxp_start) and the queue joins the PXP list, which keeps
    /// the reference until the queue goes.
    async fn create_queue_user(
        &self,
        info: &DeviceInfo,
        address: u64,
        user: &dyn IoctlContext,
    ) -> Result<(), FsError> {
        let prepared = self.prepare_queue(info, address, user)?;
        let membership = match &prepared.pxp {
            Some(pxp) => {
                let backend = info.backend.as_ref().ok_or(FsError::NoDevice)?;
                let wakeref = backend.pxp_wakeref().await?;
                let mut add =
                    crate::intel_gpu_gt::media::pxp::QueueAdd::new(&prepared.context, wakeref);
                loop {
                    match pxp.add_step(&mut add, narf_time::monotonic_ns()) {
                        core::task::Poll::Ready(Ok(())) => break,
                        core::task::Poll::Ready(Err(error)) => return Err(error.fs()),
                        core::task::Poll::Pending => {
                            narf_time::SleepUntil::new(
                                narf_time::Deadline::after_us(1000).as_instant(),
                            )
                            .await
                        }
                    }
                }
                Some(PxpMembership {
                    pxp: pxp.clone(),
                    context: prepared.context.clone(),
                })
            }
            None => None,
        };
        self.publish_queue(info, address, user, prepared, membership)
    }

    fn prepare_queue(
        &self,
        info: &DeviceInfo,
        address: u64,
        user: &dyn IoctlContext,
    ) -> Result<PreparedQueue, FsError> {
        if !info.submission_ready() {
            return Err(FsError::NoDevice);
        }
        let wire = read(user, address, 48)?;
        let flags = u32_at(&wire, 16);
        if flags & !abi::EXEC_QUEUE_LOW_LATENCY_HINT != 0 {
            return Err(FsError::InvalidData);
        }
        let low_latency = flags & abi::EXEC_QUEUE_LOW_LATENCY_HINT != 0;
        if low_latency && !low_latency_supported(info) {
            return Err(FsError::Unsupported);
        }
        zero(&wire[32..48])?;
        let width = u16::from_le_bytes(wire[8..10].try_into().unwrap());
        let count = u16::from_le_bytes(wire[10..12].try_into().unwrap());
        // xe_exec_queue.c bounds the copied placement matrix to nine entries.
        // At most four same-class lanes and nine copied matrix entries.
        if !(1..=4).contains(&width) || count == 0 || u32::from(width) * u32::from(count) > 9 {
            return Err(FsError::InvalidData);
        }
        let instances = read(
            user,
            u64_at(&wire, 24),
            usize::from(width) * usize::from(count) * 8,
        )?;
        let instance = &instances[..8];
        zero(&instance[6..8])?; // MBZ pad; the logical instance may be COPY1.
        let class = u16::from_le_bytes(instance[..2].try_into().unwrap());
        let logical = u16::from_le_bytes(instance[2..4].try_into().unwrap());
        let gt_id = u16::from_le_bytes(instance[4..6].try_into().unwrap());
        // Only a GT's published (fused-in) engines are addressable: GT0's,
        // and GT1's VCS/VECS once the standalone media GT is published.
        let present = info
            .backend
            .as_ref()
            .and_then(|b| b.status())
            .map_or_else(Default::default, |status| status.engines);
        let media = info.backend.as_ref().and_then(|b| b.media_gt());
        let gt_engines = |gt: u16| match gt {
            0 => Some(present),
            1 => media.map(|media| media.engines),
            _ => None,
        };
        // xe_exec_queue_create_ioctl: xe_device_get_gt(eci[0].gt_id) refuses
        // an unknown GT before any class, VM or placement handling.
        let gt_present = gt_engines(gt_id).ok_or(FsError::InvalidData)?;
        if class == 5 && (logical != 0 || count != 1 || width != 1) {
            return Err(FsError::InvalidData);
        }
        // Linux's VM_BIND hint reaches a real GuC bind engine. This ABI's
        // bind queues perform software page-table transactions, so there is
        // no hardware context on which to publish the requested policy.
        if class == 5 && low_latency {
            return Err(FsError::Unsupported);
        }
        let mut placements = crate::intel_gpu_engine::EngineSet::default();
        if class != 5 {
            let mut engines = alloc::vec::Vec::new();
            for instance in instances.chunks_exact(8) {
                zero(&instance[6..8])?;
                let candidate = u16::from_le_bytes(instance[..2].try_into().unwrap());
                let logical = u16::from_le_bytes(instance[2..4].try_into().unwrap());
                let candidate_gt = u16::from_le_bytes(instance[4..6].try_into().unwrap());
                // calc_validate_logical_mask: xe_hw_engine_lookup on the
                // entry's own GT, then the same-GT and same-class checks.
                let engine = gt_engines(candidate_gt)
                    .and_then(|set| set.from_class_instance(candidate, logical))
                    .ok_or(FsError::InvalidData)?;
                if candidate_gt != gt_id || candidate != class {
                    return Err(FsError::InvalidData);
                }
                engines.push(engine);
            }
            placements = crate::intel_gpu_engine::EngineSet::of(&engines);
        }
        // calc_validate_logical_mask's parallel checks, like the VM lookup
        // below, precede xe_exec_queue_create and so the extension chain.
        let lanes = if width > 1 {
            if !matches!(class, 1..=4) {
                return Err(FsError::InvalidData);
            }
            let mut lanes =
                alloc::vec![crate::intel_gpu_engine::EngineSet::default();usize::from(width)];
            let mut rows = BTreeSet::new();
            for row in instances.chunks_exact(usize::from(width) * 8) {
                let first = u16::from_le_bytes(row[2..4].try_into().unwrap());
                if !rows.insert(first) {
                    return Err(FsError::InvalidData);
                }
                for (index, instance) in row.chunks_exact(8).enumerate() {
                    let next = u16::from_le_bytes(instance[2..4].try_into().unwrap());
                    if first.checked_add(index as u16) != Some(next) {
                        return Err(FsError::InvalidData);
                    }
                    let engine = gt_present
                        .from_class_instance(class, next)
                        .ok_or(FsError::InvalidData)?;
                    lanes[index] = crate::intel_gpu_engine::EngineSet::from_bits(
                        lanes[index].bits()
                            | crate::intel_gpu_engine::EngineSet::of(&[engine]).bits(),
                    );
                }
            }
            Some(lanes)
        } else {
            None
        };
        // xe_exec_queue_create_ioctl: an unknown VM, or a closed or banned
        // one, is -ENOENT before xe_exec_queue_create(_bind) runs the
        // extensions. Publication repeats the lookup under the name lock.
        let vm = self.vm(u32_at(&wire, 12))?;
        vm.check()?;
        let pxp = pxp_of(info);
        let QueueProperties {
            priority,
            timeslice,
            replay,
            pxp: protected,
        } = exec_queue_extensions(
            user,
            u64_at(&wire, 0),
            class,
            info.platform.is_xe2(),
            pxp.is_some(),
        )?;
        // __xe_exec_queue_init's XE_LRC_CREATE_RUNALONE for a PXP RCS/CCS
        // queue. NARF builds RUN_ALONE into width-one LRCs only; a parallel
        // compute PXP queue (impossible with MTL's single CCS) is refused.
        let run_alone = protected && matches!(class, 0 | 4);
        if run_alone && lanes.is_some() {
            return Err(FsError::Unsupported);
        }
        let context = match lanes {
            Some(lanes) => UserContext::for_parallel(lanes)?,
            None if class == 5 => UserContext::new(),
            None => UserContext::for_placements(placements)?,
        };
        if run_alone {
            context.configure_run_alone()?;
        }
        if let Some(replay) = &replay {
            context.init_hang_replay(replay)?;
        }
        context.configure_schedule(priority, timeslice)?;
        if vm.lr {
            context.configure_lr()?;
        }
        if low_latency {
            context.configure_low_latency()?;
        }
        Ok(PreparedQueue {
            wire,
            context,
            class,
            priority,
            low_latency,
            pxp: pxp.filter(|_| protected),
        })
    }

    /// The queue's publication, as xe_exec_queue_create_ioctl ends after
    /// xe_exec_queue_create: a failure here drops `membership`, which takes
    /// the queue off the PXP list again.
    fn publish_queue(
        &self,
        info: &DeviceInfo,
        address: u64,
        user: &dyn IoctlContext,
        prepared: PreparedQueue,
        membership: Option<PxpMembership>,
    ) -> Result<(), FsError> {
        let PreparedQueue {
            mut wire,
            context,
            class,
            priority,
            low_latency,
            ..
        } = prepared;
        let vm_id = u32_at(&wire, 12);
        let vm = self.vm(vm_id)?;
        vm.check()?;
        if self.names.lock().queues.len() >= 64 {
            return Err(FsError::OutOfMemory);
        }
        let queue = narf_lib::tcb_arena::TcbArc::new(Queue {
            vm,
            context,
            bind: class == 5,
            dead: AtomicBool::new(false),
            pxp: membership,
        });
        // Revalidate the current creator after all extension copies and VM
        // preparation, immediately before publishing a name. Like Linux,
        // the resulting immutable queue retains its configured priority;
        // EXEC does not reauthorize or silently demote a live queue.
        if priority == 1 && max_queue_priority() < 2 {
            return Err(FsError::OperationNotPermitted);
        }
        if low_latency && !low_latency_supported(info) {
            return Err(FsError::NoDevice);
        }
        let id = Names::take_id(&mut self.names.lock().next_queue)?;
        put32(&mut wire, 20, id);
        // The copy can fault and wait, so it holds no lock; the VM and the
        // room are asked for again after it.
        let created = user.write(address, &wire).and_then(|()| {
            let mut names = self.names.lock();
            if names
                .vms
                .get(&vm_id)
                .is_none_or(|vm| !narf_lib::tcb_arena::TcbArc::ptr_eq(vm, &queue.vm))
            {
                return Err(FsError::NotFound);
            }
            if names.queues.len() >= 64 {
                return Err(FsError::OutOfMemory);
            }
            names.queues.insert(id, queue);
            Ok(())
        });
        if created.is_err() {
            Names::return_id(&mut self.names.lock().next_queue, id);
        }
        created
    }

    pub async fn dispatch_user(
        &self,
        info: &DeviceInfo,
        cmd: u32,
        address: u64,
        user: &dyn IoctlContext,
        gem: &GemState,
        syncobjs: &narf_lib::tcb_arena::TcbArc<narf_lib::sync::SharedRegistryLock<SyncObjTable>>,
    ) -> Option<Result<u64, FsError>> {
        match cmd {
            abi::GEM_CREATE if info.platform.is_discrete() && info.vram.is_some() => {
                Some(self.create_vram(info, address, user, gem).await.map(|_| 0))
            }
            abi::GEM_CREATE => Some(
                self.create_system(info, address, user, gem)
                    .await
                    .map(|_| 0),
            ),
            abi::DEVICE_QUERY => Some(
                crate::intel_gpu_xe_query::query_user(info, address, user)
                    .await
                    .map(|_| 0),
            ),
            abi::VM_BIND => Some(
                self.bind(info, address, user, gem, syncobjs)
                    .await
                    .map(|_| 0),
            ),
            abi::EXEC => Some(self.exec(info, address, user, syncobjs).await.map(|_| 0)),
            abi::EXEC_QUEUE_CREATE => {
                Some(self.create_queue_user(info, address, user).await.map(|_| 0))
            }
            abi::WAIT_USER_FENCE => Some(self.wait_user(address, user).await.map(|_| 0)),
            abi::OBSERVATION => Some(self.observation(info, address, user, syncobjs).await),
            abi::MADVISE => Some(self.madvise(info, address, user).await.map(|_| 0)),
            _ => self.dispatch(info, cmd, address, user, gem),
        }
    }

    /// xe_observation_ioctl: the copied-in param's extensions, then type and
    /// op routing. OA streams may name this file's exec queues.
    async fn observation(
        &self,
        info: &DeviceInfo,
        address: u64,
        user: &dyn IoctlContext,
        syncobjs: &narf_lib::tcb_arena::TcbArc<narf_lib::sync::SharedRegistryLock<SyncObjTable>>,
    ) -> Result<u64, FsError> {
        let wire = read(user, address, 32)?;
        if u64_at(&wire, 0) != 0 {
            return Err(FsError::InvalidData);
        }
        let op = u64_at(&wire, 16);
        match u64_at(&wire, 8) {
            0 => {
                let queues = |id: u32| {
                    self.names.lock().queues.get(&id).map(|queue| {
                        let context = &queue.context;
                        // The binding retains the queue (liveness probe) and
                        // its GuC context, so OA enable time can fail cleanly
                        // when the queue is gone.
                        let probe = queue.clone();
                        (
                            context.engine().xe_class(),
                            context.parallel().map_or(1, <[_]>::len),
                            crate::intel_gpu_oa::QueueBinding::new(
                                id,
                                context.clone(),
                                Arc::new(move || probe.check().is_ok()),
                            ),
                        )
                    })
                };
                crate::intel_gpu_oa::observation(
                    info.backend.clone(),
                    op,
                    u64_at(&wire, 24),
                    user,
                    &queues,
                    Some(syncobjs.clone()),
                )
                .await
            }
            1 if op != 0 => Err(FsError::InvalidData),
            1 => match info.backend.clone() {
                Some(backend) => crate::intel_gpu_eu_stall::open(backend, address, user).await,
                None => Err(FsError::NoDevice),
            },
            _ => Err(FsError::InvalidData),
        }
    }

    /// `xe_gem_create_ioctl`'s checks, up to the object of system memory.
    fn create_request(
        &self,
        info: &DeviceInfo,
        address: u64,
        user: &dyn IoctlContext,
    ) -> Result<CreateRequest, FsError> {
        let wire = read(user, address, 56)?;
        zero(&wire[34..56])?;
        let size = u64_at(&wire, 8);
        let placement = u32_at(&wire, 16);
        let flags = u32_at(&wire, 20);
        // Region bit 0 is system memory, bit 1 the published VRAM.
        let regions = if info.vram.is_some() { 3 } else { 1 };
        // SCANOUT (2) is admitted where a WC system object satisfies
        // it: the iGPU. Arc display is not supported. An integrated
        // Xe2/Xe3 function has no scanout (or FlatCCS) representation
        // on its headless profile; the Lunar Lake display-20, Panther
        // Lake display-30 and Nova Lake-S owned display-35 routes'
        // display-preserving profiles take XE_BO_FLAG_SCANOUT
        // (xe_bo.c::xe_gem_create_ioctl) as a WC system object.
        let supported_flags = match info.platform {
            _ if info.platform.is_headless_integrated() => {
                if (info.platform.is_lnl()
                    || info.platform.is_ptl()
                    || info.platform == crate::intel_gpu_gt::GtPlatform::NovaLakeS)
                    && info
                        .backend
                        .as_ref()
                        .is_some_and(|backend| backend.display_preserving())
                {
                    2
                } else {
                    0
                }
            }
            crate::intel_gpu_gt::GtPlatform::Battlemage => {
                8 | if info.vram.is_some() { 4 } else { 0 }
            }
            crate::intel_gpu_gt::GtPlatform::Integrated(_)
            | crate::intel_gpu_gt::GtPlatform::Gen12(_)
            | crate::intel_gpu_gt::GtPlatform::Gen11(_) => 2,
            // Gen9 admits no SCANOUT flag: its display is
            // gated in Lane 1 (no KMS owner until Lane 5),
            // so no WC system object may satisfy it.
            crate::intel_gpu_gt::GtPlatform::Gen9(_) => 0,
            crate::intel_gpu_gt::GtPlatform::ArcticSoundM
            | crate::intel_gpu_gt::GtPlatform::Alchemist => {
                if info.vram.is_some() {
                    4
                } else {
                    0
                }
            }
            crate::intel_gpu_gt::GtPlatform::WildcatLake => 0,
            crate::intel_gpu_gt::GtPlatform::NovaLakeS => 0,
        };
        // xe_gem_create_ioctl's EINVAL classes, then refused features.
        // NO_COMPRESSION (8) is a known flag everywhere, honoured on
        // graphics 20+ (its object takes no compressed PAT) and
        // EOPNOTSUPP below.
        if size == 0
            || size % 4096 != 0
            || placement == 0
            || placement & !regions != 0
            || flags & !(supported_flags | 8) != 0
            || (flags & 4 != 0 && placement & 2 == 0)
        {
            return Err(FsError::InvalidData);
        }
        if flags & 8 != 0 && !info.platform.is_xe2() {
            return Err(FsError::Unsupported);
        }
        let caching = u16::from_le_bytes(wire[32..34].try_into().unwrap());
        // VRAM needs WC, and scanout is never coherent with WB.
        if caching == 0
            || caching > 2
            || (placement & 2 != 0 && caching != 2)
            || (flags & 2 != 0 && caching == 1)
        {
            return Err(FsError::InvalidData);
        }
        // xe_ttm_tt_create: dGPU system memory is always WB (PCIe
        // snoops); an iGPU WC object's pages are write-combining.
        let wc = caching == 2 && !info.platform.is_discrete();
        // Read the extension chain before any lock; its verdict
        // applies once the object exists, as xe_gem_create_ioctl
        // runs gem_create_user_extensions after xe_bo_create_user.
        let (extensions, key) =
            match gem_create_extensions(user, u64_at(&wire, 0), pxp_of(info).as_deref()) {
                Ok(key) => (Ok(()), key),
                Err(error) => (Err(error), 0),
            };
        // `xe_vm_lookup`'s reference, without a lock over what may
        // sleep: one that VM_DESTROY takes away from here on leaves
        // an object that no VM can bind.
        let vm = if u32_at(&wire, 24) != 0 {
            Some(self.vm(u32_at(&wire, 24))?)
        } else {
            None
        };
        if let Some(vm) = &vm {
            vm.check()?;
        }
        // Local memory is cleared by the GPU, which only the asynchronous call
        // waits for ([`Self::create_vram`]).
        if placement & 2 != 0 {
            return Err(FsError::Unsupported);
        }
        Ok(CreateRequest {
            wire,
            size,
            kind: if wc {
                PageKind::WriteCombined
            } else {
                PageKind::WriteBack
            },
            extensions,
            key,
            owner: vm.as_ref().map(|vm| vm.identity),
            scanout: flags & 2 != 0,
            no_compression: flags & 8 != 0,
            wc_caching: caching == 2 && info.platform.is_discrete(),
        })
    }

    /// GEM_CREATE in system memory. The pages come first, with no lock held, and
    /// may have to wait for reclaim.
    async fn create_system(
        &self,
        info: &DeviceInfo,
        address: u64,
        user: &dyn IoctlContext,
        gem: &GemState,
    ) -> Result<(), FsError> {
        let request = self.create_request(info, address, user)?;
        let pages = SystemPages::gather(request.size, request.kind).await?;
        request.publish(gem, pages, address, user)
    }

    async fn create_vram(
        &self,
        info: &DeviceInfo,
        address: u64,
        user: &dyn IoctlContext,
        gem: &GemState,
    ) -> Result<(), FsError> {
        let mut wire = read(user, address, 56)?;
        zero(&wire[34..56])?;
        let size = u64_at(&wire, 8);
        let placement = u32_at(&wire, 16);
        let flags = u32_at(&wire, 20);
        let caching = u16::from_le_bytes(wire[32..34].try_into().unwrap());
        let supported_flags = if info.platform == crate::intel_gpu_gt::GtPlatform::Battlemage {
            4 | 8
        } else {
            4
        };
        let pool = info.vram.as_ref().ok_or(FsError::NoDevice)?;
        if size == 0 || size & 4095 != 0 || placement == 0 || placement & !3 != 0
            || flags & !supported_flags != 0 || (flags & 4 != 0 && placement & 2 == 0)
            || caching == 0 || caching > 2 || (placement & 2 != 0 && caching != 2)
            // xe_bo_create_locked_range: user objects with NEED64K VRAM
            // cannot be rounded behind the user's declared object extent.
            || (placement & 2 != 0 && size & (pool.page_size() - 1) != 0)
        {
            return Err(FsError::InvalidData);
        }
        // gem_create_user_extensions' verdict, applied once the object
        // exists (xe_gem_create_ioctl), never before a VM or allocation
        // refusal.
        let (extensions, key) =
            match gem_create_extensions(user, u64_at(&wire, 0), pxp_of(info).as_deref()) {
                Ok(key) => (Ok(()), key),
                Err(error) => (Err(error), 0),
            };
        let vm_id = u32_at(&wire, 24);
        let vm = if vm_id == 0 {
            None
        } else {
            Some(self.vm(vm_id)?)
        };
        if let Some(vm) = &vm {
            vm.check()?;
        }
        let owner = vm.as_ref().map(|vm| vm.identity);
        // bo->cpu_caching and XE_BO_FLAG_NO_COMPRESSION, for bind admission,
        // and the interface, for mmap and export.
        let mark = |object: &crate::intel_gpu_gem::GemObject| {
            object.mark_xe();
            if key != 0 {
                object.set_pxp_key(key);
            }
            if caching == 2 {
                object.mark_wc_caching();
            }
            if flags & 8 != 0 {
                object.mark_no_compression();
            }
        };
        let mark_handle = |handle| {
            if let Ok(object) = gem.object(handle) {
                mark(&object);
            }
        };
        if placement & 2 == 0 {
            let pages = SystemPages::gather(size, PageKind::WriteBack).await?;
            let handle = gem.create_from(pages, owner, None, |handle, _| {
                extensions?;
                put32(&mut wire, 28, handle);
                user.write(address, &wire)
            })?;
            mark_handle(handle);
            return Ok(());
        }
        let visible = flags & 4 != 0 || !pool.smallbar_enabled();
        let pending = match gem.prepare_vram_class(size, owner, pool, visible) {
            Ok(pending) => pending,
            Err(FsError::OutOfMemory) => {
                if let Some(backend) = info.backend.as_ref() {
                    if let Some(status) = backend
                        .status()
                        .filter(|s| s.platform == info.platform && s.epoch != 0)
                    {
                        let _ = evict_vram_for(
                            backend.as_ref(),
                            pool,
                            visible,
                            size,
                            status.epoch,
                            false,
                        )
                        .await;
                    }
                }
                match gem.prepare_vram_class(size, owner, pool, visible) {
                    Ok(pending) => pending,
                    Err(FsError::OutOfMemory) if placement & 1 != 0 => {
                        if let Some(vm) = &vm {
                            vm.check()?;
                        }
                        let pages = SystemPages::gather(size, PageKind::WriteBack).await?;
                        let handle = gem.create_from(pages, owner, None, |handle, _| {
                            extensions?;
                            put32(&mut wire, 28, handle);
                            user.write(address, &wire)
                        })?;
                        mark_handle(handle);
                        return Ok(());
                    }
                    Err(error) => return Err(error),
                }
            }
            Err(error) => return Err(error),
        };
        // The VRAM object exists: a refused extension drops it unpublished,
        // before any clear is submitted.
        extensions?;
        mark(&pending.object());
        // No system region: xe_bo_can_migrate(bo, XE_PL_TT) is false, which
        // decides a non-P2P dma-buf attachment (crate::intel_gpu_prime).
        if placement & 1 == 0 {
            pending.object().mark_vram_only();
        }
        let backend = info.backend.as_ref().ok_or(FsError::NoDevice)?;
        let epoch = backend
            .status()
            .filter(|s| s.platform == info.platform && s.epoch != 0)
            .ok_or(FsError::NoDevice)?
            .epoch;
        let fence = backend.clear_vram(pending.object(), epoch).await?;
        fence
            .wait()
            .await
            .map_err(|_| crate::intel_gpu_user::io_error())?;
        if backend
            .status()
            .is_none_or(|s| s.platform != info.platform || s.epoch != epoch)
        {
            return Err(FsError::NoDevice);
        }
        if pool.smallbar_enabled() {
            let object = pending.object();
            let mut publication = gem.reserve_smallbar_publication(pending, &fence)?;
            // Faultable/reentrant output holds no GT/namespace/GEM guard.
            // The reserved ID is still absent from every public lookup.
            put32(&mut wire, 28, publication.handle);
            user.write(address, &wire)?;
            return backend
                .publish_vram(
                    epoch,
                    pool.clone(),
                    object,
                    fence,
                    Box::new(move |current| {
                        current()?;
                        let names = self.names.lock();
                        if let Some(vm) = &vm {
                            if names
                                .vms
                                .get(&vm_id)
                                .is_none_or(|live| !narf_lib::tcb_arena::TcbArc::ptr_eq(live, vm))
                            {
                                return Err(FsError::NotFound);
                            }
                            vm.check()?;
                        }
                        publication.commit()?;
                        drop(names);
                        Ok(())
                    }),
                )
                .await;
        }
        // Nothing user-visible names this object before successful hardware
        // retirement. A VM destroyed during the wait refuses it.
        if let Some(vm) = &vm {
            vm.check()?;
        }
        gem.publish_vram(pending, &fence, |handle, _| {
            put32(&mut wire, 28, handle);
            user.write(address, &wire)
        })?;
        Ok(())
    }
    async fn bind(
        &self,
        info: &DeviceInfo,
        address: u64,
        user: &dyn IoctlContext,
        gem: &GemState,
        table: &narf_lib::sync::SharedRegistryLock<SyncObjTable>,
    ) -> Result<(), FsError> {
        let wire = read(user, address, 136)?;
        zero(&wire[..8])?;
        zero(&wire[16..20])?;
        zero(&wire[104..108])?;
        zero(&wire[120..136])?;
        let vm = self.vm(u32_at(&wire, 8))?;
        let queue = if u32_at(&wire, 12) != 0 {
            let queue = self.queue(u32_at(&wire, 12))?;
            if !queue.bind || !narf_lib::tcb_arena::TcbArc::ptr_eq(&queue.vm, &vm) {
                return Err(FsError::InvalidData);
            }
            Some(queue)
        } else {
            None
        };
        // xe_vm_bind_ioctl imposes no num_binds cap: the bind array is
        // allocation-bound (read() fails ENOMEM) and each op is checked
        // against the VA space below.
        let count = u32_at(&wire, 20) as usize;
        let vector = if count == 0 {
            alloc::vec::Vec::new()
        } else if count == 1 {
            wire[24..104].to_vec()
        } else {
            read(user, u64_at(&wire, 24), count * 80)?
        };
        let mut binds = alloc::vec::Vec::new();
        binds
            .try_reserve_exact(count)
            .map_err(|_| FsError::OutOfMemory)?;
        let pxp = pxp_of(info);
        for op in vector.chunks_exact(80) {
            let bind = Bind::read(op, &vm, gem, info.platform)?;
            // xe_vm_bind_ioctl_validate_bo: with DRM_XE_VM_BIND_FLAG_CHECK_PXP
            // a protected object maps only while its key is current (any
            // xe_pxp_bo_key_check refusal, ENODEV included, is -ENOEXEC).
            // UNMAP and UNMAP_ALL are never checked.
            if u32_at(op, 44) & BIND_CHECK_PXP != 0 && u32_at(op, 40) == 0 {
                if let Some(object) = bind.mapping.as_ref().and_then(|m| m.object.as_ref()) {
                    let key = object.pxp_key();
                    if key != 0 {
                        pxp.as_ref()
                            .ok_or(FsError::InvalidData)?
                            .key_check(key)
                            .map_err(key_refused)?;
                    }
                }
            }
            binds.push(bind);
        }
        for bind in &mut binds {
            bind.pin(&vm, user)?;
        }
        let sync = Sync::read(user, u64_at(&wire, 112), u32_at(&wire, 108), table)?;
        if vm.lr && sync.has_fence_outputs() {
            return Err(FsError::InvalidData);
        }
        // Integrated Xe2/Xe3 flat CCS: zero an object's compression metadata
        // before its first compressed mapping. Linux clears it for every
        // buffer it populates; doing it on first compressed use spares
        // buffers never bound compressed.
        if info.platform.is_headless_integrated() {
            for object in binds
                .iter()
                .filter_map(|bind| bind.compressed_object(info.platform))
            {
                ensure_system_ccs(info, object).await?;
            }
        }
        // A foreign dma-buf import is validated (its attachment mapped and
        // pinned) before its first PTE, as xe_bo_validate maps an sg BO.
        for object in binds
            .iter()
            .filter_map(|bind| bind.mapping.as_ref()?.object.as_ref())
            .filter(|object| object.is_imported())
        {
            crate::intel_gpu_prime::ensure_mapped(object).await?;
        }
        let _order = match &queue {
            Some(queue) => Some(queue.context.serial.lock().await),
            None => None,
        };
        sync.wait().await;
        let mut state = vm.state.lock().await;
        vm.check()?;
        if let Some(queue) = &queue {
            queue.check()?;
        }
        // xe_svm_garbage_collector: CPU unmaps are processed first, so a
        // range they removed cannot make the VMA change below -EBUSY.
        vm.svm_collect_garbage(&state);
        let prepared = state.prepare_all(&binds, &vm.svm_vmas(&state), &|start, end| {
            vm.svm_has_mapping(start, end)
        })?;
        // With GPUSVM published (`narf.intel.svm=1` on a USM device) a
        // fault-mode VM's bind does not wait for its jobs, as Linux zaps
        // and refaults instead of waiting there: a running job keeps the
        // private tables and pages it was built with (the snapshot USERPTR
        // relies on), and its GPU page faults need this VM state, which a
        // bind waiting for that job would hold forever. Without the fault
        // service nothing needs that state, and the bind waits as before.
        if !(vm.fault && crate::intel_gpu_xe_vm::svm::admitted(info)) {
            state.retire().await?;
        }
        vm.check()?;
        if let Some(queue) = &queue {
            queue.check()?;
        }
        vm.publish(&mut state, prepared);
        // Adopt the new MAP_USERPTR bindings and forget the replaced ones
        // under the same VM lock, so exec always checks what it maps.
        let fresh = binds
            .iter_mut()
            .filter_map(|bind| bind.mirror.take())
            .collect();
        vm.adopt_userptrs(&state.mappings, fresh);
        if binds.iter().any(|b| b.op == 4) {
            vm.revalidate_userptrs(&mut state, user)?;
            // prefetch_ranges: PREFETCH over mirror VMAs faults their CPU
            // pages in (system memory: there is no pagemap).
            for bind in binds.iter().filter(|b| b.op == 4) {
                vm.svm_prefetch(&state, bind, user).await?;
            }
            if let (Some(pool), Some(backend)) = (info.vram.as_ref(), info.backend.as_ref()) {
                if let Some(epoch) = backend
                    .status()
                    .filter(|s| s.platform == info.platform && s.epoch != 0)
                    .map(|s| s.epoch)
                {
                    for bind in binds.iter().filter(|b| b.op == 4) {
                        if bind.prefetch_region == 1 {
                            ensure_vram_residency(
                                backend.as_ref(),
                                pool,
                                &state.mappings,
                                epoch,
                                Some((bind.address, bind.length)),
                            )
                            .await;
                        } else {
                            let end = bind.address + bind.length;
                            for obj in state
                                .mappings
                                .iter()
                                .filter(|m| m.va < end && bind.address < m.va + m.length)
                                .filter_map(|m| m.object.as_ref())
                                .filter(|obj| obj.is_vram() && obj.is_evictable(false))
                            {
                                let _ = crate::intel_gpu_gem::GemObject::evict_to_system(
                                    obj,
                                    backend.as_ref(),
                                    epoch,
                                    false,
                                )
                                .await;
                            }
                        }
                    }
                }
            }
        }
        // No await or fallible preparation after this user-fence report.
        // Concurrent exec must take the VM mutex before observing the mappings.
        if let Some((address, value)) = sync.user_fence {
            user.write_u64_release(address, value)?;
        }
        sync.publish(so::stub());
        Ok(())
    }
    async fn exec(
        &self,
        info: &DeviceInfo,
        address: u64,
        user: &dyn IoctlContext,
        table: &narf_lib::sync::SharedRegistryLock<SyncObjTable>,
    ) -> Result<(), FsError> {
        let wire = read(user, address, 56)?;
        zero(&wire[..8])?;
        zero(&wire[34..56])?;
        let count = u16::from_le_bytes(wire[32..34].try_into().unwrap());
        // xe_exec_ioctl order: queue lookup, VM queue, batch count against
        // the queue width, then reset status before any sync is parsed.
        let queue = self.queue(u32_at(&wire, 8))?;
        let parallel = queue.context.parallel();
        let width = parallel.map_or(1, <[_]>::len);
        if queue.bind || (count != 0 && usize::from(count) != width) {
            return Err(FsError::InvalidData);
        }
        // A hung or reset queue is banned: -ECANCELED (reset_status).
        let canceled = |error| {
            if queue.context.banned() {
                FsError::Canceled
            } else {
                error
            }
        };
        if queue.context.banned() {
            return Err(FsError::Canceled);
        }
        let sync = Sync::read(user, u64_at(&wire, 16), u32_at(&wire, 12), table)?;
        if queue.vm.lr && sync.has_fence_outputs() {
            return Err(FsError::InvalidData);
        }
        // Mesa passes canonical (sign-extended) batch addresses; bindings
        // are recorded by their 48-bit VA (intel_48b_address).
        let addresses = if parallel.is_some() && count != 0 {
            let vector = read(user, u64_at(&wire, 24), width * 8)?;
            Some(
                vector
                    .chunks_exact(8)
                    .map(|word| crate::intel_gpu_exec::decanonicalize(u64_at(word, 0)))
                    .collect::<Result<alloc::vec::Vec<_>, _>>()?,
            )
        } else {
            None
        };
        let batch = (count == 1 && parallel.is_none())
            .then(|| crate::intel_gpu_exec::decanonicalize(u64_at(&wire, 24)))
            .transpose()?;
        let backend = info.backend.as_ref().ok_or(FsError::NoDevice)?;
        let _order = queue.context.serial.lock().await;
        sync.wait().await;
        if let Some(previous) = queue.context.last() {
            previous
                .wait()
                .await
                .map_err(|_| canceled(crate::intel_gpu_user::io_error()))?;
        }
        let mut state = queue.vm.state.lock().await;
        let mut reclaim = crate::intel_gpu_gem::pages::Reclaim::default();
        loop {
            queue.check()?;
            // xe_vm_userptr_pin: re-collect invalidated MAP_USERPTR bindings
            // before this job's private tables are built from the mappings.
            queue.vm.revalidate_userptrs(&mut state, user)?;
            // The SVM ranges still valid, or refaulted here, map beside the
            // VMAs; a range the CPU invalidated is never in a new job's tables
            // with its old pages (xe_svm_invalidate's zap).
            let ranges = queue.vm.svm_job_mappings(&state, user);
            let joined: Vec<VmMapping>;
            let job_mappings: &[VmMapping] = if ranges.is_empty() {
                &state.mappings
            } else {
                joined = [state.mappings.as_slice(), ranges.as_slice()].concat();
                &joined
            };
            // xe_vm_validate_rebind: a foreign import whose exporter moved
            // (xe_dma_buf_move_notify) maps its attachment again, so the
            // tables below are built from the new pages.
            let imports: Vec<narf_lib::tcb_arena::TcbArc<GemObject>> = state
                .mappings
                .iter()
                .filter_map(|m| m.object.as_ref())
                .filter(|object| object.is_imported())
                .cloned()
                .collect();
            for object in &imports {
                crate::intel_gpu_prime::ensure_mapped(object).await?;
            }
            let status = backend
                .status()
                .filter(|s| s.platform == info.platform)
                .ok_or(FsError::NoDevice)?;
            // A queue on the standalone media GT runs in GT1's own epoch;
            // GT0's epoch never admits it (and vice versa).
            let epoch = if crate::intel_gpu_gt::media::profile_eligible(status.platform)
                && queue.context.engine().is_media()
            {
                backend.media_gt().ok_or(FsError::NoDevice)?.epoch
            } else {
                status.epoch
            };
            queue.context.check_epoch(epoch).map_err(canceled)?;
            // xe_exec_ioctl: a PXP queue runs only while every protected
            // object its VM maps carries the current key.
            if let Some(membership) = &queue.pxp {
                validate_protected(&membership.pxp, &state.mappings)?;
            }
            if let Some(pool) = info.vram.as_ref() {
                ensure_restored(backend.as_ref(), &state.mappings, status.epoch).await?;
                ensure_vram_residency(backend.as_ref(), pool, &state.mappings, status.epoch, None)
                    .await;
            }
            let built = ResidentBatch::from_user_vm(
                status.platform,
                job_mappings,
                match &batch {
                    Some(batch) => Some(core::slice::from_ref(batch)),
                    None => addresses.as_deref(),
                },
                parallel.is_some().then_some(width),
                queue.vm.scratch,
                sync.user_fence,
            )
            .await;
            let mut resident = match built {
                // The tables are the kernel's memory, which reclaim can make
                // room for (Linux allocates them with GFP_KERNEL).
                Err(FsError::OutOfMemory) => {
                    reclaim.wait().await?;
                    continue;
                }
                // An import notified of a move while the tables were built
                // has no pages (`from_vm` refuses holes): map it again.
                Err(FsError::WouldBlock) if crate::intel_gpu_prime::imports_stale(&imports) => {
                    continue
                }
                built => built?,
            };
            // xe_lrc_init: the job's LRC carries its VM's ASID, through which
            // the GPU page-fault service finds the job's tables.
            resident.set_fault_vm(queue.vm.asid(), queue.vm.scratch);
            // __xe_vm_userptr_needs_repin at the point of no return: a binding
            // invalidated while the tables were built is re-collected and the
            // tables rebuilt (xe_exec_ioctl's -EAGAIN retry). A move notified
            // to an import meanwhile does the same.
            if queue.vm.userptrs_stale()
                || queue.vm.svm_stale()
                || crate::intel_gpu_prime::imports_stale(&imports)
            {
                continue;
            }
            // Per-batch OA query (issue #1774): refuse to submit while
            // the query sampler's buffer is not resident-writable in
            // this VM, so the MI_REPORT_PERF_COUNT the submit path
            // appends cannot fault the batch on an unmapped or
            // read-only VA. `state` (the VM state lock) is held across
            // this check and the submit below, so the mappings cannot
            // change between them.
            if let Some(sampler) = queue.context.query_sampler() {
                if !crate::intel_gpu_exec::mappings_cover(
                    job_mappings,
                    sampler.address(),
                    u64::from(sampler.size()),
                ) {
                    return Err(FsError::InvalidData);
                }
            }
            match backend
                .submit(queue.context.clone(), UserBatch(resident))
                .await
            {
                Ok(fence) => {
                    state.active.retain(|fence| fence.result().is_none());
                    state.active.push(fence.clone());
                    sync.publish(so::from_drm_leaves(alloc::vec![
                        crate::intel_gpu_fence::CompletionFence::as_drm_fence(&fence),
                    ]));
                    return Ok(());
                }
                Err(FsError::OutOfMemory) => reclaim.wait().await?,
                Err(FsError::WouldBlock) => {
                    narf_time::SleepUntil::new(narf_time::Deadline::after_us(100).as_instant())
                        .await
                }
                Err(error) => return Err(error),
            }
        }
    }
    /// `xe_vm_madvise_ioctl`. Linux admits the ioctl on any VM, with or
    /// without GPUSVM: buffer-VMA advice needs no CPU-address mirror, and
    /// mirror advice reaches only mirror VMAs. An unknown VM is EINVAL
    /// (`xe_vm_lookup`), checked before the arguments. Purgeable advice
    /// reports retained storage through `retained_ptr` after the advice
    /// applies, as `xe_madvise_purgeable_retained_to_user` copies it out
    /// last: a null `retained_ptr` reports nothing, and a non-null one
    /// must point at a zeroed u32 on entry (EINVAL otherwise), checked
    /// before the advice applies.
    async fn madvise(
        &self,
        info: &DeviceInfo,
        address: u64,
        user: &dyn IoctlContext,
    ) -> Result<(), FsError> {
        use crate::intel_gpu_xe_vm::madvise::{apply, Advice, Madvise};
        let wire = read(user, address, 64)?;
        let vm = self
            .vm(u32_at(&wire, 24))
            .map_err(|_| FsError::InvalidData)?;
        let advice = Madvise::parse(&wire, info.platform)?;
        let retained_ptr = match advice.advice {
            Advice::Purgeable { retained_ptr, .. } if retained_ptr != 0 => Some(retained_ptr),
            _ => None,
        };
        if let Some(retained_ptr) = retained_ptr {
            let mut initial = [0u8; 4];
            user.read(retained_ptr, &mut initial)?;
            if u32::from_le_bytes(initial) != 0 {
                return Err(FsError::InvalidData);
            }
        }
        let mut state = vm.state.lock().await;
        let retained = apply(&vm, &mut state, &advice)?;
        drop(state);
        if let Some(retained_ptr) = retained_ptr {
            user.write(retained_ptr, &u32::from(retained).to_le_bytes())?;
        }
        Ok(())
    }
    /// One GPU page fault on `vm_id`, as the GuC reports it in a
    /// `REPORT_PAGE_FAULT_REQ_DESC` payload (`xe_guc_pagefault_handler`),
    /// serviced with the VM state held (`xe_pagefault_service`) and answered
    /// with the reply `guc_ack_fault` sends. A malformed payload is EPROTO
    /// with no reply; an unknown VM is a failed fault (`asid_to_vm` found
    /// none). The service collects pages through `user`, which must be the
    /// VM creator's context. Nothing routes a hardware fault here yet: NARF
    /// contexts carry no ASID (see `intel_gpu_xe_svm`).
    #[cfg_attr(not(feature = "kernel-test"), allow(dead_code))]
    pub(crate) async fn service_page_fault(
        &self,
        vm_id: u32,
        payload: &[u32],
        user: &dyn IoctlContext,
    ) -> Result<crate::intel_gpu_xe_vm::svm::guc::ServicedFault, FsError> {
        use crate::intel_gpu_xe_vm::svm::guc;
        let fault = guc::PageFault::from_guc(payload)?;
        let result = match self.vm(vm_id) {
            Ok(vm) => {
                let state = vm.state.lock().await;
                guc::service(&vm, &state, &fault, user)
            }
            Err(_) => Err(FsError::InvalidData),
        };
        Ok(guc::ServicedFault {
            result,
            reply: fault.guc_reply(result.is_err()),
        })
    }
    async fn wait_user(&self, address: u64, user: &dyn IoctlContext) -> Result<(), FsError> {
        self.wait_user_clock(address, user, narf_time::monotonic_ns)
            .await
    }
    pub(crate) async fn wait_user_clock(
        &self,
        address: u64,
        user: &dyn IoctlContext,
        clock: impl Fn() -> u64,
    ) -> Result<(), FsError> {
        let wire = read(user, address, 72)?;
        zero(&wire[..8])?;
        zero(&wire[20..24])?;
        zero(&wire[52..72])?;
        let pointer = u64_at(&wire, 8);
        let op = u16::from_le_bytes(wire[16..18].try_into().unwrap());
        let flags = u16::from_le_bytes(wire[18..20].try_into().unwrap());
        if pointer & 7 != 0 || op > 5 || flags & !1 != 0 {
            return Err(FsError::InvalidData);
        }
        let queue = if u32_at(&wire, 48) != 0 {
            Some(self.queue(u32_at(&wire, 48))?)
        } else {
            None
        };
        let timeout = u64_at(&wire, 40) as i64;
        let start = clock();
        let deadline = (timeout >= 0).then(|| {
            if flags == 1 {
                timeout as u64
            } else {
                start.saturating_add(timeout as u64)
            }
        });
        let mask = u64_at(&wire, 32);
        let expected = u64_at(&wire, 24) & mask;
        let result = loop {
            let value = match user.read_u64_acquire(pointer) {
                Ok(value) => value & mask,
                Err(error) => break Err(error),
            };
            if match op {
                0 => value == expected,
                1 => value != expected,
                2 => value > expected,
                3 => value >= expected,
                4 => value < expected,
                _ => value <= expected,
            } {
                break Ok(());
            }
            if queue.as_ref().is_some_and(|q| q.context.banned()) {
                break Err(crate::intel_gpu_user::io_error());
            }
            if deadline.is_some_and(|end| clock() >= end) {
                break Err(FsError::TimedOut);
            }
            if timeout < 0 && user.restart_after(100_000) {
                break Err(FsError::WouldBlock);
            }
            narf_time::SleepUntil::new(narf_time::Deadline::after_us(100).as_instant()).await;
        };
        if flags == 0 && timeout >= 0 {
            let remaining = (timeout as u64).saturating_sub(clock().saturating_sub(start));
            user.write(
                address.checked_add(40).ok_or(FsError::BadAddress)?,
                &remaining.to_le_bytes(),
            )?;
        }
        result
    }
}

/// `xe_bo_evict_all`'s pass over `xe->pinned.late.external`
/// (`xe_bo_evict_pinned`), after the unpinned drain ([`evict_vram_for`]):
/// save every dma-buf-pinned VRAM export of `pool` to system memory while
/// its allocation stays reserved, for the in-place restore. Returns the
/// VRAM bytes saved.
pub(crate) async fn backup_pinned_vram(
    backend: &dyn crate::intel_gpu_user::UserBackend,
    pool: &narf_lib::tcb_arena::TcbArc<crate::intel_gpu_vram::Vram>,
    epoch: u64,
) -> Result<u64, FsError> {
    let mut saved = 0u64;
    for object in pool.pinned_external() {
        saved = saved.saturating_add(
            crate::intel_gpu_gem::GemObject::backup_pinned(&object, backend, epoch).await?,
        );
    }
    Ok(saved)
}

/// `xe_bo_restore_late`'s pass over `xe->pinned.late.external`
/// (`xe_bo_restore_pinned`): copy every suspend backup in `pool` back to its
/// unchanged VRAM placement. Returns how many were restored.
pub(crate) async fn restore_pinned_vram(
    backend: &dyn crate::intel_gpu_user::UserBackend,
    pool: &narf_lib::tcb_arena::TcbArc<crate::intel_gpu_vram::Vram>,
    epoch: u64,
) -> Result<usize, FsError> {
    let mut restored = 0;
    for object in pool.restore_pending() {
        if crate::intel_gpu_gem::GemObject::restore_pinned(&object, backend, epoch).await? {
            restored += 1;
        }
    }
    Ok(restored)
}

/// A pinned export a system resume has not restored yet is restored before
/// a job's tables name its VRAM (the resume's own pass may still be waiting
/// for the GT).
async fn ensure_restored(
    backend: &dyn UserBackend,
    mappings: &[VmMapping],
    epoch: u64,
) -> Result<(), FsError> {
    for object in mappings
        .iter()
        .filter_map(|m| m.object.as_ref())
        .filter(|object| object.restore_pending())
    {
        crate::intel_gpu_gem::GemObject::restore_pinned(object, backend, epoch).await?;
    }
    Ok(())
}

pub(crate) async fn evict_vram_for(
    backend: &dyn crate::intel_gpu_user::UserBackend,
    pool: &narf_lib::tcb_arena::TcbArc<crate::intel_gpu_vram::Vram>,
    visible_only: bool,
    min_bytes: u64,
    epoch: u64,
    allow_scanout: bool,
) -> Result<u64, FsError> {
    let mut freed = 0u64;
    let candidates = pool.eviction_candidates(visible_only, min_bytes, allow_scanout);
    for object in candidates {
        match crate::intel_gpu_gem::GemObject::evict_to_system(
            &object,
            backend,
            epoch,
            allow_scanout,
        )
        .await
        {
            Ok(bytes) => {
                freed = freed.saturating_add(bytes);
                if min_bytes != 0 && freed >= min_bytes {
                    break;
                }
            }
            Err(FsError::Busy) => continue,
            Err(err) => return Err(err),
        }
    }
    Ok(freed)
}
