// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Persistent Xe VM metadata. Each execution receives private immutable tables;
//! binds serialize with prior submissions before publishing a new mapping set.
//!
//! MAP_USERPTR bindings mirror a CPU range (MIT Linux
//! b90c984d615e8ce2af96f5b1411a962d83fed2ad `xe_userptr.c`): each binding
//! registers a `narf_memory::mmu_notifier` interval over its CPU range before
//! pinning, and the pins it publishes carry the interval sequence they were
//! collected under. Exec re-collects every binding invalidated since
//! (`xe_vm_userptr_pin`) before building a job's private tables.
//!
//! CPU-address-mirror VMAs and their SVM ranges (`narf.intel.svm=1`) live in
//! [`svm`].
use crate::{
    intel_gpu_exec::VmMapping,
    intel_gpu_fence::CompletionFence,
    intel_gpu_gem::{GemObject, GemState},
    intel_gpu_gt::GtPlatform,
    intel_gpu_uapi::{u32_at, u64_at},
};
use alloc::{sync::Arc, vec::Vec};
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use narf_filesystem::{FsError, IoctlContext};
use narf_lib::{mutex::Mutex, sync::IrqSafeSpinLock};
use narf_memory::mmu_notifier::{
    MmuInterval, MmuIntervalNotifier, MmuIntervalNotifierOps, MmuNotifierRange,
};

#[path = "intel_gpu_xe_svm.rs"]
pub(crate) mod svm;
pub(crate) use crate::intel_gpu_xe_usm as usm;
#[path = "intel_gpu_xe_madvise.rs"]
pub(crate) mod madvise;

static NEXT_VM: AtomicU64 = AtomicU64::new(1);
pub(crate) const MAX_VA: u64 = 1 << 48;
/// `read_begin`/`read_retry` rounds for one USERPTR collection. Linux
/// `drm_gpusvm_get_pages` retries until `HMM_RANGE_DEFAULT_TIMEOUT` and then
/// fails `-EBUSY`, which bind reports as `-ENOMEM`.
pub(crate) const USERPTR_PIN_ROUNDS: usize = 8;

#[derive(Debug)]
pub(crate) struct Vm {
    pub identity: u64,
    pub scratch: bool,
    pub lr: bool,
    pub fault: bool,
    pub dead: AtomicBool,
    pub state: Mutex<State>,
    /// Published MAP_USERPTR bindings. Changed only with `state` held; the
    /// lock is held only to move the list in or out, never across a pin.
    userptrs: IrqSafeSpinLock<narf_lib::tcb_arena::TcbVec<Userptr>>,
    /// The VM's interval-notifier consumer; holds no VM reference, so the
    /// registry never keeps a destroyed VM alive.
    userptr_ops: Arc<UserptrNotifier>,
    /// `vm->svm`: the CPU-address-mirror state of a fault-mode VM on a USM
    /// device under `narf.intel.svm=1`. Without it a mirror bind is EINVAL.
    pub svm: Option<svm::Svm>,
    /// `vm->usm.asid` on a device with USM state; `None` before allocation
    /// and after VM_DESTROY.
    asid: IrqSafeSpinLock<Option<usm::Asid>>,
}
#[derive(Debug)]
pub(crate) struct State {
    pub mappings: narf_lib::tcb_arena::TcbVec<VmMapping>,
    pub active: narf_lib::tcb_arena::TcbVec<narf_lib::tcb_arena::TcbArc<CompletionFence>>,
}
impl Vm {
    /// A VM without a mirror (the native fixtures' constructor).
    #[cfg_attr(not(feature = "kernel-test"), allow(dead_code))]
    pub fn new(
        scratch: bool,
        lr: bool,
        fault: bool,
    ) -> Result<narf_lib::tcb_arena::TcbArc<Self>, FsError> {
        Self::with_svm(scratch, lr, fault, None)
    }

    /// A VM whose fault mode mirrors the address space `svm` names
    /// (`xe_svm_init` with `current->mm`), grabbed as the remote handle when
    /// the creator offers one; `None`, or a VM without fault mode, has no
    /// mirror.
    pub fn with_svm(
        scratch: bool,
        lr: bool,
        fault: bool,
        svm: Option<svm::Mirror>,
    ) -> Result<narf_lib::tcb_arena::TcbArc<Self>, FsError> {
        let identity = NEXT_VM
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |id| id.checked_add(1))
            .map_err(|_| FsError::OutOfMemory)?;
        Ok(narf_lib::tcb_arena::TcbArc::new(Self {
            identity,
            scratch,
            lr,
            fault,
            dead: AtomicBool::new(false),
            state: Mutex::new(State {
                mappings: narf_lib::tcb_arena::TcbVec::new(),
                active: narf_lib::tcb_arena::TcbVec::new(),
            }),
            userptrs: IrqSafeSpinLock::new(narf_lib::tcb_arena::TcbVec::new()),
            userptr_ops: Arc::new(UserptrNotifier),
            svm: svm.filter(|_| fault).map(svm::Svm::new),
            asid: IrqSafeSpinLock::new(None),
        }))
    }

    /// `xe_vm_create`'s ASID from the device's USM state.
    pub fn assign_asid(
        this: &narf_lib::tcb_arena::TcbArc<Self>,
        usm: &narf_lib::tcb_arena::TcbArc<usm::Usm>,
    ) -> Result<(), FsError> {
        let asid = crate::intel_gpu_xe_usm::Usm::alloc_asid(usm, this)?;
        *this.asid.lock() = Some(asid);
        Ok(())
    }

    /// `vm->usm.asid`, or 0 without one (the `CTX_ASID` Linux leaves unset).
    pub fn asid(&self) -> u32 {
        self.asid.lock().as_ref().map_or(0, usm::Asid::id)
    }

    /// `xe_vm_close_and_put`: erase the VM's ASID from the device.
    pub fn release_asid(&self) {
        let asid = self.asid.lock().take();
        drop(asid);
    }
    pub fn check(&self) -> Result<(), FsError> {
        if self.dead.load(Ordering::Acquire) {
            Err(FsError::NotFound)
        } else {
            Ok(())
        }
    }

    /// Track the MAP_USERPTR bindings a bind just published and forget every
    /// binding no published mapping names any more. A forgotten binding's
    /// interval is removed; jobs that still hold its pins keep them, and so
    /// its frames, until they retire. Call with `state` held, after
    /// [`State::publish`]; it does not await.
    pub fn adopt_userptrs(
        &self,
        mappings: &[VmMapping],
        fresh: narf_lib::tcb_arena::TcbVec<Userptr>,
    ) {
        let mut records = core::mem::take(&mut *self.userptrs.lock());
        records.extend(fresh);
        records.retain(|record| mappings.iter().any(|mapping| record.names(mapping)));
        *self.userptrs.lock() = records;
    }

    /// `__xe_vm_userptr_needs_repin`: some binding was invalidated after its
    /// pins were collected. Exec checks this after building a job's tables
    /// and rebuilds them if so (`xe_exec_ioctl`'s `-EAGAIN` retry).
    pub fn userptrs_stale(&self) -> bool {
        self.userptrs.lock().iter().any(Userptr::stale)
    }

    /// `xe_vm_userptr_pin` and the rebind that follows it (non-fault VM),
    /// with `state` held: re-collect every invalidated binding before a job
    /// is built from the published mappings. Each mapping slice naming an
    /// invalidated binding is re-collected over exactly its CPU range under a
    /// fresh interval, as Linux splits a USERPTR VMA's notifier with the VMA.
    ///
    /// A slice whose range is gone (`EFAULT`: unmapped, or the binder's
    /// address space has exited) is removed from the mappings, as
    /// `xe_vm_userptr_pin` invalidates the VMA's GPU mapping, and the exec
    /// proceeds. Any other error (`EPERM` for a writable binding over memory
    /// made read-only, `ENOMEM`, `EBUSY` when every collection round was
    /// raced) fails the exec with nothing republished; the
    /// bindings stay invalidated and the next exec retries. Linux collects
    /// through the binder's mm from any caller; here only the binder's own
    /// address space can (`ENOSYS` from another process).
    pub fn revalidate_userptrs(
        &self,
        state: &mut State,
        user: &dyn IoctlContext,
    ) -> Result<(), FsError> {
        if !self.userptrs_stale() {
            return Ok(());
        }
        // Bindings change only under `state`, which the caller holds, so the
        // list is worked on unlocked (pins fault user memory) and put back.
        let mut records = core::mem::take(&mut *self.userptrs.lock());
        let outcome = self
            .recollect(&records, &state.mappings, user)
            .map(|(mappings, fresh)| {
                state.publish(mappings);
                records.extend(fresh);
                records.retain(|record| state.mappings.iter().any(|m| record.names(m)));
            });
        *self.userptrs.lock() = records;
        outcome
    }

    /// The replacement mapping set and bindings for every invalidated
    /// binding in `records`; see [`Self::revalidate_userptrs`].
    fn recollect(
        &self,
        records: &[Userptr],
        published: &[VmMapping],
        user: &dyn IoctlContext,
    ) -> Result<
        (
            narf_lib::tcb_arena::TcbVec<VmMapping>,
            narf_lib::tcb_arena::TcbVec<Userptr>,
        ),
        FsError,
    > {
        let caller = user.address_space_identity();
        let mut mappings: narf_lib::tcb_arena::TcbVec<VmMapping> =
            published.iter().cloned().collect();
        let mut gone = Vec::new();
        let mut fresh = narf_lib::tcb_arena::TcbVec::new();
        for record in records.iter().filter(|record| record.stale()) {
            for (index, mapping) in mappings.iter_mut().enumerate() {
                if !record.names(mapping) {
                    continue;
                }
                let released = record.notifier.is_released();
                if !released && caller != Some(record.notifier.address_space_id()) {
                    return Err(FsError::NotImplemented);
                }
                let collected = if released {
                    Err(FsError::BadAddress)
                } else {
                    pin_userptr(
                        self,
                        user,
                        record.address + mapping.offset,
                        mapping.length,
                        record.writable,
                    )
                };
                match collected {
                    Ok((object, mirror)) => {
                        mapping.object = Some(object);
                        mapping.offset = 0;
                        fresh.push(mirror);
                    }
                    Err(FsError::BadAddress) => gone.push(index),
                    Err(error) => return Err(error),
                }
            }
        }
        let mut index = 0;
        mappings.retain(|_| {
            index += 1;
            !gone.contains(&(index - 1))
        });
        Ok((mappings, fresh))
    }

    /// The published CPU-address-mirror VMAs, with `state` held; none without
    /// a mirror.
    pub fn svm_vmas(&self, state: &State) -> Vec<svm::MirrorVma> {
        self.svm
            .as_ref()
            .map_or_else(Vec::new, |svm| svm.vmas(state).into())
    }

    /// Publish a prepared mapping and mirror-VMA set together, with `state`
    /// held. A VM without a mirror never prepares a mirror VMA.
    pub fn publish(&self, state: &mut State, prepared: Prepared) {
        state.publish(prepared.mappings);
        if let Some(svm) = &self.svm {
            svm.set_vmas(state, prepared.mirrors);
        }
    }

    /// `xe_svm_garbage_collector`, with `state` held: forget the SVM ranges
    /// a CPU unmap removed before the VMA set changes or a job is built.
    pub fn svm_collect_garbage(&self, state: &State) {
        if let Some(svm) = &self.svm {
            svm.collect_garbage(state);
        }
    }

    /// `xe_svm_has_mapping` over `[start, end)`.
    pub fn svm_has_mapping(&self, start: u64, end: u64) -> bool {
        self.svm
            .as_ref()
            .is_some_and(|svm| svm.has_mapping(start, end))
    }

    /// The SVM ranges a job built now maps, with `state` held; empty without
    /// a mirror. See [`svm::Svm::job_mappings`].
    pub fn svm_job_mappings(&self, state: &State, user: &dyn IoctlContext) -> Vec<VmMapping> {
        self.svm
            .as_ref()
            .map_or_else(Vec::new, |svm| svm.job_mappings(self, state, user))
    }

    /// A bound SVM range was invalidated after the job's tables took it.
    pub fn svm_stale(&self) -> bool {
        self.svm.as_ref().is_some_and(svm::Svm::stale)
    }

    /// `prefetch_ranges` over the mirror VMAs a PREFETCH covers, with `state`
    /// held; nothing without a mirror.
    pub async fn svm_prefetch(
        &self,
        state: &State,
        bind: &Bind,
        user: &dyn IoctlContext,
    ) -> Result<(), FsError> {
        match &self.svm {
            Some(svm) => {
                svm.prefetch(
                    self,
                    state,
                    bind.address,
                    bind.length,
                    bind.prefetch_region,
                    user,
                )
                .await
            }
            None => Ok(()),
        }
    }
}

/// The VM's interval-notifier consumer (`vma_userptr_invalidate`). It runs
/// under the CPU address space's IRQ-masked mapping locks and must not block,
/// so it cannot wait for the VM's jobs as Linux does, and it has nothing
/// else to do: the registry has already published the new sequence, which
/// exec compares before building and again before submitting a job (the
/// `invalidated` list Linux moves the VMA to), and every running job holds
/// the pins it was built with until it retires, so the GPU never reaches a
/// released frame. Jobs submitted before the invalidation finish against
/// those retained frames instead of being waited for.
#[derive(Debug, Default)]
pub(crate) struct UserptrNotifier;

impl MmuIntervalNotifierOps for UserptrNotifier {
    fn invalidate(&self, _interval: &MmuInterval, _range: &MmuNotifierRange, _cur_seq: u64) {}
}

/// One published MAP_USERPTR binding: the interval over its CPU range and
/// the pinned object every mapping slice of the binding names.
#[derive(Debug)]
pub(crate) struct Userptr {
    notifier: MmuIntervalNotifier,
    /// CPU address of the object's first page.
    address: u64,
    /// Interval sequence the object's pins were collected under.
    seq: u64,
    object: narf_lib::tcb_arena::TcbWeak<GemObject>,
    writable: bool,
}

impl Userptr {
    fn names(&self, mapping: &VmMapping) -> bool {
        mapping.object.as_ref().is_some_and(|object| {
            self.object
                .upgrade()
                .is_some_and(|mine| narf_lib::tcb_arena::TcbArc::ptr_eq(&mine, object))
        })
    }

    fn stale(&self) -> bool {
        self.notifier.read_retry(self.seq)
    }
}

/// `xe_vma_userptr_pin_pages`: register an interval over
/// `[address, address + length)` of the caller's address space, then collect
/// the range inside `read_begin`/`read_retry` until no invalidation raced
/// the collection.
fn pin_userptr(
    vm: &Vm,
    user: &dyn IoctlContext,
    address: u64,
    length: u64,
    writable: bool,
) -> Result<(narf_lib::tcb_arena::TcbArc<GemObject>, Userptr), FsError> {
    let notifier = user.mmu_interval_notifier(address, length, vm.userptr_ops.clone())?;
    for _ in 0..USERPTR_PIN_ROUNDS {
        let seq = notifier.read_begin();
        let pins = user.pin_user_pages(address, length / 4096, writable)?;
        if notifier.read_retry(seq) {
            continue;
        }
        let object = GemObject::from_user_pins(pins.into(), vm.identity)?;
        let mirror = Userptr {
            notifier,
            address,
            seq,
            object: narf_lib::tcb_arena::TcbArc::downgrade(&object),
            writable,
        };
        return Ok((object, mirror));
    }
    // drm_gpusvm_get_pages' -EBUSY: exec returns it; bind maps it to ENOMEM.
    Err(FsError::Busy)
}

#[derive(Debug)]
pub(crate) struct Bind {
    pub object: Option<narf_lib::tcb_arena::TcbArc<crate::intel_gpu_gem::GemObject>>,
    pub address: u64,
    pub length: u64,
    pub op: u32,
    pub mapping: Option<VmMapping>,
    /// MAP_USERPTR source address, pinned only after every op's arguments
    /// validate (Linux checks all ops before faulting any pages).
    pub userptr: Option<u64>,
    /// The collected MAP_USERPTR binding, adopted when the bind publishes.
    pub mirror: Option<Userptr>,
    /// DRM_XE_VM_BIND_OP_PREFETCH target memory region (0 = sysmem, 1 = VRAM).
    pub prefetch_region: u32,
    /// A MAP with DRM_XE_VM_BIND_FLAG_CPU_ADDR_MIRROR: the mirror VMA it
    /// reserves (`op` 0, no `mapping`).
    pub mirror_vma: Option<svm::MirrorVma>,
}

/// One programmed PAT index (xe_pat.c): whether it snoops CPU caches
/// (`coh_mode` at least one-way) and whether it compresses through flat CCS
/// (`XE2_COMP_EN`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct PatEntry {
    pub coherent: bool,
    pub compressed: bool,
}

/// The PAT table the GT owner programs, indexed as userspace names it.
/// `None` for an index past `n_entries` or a hardware-reserved one, which
/// Linux refuses (`vm_bind_ioctl_check_args`). Gen9/Gen11 bind through the
/// i915 node, never this table.
pub(crate) fn pat_entry(platform: GtPlatform, pat: u16) -> Option<PatEntry> {
    let plain = |coherent| {
        Some(PatEntry {
            coherent,
            compressed: false,
        })
    };
    match platform {
        // xelp_pat_table: PAT0 WB (at least one-way), PAT1 WC, PAT2 WT,
        // PAT3 UC.
        GtPlatform::ArcticSoundM | GtPlatform::Alchemist | GtPlatform::Gen12(_) => match pat {
            0 => plain(true),
            1..=3 => plain(false),
            _ => None,
        },
        GtPlatform::Gen11(_) | GtPlatform::Gen9(_) => None,
        _ if platform.is_xe2() => {
            let value = crate::intel_gpu_gt_hw::xe2_pat_value(platform, pat)?;
            Some(PatEntry {
                coherent: value & crate::intel_gpu_gt_hw::XE2_COH_MODE != 0,
                compressed: value & crate::intel_gpu_gt_hw::XE2_COMP_EN != 0,
            })
        }
        GtPlatform::Battlemage | GtPlatform::WildcatLake | GtPlatform::NovaLakeS => {
            unreachable!("Xe2 handled above")
        }
        // xelpg_pat_table: the coherency mode is the entry's low two bits.
        GtPlatform::Integrated(_) => crate::intel_gpu_gt::media::XELPG_PAT
            .get(usize::from(pat))
            .and_then(|value| plain(value & 3 != 0)),
    }
}

/// PAT indices coherent with CPU caches, admitted for any object.
pub(crate) fn pat_allowed(platform: GtPlatform, pat: u16) -> bool {
    pat_entry(platform, pat).is_some_and(|entry| entry.coherent)
}

/// XE_COH_NONE indices, admitted only for objects created without
/// write-back CPU caching (`xe_vm_bind_ioctl_validate_bo`).
pub(crate) fn pat_noncoherent(platform: GtPlatform, pat: u16) -> bool {
    pat_entry(platform, pat).is_some_and(|entry| !entry.coherent)
}

/// Indices that compress through flat CCS (Xe2/Xe3 only).
pub(crate) fn pat_compressed(platform: GtPlatform, pat: u16) -> bool {
    pat_entry(platform, pat).is_some_and(|entry| entry.compressed)
}

impl Bind {
    /// The object a MAP names through a compressed PAT index.
    pub(crate) fn compressed_object(
        &self,
        platform: GtPlatform,
    ) -> Option<narf_lib::tcb_arena::TcbArc<GemObject>> {
        self.mapping
            .as_ref()
            .filter(|mapping| pat_compressed(platform, u16::from(mapping.pat)))
            .and_then(|mapping| mapping.object.clone())
    }

    pub fn read(
        wire: &[u8],
        vm: &Vm,
        gem: &GemState,
        platform: GtPlatform,
    ) -> Result<Self, FsError> {
        if u64_at(wire, 0) != 0 || wire[14..16] != [0; 2] || wire[52..80].iter().any(|b| *b != 0) {
            return Err(FsError::InvalidData);
        }
        let object = u32_at(wire, 8);
        let pat = u16::from_le_bytes(wire[12..14].try_into().unwrap());
        let offset = u64_at(wire, 16);
        let length = u64_at(wire, 24);
        let address = u64_at(wire, 32);
        let op = u32_at(wire, 40);
        let flags = u32_at(wire, 44);
        // op > DRM_XE_VM_BIND_OP_PREFETCH is EINVAL; PREFETCH itself is a
        // valid operation that this VM does not implement. CPU_ADDR_MIRROR
        // and MADVISE_AUTORESET exist only where a mirror can: a fault-mode
        // VM of a USM device under narf.intel.svm=1 (vm_bind_ioctl_check_args
        // refuses a mirror without xe_vm_in_fault_mode or GPUSVM).
        // Bits 0..=4 are READONLY/IMMEDIATE/NULL/DUMPABLE/CHECK_PXP;
        // CHECK_PXP's owner is the protected-object validation in
        // intel_gpu_xe.rs. DRM_XE_VM_BIND_FLAG_DECOMPRESS is BIT(7),
        // outside this mask, so it stays refused: no decompression owner
        // runs before the bind publishes.
        let svm_flags = svm::BIND_FLAG_CPU_ADDR_MIRROR | svm::BIND_FLAG_MADVISE_AUTORESET;
        let supported = if vm.svm.is_some() {
            0x1f | svm_flags
        } else {
            0x1f
        };
        if flags & !supported != 0 || u32_at(wire, 48) != 0 || op > 4 {
            return Err(FsError::InvalidData);
        }
        // A mirror is a MAP with neither object nor cpu_addr_mirror_offset;
        // AUTORESET needs a mirror MAP. NARF also refuses NULL on a mirror,
        // which Linux admits.
        let mirror = flags & svm::BIND_FLAG_CPU_ADDR_MIRROR != 0;
        if flags & svm_flags != 0
            && (!mirror
                || op != 0
                || object != 0
                || offset != 0
                || flags & svm::BIND_FLAG_NULL != 0)
        {
            return Err(FsError::InvalidData);
        }
        if op == 3 {
            if object == 0 || address != 0 || length != 0 || flags & 4 != 0 {
                return Err(FsError::InvalidData);
            }
            return Ok(Self {
                object: Some(gem.object(object)?),
                address,
                length,
                op,
                mapping: None,
                userptr: None,
                mirror: None,
                prefetch_region: 0,
                mirror_vma: None,
            });
        }
        if address % 4096 != 0
            || length == 0
            || length % 4096 != 0
            || address.checked_add(length).is_none_or(|end| end > MAX_VA)
        {
            return Err(FsError::InvalidData);
        }
        if op == 1 {
            if object != 0 || flags & 4 != 0 {
                return Err(FsError::InvalidData);
            }
            return Ok(Self {
                object: None,
                address,
                length,
                op,
                mapping: None,
                userptr: None,
                mirror: None,
                prefetch_region: 0,
                mirror_vma: None,
            });
        }
        if op == 2 {
            // DRM_XE_VM_BIND_OP_MAP_USERPTR (vm_bind_ioctl_check_args): no
            // object, not NULL, a coherent uncompressed PAT and an aligned
            // address.
            if object != 0
                || flags & 4 != 0
                || !pat_allowed(platform, pat)
                || pat_compressed(platform, pat)
                || offset % 4096 != 0
            {
                return Err(FsError::InvalidData);
            }
            return Ok(Self {
                object: None,
                address,
                length,
                op: 0,
                mapping: Some(VmMapping {
                    dumpable: flags & 8 != 0,
                    dontneed: false,
                    object: None,
                    va: address,
                    offset: 0,
                    length,
                    writable: flags & 1 == 0,
                    pat: pat as u8,
                }),
                userptr: Some(offset),
                mirror: None,
                prefetch_region: 0,
                mirror_vma: None,
            });
        }
        if op == 4 {
            // DRM_XE_VM_BIND_OP_PREFETCH: requires FAULT_MODE, no BO or NULL
            // flag, and a valid target memory region (0 = sysmem, 1 = VRAM0).
            if !vm.fault
                || object != 0
                || flags & 4 != 0
                || offset > u64::from(platform.is_discrete())
            {
                return Err(FsError::InvalidData);
            }
            return Ok(Self {
                object: None,
                address,
                length,
                op: 4,
                mapping: None,
                userptr: None,
                mirror: None,
                prefetch_region: offset as u32,
                mirror_vma: None,
            });
        }
        if op != 0 {
            return Err(FsError::InvalidData);
        }
        if mirror {
            // The mirror maps nothing, but its SVM ranges take the VMA's PAT
            // index: an iGPU refuses XE_COH_NONE, as for USERPTR. NARF also
            // refuses compressed indices, which Linux admits: no flat-CCS
            // metadata is cleared for user pages.
            let entry = pat_entry(platform, pat).ok_or(FsError::InvalidData)?;
            if (!platform.is_discrete() && !entry.coherent) || entry.compressed {
                return Err(FsError::InvalidData);
            }
            return Ok(Self {
                object: None,
                address,
                length,
                op,
                mapping: None,
                userptr: None,
                mirror: None,
                prefetch_region: 0,
                mirror_vma: Some(svm::MirrorVma::new(
                    address,
                    address + length,
                    pat as u8,
                    flags & 1 != 0,
                    flags & svm::BIND_FLAG_MADVISE_AUTORESET != 0,
                )),
            });
        }
        let null = flags & 4 != 0;
        let entry = pat_entry(platform, pat);
        let object_arc = if null {
            if object != 0 || offset != 0 || flags & 1 != 0 || entry.is_none() {
                return Err(FsError::InvalidData);
            }
            None
        } else {
            let Some(entry) = entry.filter(|_| offset % 4096 == 0) else {
                return Err(FsError::InvalidData);
            };
            let object = gem.object(object)?;
            if object.is_vram()
                && object.vram_page_size() == 65536
                && (!platform.is_dg2() || (address | offset | length) & 65535 != 0)
            {
                return Err(FsError::InvalidData);
            }
            // xe_vm_bind_ioctl_validate_bo: XE_COH_NONE on a WB object would
            // let the GPU miss dirty CPU lines (or the CPU miss GPU writes),
            // and a NO_COMPRESSION object takes no compressed index. A
            // read-only object (an i915 READ_ONLY userptr) binds only
            // READONLY: Linux's i915 clears its PTE write bit in every VM.
            if (flags & 1 == 0 && object.is_read_only())
                || (!entry.coherent && object.cpu_caching_wb())
                || (entry.compressed && object.no_compression())
                || object.vm_owner().is_some_and(|owner| owner != vm.identity)
                || offset
                    .checked_add(length)
                    .is_none_or(|end| end > object.size())
            {
                return Err(FsError::InvalidData);
            }
            // xe_vma_create: a new mapping needs the pages to stay.
            object.check_purgeable()?;
            Some(object)
        };
        Ok(Self {
            object: None,
            address,
            length,
            op,
            mapping: Some(VmMapping {
                dumpable: flags & 8 != 0,
                dontneed: false,
                object: object_arc,
                va: address,
                offset,
                length,
                writable: flags & 1 == 0,
                pat: pat as u8,
            }),
            userptr: None,
            mirror: None,
            prefetch_region: 0,
            mirror_vma: None,
        })
    }

    /// Fault in and pin a MAP_USERPTR range (write-resolving unless READONLY)
    /// as a VM-private object, under an interval notifier registered first
    /// (`xe_userptr_setup` then `xe_vma_userptr_pin_pages`). Pins are lifetime
    /// holds: jobs and mappings retain them, so the GPU never reaches freed
    /// memory; the notifier makes exec re-collect the range once the CPU
    /// mapping changes. An invalidation racing every collection round is
    /// `-EBUSY` from `drm_gpusvm_get_pages`, which bind reports as `ENOMEM`.
    pub fn pin(&mut self, vm: &Vm, user: &dyn IoctlContext) -> Result<(), FsError> {
        let Some(address) = self.userptr else {
            return Ok(());
        };
        let mapping = self.mapping.as_mut().expect("userptr mapping");
        // new_vma: "-EBUSY ... can only fail with -EBUSY if we are low on
        // memory so convert this to -ENOMEM".
        let (object, mirror) = pin_userptr(vm, user, address, mapping.length, mapping.writable)
            .map_err(|error| match error {
                FsError::Busy => FsError::OutOfMemory,
                error => error,
            })?;
        mapping.object = Some(object);
        self.mirror = Some(mirror);
        Ok(())
    }
}

/// A VM's next mapping and mirror-VMA sets, published together.
#[derive(Debug)]
pub(crate) struct Prepared {
    pub mappings: narf_lib::tcb_arena::TcbVec<VmMapping>,
    pub mirrors: narf_lib::tcb_arena::TcbVec<svm::MirrorVma>,
}

/// Remove an interval, preserving left/right slices and their object offsets.
fn remove(mappings: &mut narf_lib::tcb_arena::TcbVec<VmMapping>, start: u64, length: u64) {
    let end = start + length;
    let mut retained = narf_lib::tcb_arena::TcbVec::new();
    for mapping in core::mem::take(mappings) {
        let limit = mapping.va + mapping.length;
        if limit <= start || mapping.va >= end {
            retained.push(mapping);
            continue;
        }
        if mapping.va < start {
            let mut left = mapping.clone();
            left.length = start - mapping.va;
            retained.push(left);
        }
        if limit > end {
            let mut right = mapping;
            right.offset += end - right.va;
            right.va = end;
            right.length = limit - end;
            retained.push(right);
        }
    }
    *mappings = retained;
}

impl State {
    /// Publish a prepared mapping set. Objects it names count as VM-bound
    /// while it is published (Linux xe_bo_is_vm_bound).
    pub fn publish(&mut self, mappings: narf_lib::tcb_arena::TcbVec<VmMapping>) {
        // The new ones first (`xe_vma_create`, then `xe_vma_destroy`): a part that
        // stays never looks like the last.
        for mapping in mappings.iter() {
            if let Some(object) = &mapping.object {
                object.vm_bind(mapping.dontneed);
            }
        }
        self.unbind();
        self.mappings = mappings;
    }

    fn unbind(&self) {
        for mapping in self.mappings.iter() {
            if let Some(object) = &mapping.object {
                object.vm_unbind(mapping.dontneed);
            }
        }
    }

    /// The mapping set `binds` leave; [`Self::prepare_all`] without mirrors.
    #[cfg_attr(not(feature = "kernel-test"), allow(dead_code))]
    pub fn prepare(
        &self,
        binds: &[Bind],
    ) -> Result<narf_lib::tcb_arena::TcbVec<VmMapping>, FsError> {
        self.prepare_all(binds, &[], &|_, _| false)
            .map(|prepared| prepared.mappings)
    }

    /// The mapping and mirror-VMA sets `binds` leave from these mappings and
    /// the published `mirrors`, applied in order. `svm_mapping` is
    /// `xe_svm_has_mapping`: removing part of a mirror VMA that still holds an
    /// SVM range is -EBUSY, except by a mirror MAP, which also absorbs the
    /// adjacent mirror VMAs.
    pub fn prepare_all(
        &self,
        binds: &[Bind],
        mirrors: &[svm::MirrorVma],
        svm_mapping: &dyn Fn(u64, u64) -> bool,
    ) -> Result<Prepared, FsError> {
        let mut mappings = self.mappings.clone();
        let mut mirrors: narf_lib::tcb_arena::TcbVec<svm::MirrorVma> =
            mirrors.iter().copied().collect();
        for bind in binds {
            if bind.op == 4 {
                if !svm::covered(&mappings, &mirrors, bind.address, bind.length) {
                    return Err(FsError::InvalidData);
                }
                // op_lock_and_prep checks a PREFETCH as a new mapping. Taking
                // part of a mapping away leaves the rest whatever the advice.
                for mapping in mappings
                    .iter()
                    .filter(|m| m.va < bind.address + bind.length && bind.address < m.va + m.length)
                {
                    if let Some(object) = &mapping.object {
                        object.check_purgeable()?;
                    }
                }
                continue;
            }
            if bind.op == 3 {
                let object = bind.object.as_ref().expect("retained unmap object");
                mappings.retain(|m| {
                    !m.object
                        .as_ref()
                        .is_some_and(|old| narf_lib::tcb_arena::TcbArc::ptr_eq(old, object))
                });
            } else {
                if (bind.address | bind.length) & 65535 != 0
                    && mappings.iter().any(|m| {
                        m.va < bind.address + bind.length
                            && bind.address < m.va + m.length
                            && m.object
                                .as_ref()
                                .is_some_and(|o| o.is_vram() && o.vram_page_size() == 65536)
                    })
                {
                    return Err(FsError::InvalidData);
                }
                remove(&mut mappings, bind.address, bind.length);
                if let Some(mapping) = &bind.mapping {
                    if let Some(object) = &mapping.object {
                        // Advice can have come since the bind was read. Counted as
                        // needed it would undo that.
                        object.check_purgeable()?;
                    }
                    mappings.push(mapping.clone());
                }
                let end = bind.address + bind.length;
                if let Some(vma) = bind.mirror_vma {
                    let (start, end) = svm::merge_extent(&mirrors, bind.address, end);
                    svm::carve(&mut mirrors, start, end, None)?;
                    mirrors.push(svm::MirrorVma { start, end, ..vma });
                } else {
                    svm::carve(&mut mirrors, bind.address, end, Some(svm_mapping))?;
                }
            }
        }
        mappings.sort_unstable_by_key(|m| m.va);
        mirrors.sort_unstable_by_key(|vma| vma.start);
        Ok(Prepared { mappings, mirrors })
    }

    pub async fn retire(&mut self) -> Result<(), FsError> {
        for fence in &self.active {
            fence
                .wait()
                .await
                .map_err(|_| crate::intel_gpu_user::io_error())?;
        }
        self.active.clear();
        Ok(())
    }
}

impl Drop for State {
    fn drop(&mut self) {
        self.unbind();
    }
}

pub(crate) fn read(
    user: &dyn IoctlContext,
    address: u64,
    count: usize,
) -> Result<Vec<u8>, FsError> {
    if count == 0 {
        return Ok(Vec::new());
    }
    address
        .checked_add(count as u64)
        .ok_or(FsError::BadAddress)?;
    // kvmalloc_array's fallible allocation (xe_vm_bind_ioctl): a huge
    // bind count is ENOMEM, never an allocation-failure panic. Linux
    // imposes no num_binds cap; VA space and allocation bound it.
    let mut wire = Vec::new();
    wire.try_reserve_exact(count)
        .map_err(|_| FsError::OutOfMemory)?;
    wire.resize(count, 0);
    user.read(address, &mut wire)?;
    Ok(wire)
}
pub(crate) fn zero(wire: &[u8]) -> Result<(), FsError> {
    if wire.iter().any(|byte| *byte != 0) {
        Err(FsError::InvalidData)
    } else {
        Ok(())
    }
}

#[cfg(feature = "kernel-test")]
mod tests {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};
    fn smoke_xe_vm_interval_split_replace_and_atomic_failure() -> TestResult {
        let gem = GemState::new();
        let mut handle = 0;
        gem.create(16384, |h, _| {
            handle = h;
            Ok(())
        })
        .unwrap();
        let mut state = State {
            mappings: narf_lib::tcb_arena::TcbVec::new(),
            active: narf_lib::tcb_arena::TcbVec::new(),
        };
        state.publish(
            [VmMapping {
                dumpable: false,
                dontneed: false,
                object: Some(gem.object(handle).unwrap()),
                va: 0x10000,
                offset: 0,
                length: 16384,
                writable: true,
                pat: 2,
            }]
            .into_iter()
            .collect(),
        );
        assert!(gem.object(handle).unwrap().vm_bound());
        let unmap = Bind {
            object: None,
            address: 0x11000,
            length: 8192,
            op: 1,
            mapping: None,
            userptr: None,
            mirror: None,
            prefetch_region: 0,
            mirror_vma: None,
        };
        let mapped = state.prepare(&[unmap]).unwrap();
        assert_eq!(
            mapped
                .iter()
                .map(|m| (m.va, m.offset, m.length))
                .collect::<Vec<_>>(),
            [(0x10000, 0, 4096), (0x13000, 12288, 4096)]
        );
        assert_eq!(
            state.mappings.len(),
            1,
            "preparation mutated the published VM"
        );
        drop(mapped);
        let replace = Bind {
            object: None,
            address: 0x11000,
            length: 8192,
            op: 0,
            mapping: Some(VmMapping {
                dumpable: false,
                dontneed: false,
                object: None,
                va: 0x11000,
                offset: 0,
                length: 8192,
                writable: true,
                pat: 0,
            }),
            userptr: None,
            mirror: None,
            prefetch_region: 0,
            mirror_vma: None,
        };
        let mapped = state.prepare(&[replace]).unwrap();
        assert_eq!(mapped.len(), 3);
        assert!(mapped[1].object.is_none());
        assert_eq!(mapped[2].offset, 12288);
        drop(mapped);
        let weak = narf_lib::tcb_arena::TcbArc::downgrade(&gem.object(handle).unwrap());
        let all = Bind {
            object: Some(gem.object(handle).unwrap()),
            address: 0,
            length: 0,
            op: 3,
            mapping: None,
            userptr: None,
            mirror: None,
            prefetch_region: 0,
            mirror_vma: None,
        };
        gem.close(handle).unwrap();
        let mapped = state.prepare(&[all]).unwrap();
        assert!(mapped.is_empty());
        // Linux parity: no 4096-mapping cap on a VM.
        let binds: Vec<Bind> = (0..4097u64)
            .map(|i| Bind {
                object: None,
                address: 0x10_0000 + i * 4096,
                length: 4096,
                op: 0,
                mapping: Some(VmMapping {
                    dumpable: false,
                    dontneed: false,
                    object: None,
                    va: 0x10_0000 + i * 4096,
                    offset: 0,
                    length: 4096,
                    writable: false,
                    pat: 0,
                }),
                userptr: None,
                mirror: None,
                prefetch_region: 0,
                mirror_vma: None,
            })
            .collect();
        let fresh = State {
            mappings: narf_lib::tcb_arena::TcbVec::new(),
            active: narf_lib::tcb_arena::TcbVec::new(),
        };
        assert_eq!(fresh.prepare(&binds).unwrap().len(), 4097);
        assert!(weak.upgrade().is_some());
        drop(state);
        assert!(weak.upgrade().is_none());
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/gpu/intel_gpu_xe",
        smoke_xe_vm_interval_split_replace_and_atomic_failure
    );

    /// DRM_XE_VM_BIND_FLAG_DECOMPRESS (BIT(7)) is refused on every op:
    /// no decompression owner runs before the bind publishes, so the
    /// flag must never be silently ignored. BIT(4) is CHECK_PXP, whose
    /// owner validates protected objects in intel_gpu_xe.rs, so a MAP
    /// carrying it parses (issue #3484).
    fn smoke_xe_vm_bind_decompress_flag_refused() -> TestResult {
        let gem = GemState::new();
        let mut handle = 0;
        gem.create(4096, |h, _| {
            handle = h;
            Ok(())
        })
        .unwrap();
        let vm = Vm::new(false, false, false).unwrap();
        let platform = GtPlatform::Battlemage;
        let wire = |op: u32, flags: u32| {
            let mut wire = [0u8; 80];
            wire[8..12].copy_from_slice(&handle.to_le_bytes());
            wire[12..14].copy_from_slice(&2u16.to_le_bytes());
            wire[24..32].copy_from_slice(&4096u64.to_le_bytes());
            wire[32..40].copy_from_slice(&0x10000u64.to_le_bytes());
            wire[40..44].copy_from_slice(&op.to_le_bytes());
            wire[44..48].copy_from_slice(&flags.to_le_bytes());
            wire
        };
        // MAP without flags binds, and with CHECK_PXP (BIT(4)) it still
        // parses; with DECOMPRESS (BIT(7)) it is EINVAL, as are UNMAP
        // and MAP_USERPTR carrying it.
        assert!(Bind::read(&wire(0, 0), &vm, &gem, platform).is_ok());
        assert!(Bind::read(&wire(0, 1 << 4), &vm, &gem, platform).is_ok());
        for op in [0, 1, 2] {
            assert_eq!(
                Bind::read(&wire(op, 1 << 7), &vm, &gem, platform).map(|_| ()),
                Err(FsError::InvalidData),
                "op {op} with DECOMPRESS"
            );
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/gpu/intel_gpu_xe",
        smoke_xe_vm_bind_decompress_flag_refused
    );

    /// A MAP of an object marked DONTNEED is EBUSY, and EINVAL once it was
    /// purged; after WILLNEED it binds. A wrong argument is EINVAL first.
    fn smoke_xe_vm_bind_refuses_a_purgeable_object() -> TestResult {
        let gem = GemState::new();
        let handle = gem.create(4096, |_, _| Ok(())).unwrap();
        let vm = Vm::new(false, false, false).unwrap();
        let mut wire = [0u8; 80];
        wire[8..12].copy_from_slice(&handle.to_le_bytes());
        wire[12..14].copy_from_slice(&2u16.to_le_bytes());
        wire[24..32].copy_from_slice(&4096u64.to_le_bytes());
        wire[32..40].copy_from_slice(&0x10000u64.to_le_bytes());
        let bind =
            |wire: &[u8; 80]| Bind::read(wire, &vm, &gem, GtPlatform::Battlemage).map(|_| ());
        let mut long = wire;
        long[24..32].copy_from_slice(&8192u64.to_le_bytes());
        assert!(gem.object(handle).unwrap().madvise_purgeable(true));
        assert_eq!(bind(&wire), Err(FsError::Busy));
        assert_eq!(bind(&long), Err(FsError::InvalidData));
        assert!(gem.object(handle).unwrap().madvise_purgeable(false));
        assert_eq!(bind(&wire), Ok(()));
        assert!(gem.object(handle).unwrap().madvise_purgeable(true));
        assert_eq!(gem.fixture_shrink_purgeable(), 4096);
        assert_eq!(bind(&wire), Err(FsError::InvalidData));
        gem.close(handle).unwrap();
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/gpu/intel_gpu_xe",
        smoke_xe_vm_bind_refuses_a_purgeable_object
    );

    /// A PREFETCH over a mapping of an object marked DONTNEED is EBUSY.
    /// Taking a part of that mapping away goes on working.
    fn smoke_xe_vm_prefetch_refuses_a_purgeable_object() -> TestResult {
        let gem = GemState::new();
        let handle = gem.create(8192, |_, _| Ok(())).unwrap();
        let mut state = State {
            mappings: narf_lib::tcb_arena::TcbVec::new(),
            active: narf_lib::tcb_arena::TcbVec::new(),
        };
        state.publish(
            [VmMapping {
                dumpable: false,
                dontneed: false,
                object: Some(gem.object(handle).unwrap()),
                va: 0x10000,
                offset: 0,
                length: 8192,
                writable: true,
                pat: 2,
            }]
            .into_iter()
            .collect(),
        );
        let change = |op| {
            [Bind {
                object: None,
                address: 0x11000,
                length: 4096,
                op,
                mapping: None,
                userptr: None,
                mirror: None,
                prefetch_region: 0,
                mirror_vma: None,
            }]
        };
        let left = |op| state.prepare(&change(op)).map(|left| left.len());
        assert_eq!(left(4), Ok(1));
        assert!(gem.object(handle).unwrap().madvise_purgeable(true));
        assert_eq!(left(4), Err(FsError::Busy));
        assert_eq!(left(1), Ok(1));
        drop(state);
        gem.close(handle).unwrap();
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/gpu/intel_gpu_xe",
        smoke_xe_vm_prefetch_refuses_a_purgeable_object
    );

    /// An execbuffer that names a purged object is EFAULT; one that is only
    /// DONTNEED still has its pages and is built.
    fn smoke_execbuffer_refuses_a_purged_object() -> TestResult {
        use crate::intel_gpu_exec::{ExecObject, ExecRequest};
        let gem = GemState::new();
        let handle = gem.create(4096, |_, _| Ok(())).unwrap();
        // The error of building the batch, which holds the object meanwhile.
        let build = || {
            ExecRequest {
                context_id: 0,
                ring: 0,
                no_preempt: false,
                batch_va: 0x10000,
                batch_len: 4096,
                objects: alloc::vec![ExecObject {
                    object: gem.object(handle).unwrap(),
                    va: 0x10000,
                    writable: true,
                    asynchronous: false,
                    capture: false,
                }],
            }
            .prepare_for_gt(GtPlatform::Battlemage)
            .err()
        };
        assert!(gem.object(handle).unwrap().madvise_purgeable(true));
        assert_eq!(build(), None);
        assert_eq!(gem.fixture_shrink_purgeable(), 4096);
        assert_eq!(build(), Some(FsError::BadAddress));
        gem.close(handle).unwrap();
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/gpu/intel_gpu_xe",
        smoke_execbuffer_refuses_a_purged_object
    );

    /// A read-only object takes no writable GPU page: the Xe VM's tables,
    /// the fault service's rebind into them and the i915 execbuffer's
    /// private tables refuse one (EINVAL), and each maps it read-only.
    fn smoke_batch_tables_map_read_only_objects_read_only() -> TestResult {
        use crate::intel_gpu_exec::{ExecObject, ExecRequest, ResidentBatch};
        use narf_memory::address_space::UserPagePin;
        let platform = GtPlatform::Battlemage;
        let frame = narf_memory::alloc_frame().unwrap();
        // SAFETY: this test owns the frame until after the pin drops.
        let pin = unsafe { UserPagePin::retain_ram(frame.start_address()) };
        let object = GemObject::from_userptr_pins(alloc::vec![pin].into(), true).unwrap();
        let mapping = |writable| VmMapping {
            dumpable: false,
            dontneed: false,
            object: Some(object.clone()),
            va: 0x10000,
            offset: 0,
            length: 4096,
            writable,
            pat: 2,
        };
        assert_eq!(
            ResidentBatch::from_vm(platform, &[mapping(true)], None, false, None).err(),
            Some(FsError::InvalidData)
        );
        let mut batch =
            ResidentBatch::from_vm(platform, &[mapping(false)], None, false, None).unwrap();
        batch.set_fault_vm(1, false);
        let completion = narf_lib::tcb_arena::TcbArc::new(CompletionFence::new());
        assert_eq!(
            batch.fault_map(&[mapping(true)], &completion),
            Err(FsError::InvalidData)
        );
        assert!(batch.fault_map(&[mapping(false)], &completion).is_ok());
        let request = |writable| ExecRequest {
            context_id: 0,
            ring: 0,
            no_preempt: false,
            batch_va: 0x10000,
            batch_len: 4096,
            objects: alloc::vec![ExecObject {
                object: object.clone(),
                va: 0x10000,
                writable,
                asynchronous: false,
                capture: false,
            }],
        };
        assert_eq!(
            request(true).validate_for_gt(platform),
            Err(FsError::InvalidData)
        );
        assert_eq!(
            request(true).prepare_for_gt(platform).err(),
            Some(FsError::InvalidData)
        );
        assert_eq!(request(false).validate_for_gt(platform), Ok(()));
        assert!(request(false).prepare_for_gt(platform).is_ok());
        drop((batch, object));
        narf_memory::free_frame(frame);
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/gpu/intel_gpu_xe",
        smoke_batch_tables_map_read_only_objects_read_only
    );
}
