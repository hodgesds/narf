// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The mappings that processes make of Intel GEM objects.
//!
//! An `mmap` takes no page. The first access does, as in Linux v7.4
//! (`i915_gem_mman.c::vm_fault_cpu` and `vm_fault_gtt`, `xe_bo.c::xe_bo_cpu_fault`),
//! and one after a purge or a move asks again: a purged object is SIGBUS, one that
//! moved shows its new pages. The first access also brings in the pages around it.
//! Linux maps the whole of an i915 object with its first fault; here it is as many
//! pages as one page table has, so that a fault does not take long.

use super::{cpu_mapping, GemObject, PAGE};
use core::ops::Deref;
use core::sync::atomic::Ordering;
use narf_filesystem::ioctl_domain::{enter_instance, scope_future, shared_file};
use narf_filesystem::{
    FileOps, FsError, FsFuture, MmapFaultPolicy, MmapObject, MmapVmFlags, Mode, Stat,
};
use narf_lib::id::DomainId;
use narf_lib::tcb_arena::TcbArc;

/// The pages that one fault brings in.
const AROUND: u64 = 512;
/// How long a fault waits before it looks again at an object that moves, in
/// milliseconds.
const MOVE_WAIT_MS: u64 = 1;

/// A reference to an object that is no use of its pages by itself: a handle, a
/// dma-buf file, a mapping. Whoever wants the pages through one takes a reference of
/// its own first ([`Self::share`]). So reclaim purges an object that has no other
/// references ([`GemObject::only_held`]).
#[derive(Debug)]
pub(crate) struct HeldRef(TcbArc<GemObject>);

impl HeldRef {
    pub(crate) fn new(object: TcbArc<GemObject>) -> Self {
        object.held_refs.fetch_add(1, Ordering::AcqRel);
        Self(object)
    }

    pub(crate) fn share(&self) -> TcbArc<GemObject> {
        self.0.clone()
    }
}

impl Deref for HeldRef {
    type Target = TcbArc<GemObject>;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl Drop for HeldRef {
    fn drop(&mut self) {
        self.0.held_refs.fetch_sub(1, Ordering::AcqRel);
    }
}

/// The reference that a dma-buf has to its object. An Xe one is needed as long as
/// that lives, whatever a VM advises (`xe_gem_prime_export`, `xe_dma_buf_release`).
#[derive(Debug)]
pub(crate) struct ExportRef(HeldRef);

impl ExportRef {
    pub(crate) fn new(object: TcbArc<GemObject>) -> Self {
        if object.xe.load(Ordering::Acquire) {
            object.willneed_get(&object.backing.lock());
        }
        Self(HeldRef::new(object))
    }
}

impl Deref for ExportRef {
    type Target = HeldRef;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl Drop for ExportRef {
    fn drop(&mut self) {
        if self.xe.load(Ordering::Acquire) {
            self.willneed_put(&self.backing.lock());
        }
    }
}

/// An object as the file that serves the faults of a mapping. It lies there at the
/// offset that it has in the mapped file.
struct ObjectMapping {
    /// Taken by the drop alone.
    object: Option<HeldRef>,
    identity: usize,
    start: u64,
    end: u64,
}

impl ObjectMapping {
    /// Unsupported for an object that the CPU does not reach. Any other never moves
    /// to where it would not, as long as this lives ([`GemObject::cpu_mapped`]).
    fn new(object: &TcbArc<GemObject>, start: u64) -> Result<Self, FsError> {
        let end = start.checked_add(object.size).ok_or(FsError::InvalidData)?;
        let mapping = Self {
            object: Some(HeldRef::new(object.clone())),
            identity: core::ptr::from_ref::<GemObject>(object) as usize,
            start,
            end,
        };
        let backing = object.backing.lock();
        object.cpu_maps.fetch_add(1, Ordering::AcqRel);
        let reachable = !object.is_gpu_only();
        drop(backing);
        if reachable {
            Ok(mapping)
        } else {
            Err(FsError::Unsupported)
        }
    }

    async fn fault(&self, offset: u64) -> Result<u64, FsError> {
        let object = self.object.as_deref().ok_or(FsError::BadAddress)?;
        let within = offset
            .checked_sub(self.start)
            .filter(|within| *within < object.size)
            .ok_or(FsError::BadAddress)?;
        GemObject::fault(object, (within / PAGE) as usize).await
    }
}

impl Drop for ObjectMapping {
    fn drop(&mut self) {
        // This can be the last reference, and the object has memory of the driver's
        // domain.
        let _instance = enter_instance(DomainId::DRIVER_2);
        if let Some(object) = self.object.take() {
            object.cpu_maps.fetch_sub(1, Ordering::AcqRel);
        }
    }
}

impl FileOps for ObjectMapping {
    fn read<'a>(&'a self, _offset: u64, _buf: &'a mut [u8]) -> FsFuture<'a, usize> {
        alloc::boxed::Box::pin(async { Err(FsError::InvalidData) })
    }

    fn write<'a>(&'a self, _offset: u64, _buf: &'a [u8]) -> FsFuture<'a, usize> {
        alloc::boxed::Box::pin(async { Err(FsError::InvalidData) })
    }

    fn stat(&self) -> Stat {
        Stat {
            size: self.end,
            blocks: 0,
            mode: Mode::FILE_RW,
            mtime_cycles: 0,
        }
    }

    fn mmap_backing_identity(&self) -> usize {
        self.identity
    }

    fn supports_mmap_fault(&self) -> bool {
        true
    }

    fn mmap_fault_policy(&self) -> MmapFaultPolicy {
        MmapFaultPolicy {
            around: AROUND,
            // __GFP_RETRY_MAYFAIL (shmem_sg_alloc_table, ttm_pool_alloc).
            kill: false,
        }
    }

    fn mmap_fault_async<'a>(&'a self, offset: u64) -> FsFuture<'a, u64> {
        let _instance = enter_instance(DomainId::DRIVER_2);
        let fault = alloc::boxed::Box::pin(self.fault(offset));
        scope_future(DomainId::DRIVER_2, fault)
    }
}

impl GemObject {
    /// The CPU frame of `page` for a fault, with one alias of it counted. An object
    /// that nothing has used yet gets its pages, and one that moves is waited for.
    async fn fault(this: &TcbArc<Self>, page: usize) -> Result<u64, FsError> {
        loop {
            // i915 still maps the pages of a DONTNEED object (`vm_fault_cpu`), Xe
            // does not (`xe_bo_cpu_fault`).
            if this.is_purged() || this.check_share().is_err() {
                return Err(FsError::BadAddress);
            }
            this.populate().await?;
            if narf_filesystem::killable::operation_owner() != 0 {
                // The task was killed, so nobody would take the alias.
                return Err(FsError::Interrupted);
            }
            match cpu_mapping::fault(this, page) {
                Err(FsError::WouldBlock | FsError::Busy) => {
                    narf_time::sleep_ms(MOVE_WAIT_MS).await;
                }
                result => return result,
            }
        }
    }

    /// What an `mmap` of `len` bytes of `this` from `within` shows
    /// (`i915_gem_mmap`, `xe_gem_object_mmap`). The object lies at `start` in the
    /// mapped file. It takes no page.
    pub(crate) fn mmap_object(
        this: &TcbArc<Self>,
        start: u64,
        within: u64,
        len: usize,
    ) -> Result<MmapObject, FsError> {
        if this.private_staging {
            return Err(FsError::Unsupported);
        }
        if len == 0 || within % PAGE != 0 {
            return Err(FsError::InvalidData);
        }
        this.bounds(within, len)?;
        this.check_share()?;
        cpu_mapping::provide()?;
        let mapping = ObjectMapping::new(this, start)?;
        // System pages map as what they are, also where the mapping combines.
        let combined = this.is_vram() || this.preferred_vram() || this.is_wc();
        Ok(MmapObject {
            // The syscall layer keeps it after the instance scope has closed.
            file: shared_file(mapping),
            memory_type: if combined {
                narf_memory::MemoryType::WriteCombining
            } else {
                narf_memory::MemoryType::WriteBack
            },
            vm_flags: MmapVmFlags {
                dont_dump: true,
                dont_expand: true,
                io: true,
                pfn_map: true,
                ..MmapVmFlags::default()
            },
        })
    }
}

#[cfg(feature = "kernel-test")]
#[path = "intel_gpu_gem_mapping_tests.rs"]
mod tests;
