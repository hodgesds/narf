// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.
// Modified 2026-12-26: separate Intel CPU backing from requester DMA addresses.

//! Intel softpin execbuffer admission and immutable PPGTT residency.
//!
//! This layer copies hostile wire data, resolves this open's handles and
//! constructs a complete owned address space. It does not grant a hardware
//! queue: generation-specific GT setup, nonsecure context execution, terminal
//! completion and reset/loss ownership must precede queue publication.

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use narf_filesystem::{FsError, IoctlContext};

use crate::intel_gpu_gem::{GemObject, GemState};
use crate::intel_gpu_gt::GtPlatform;
use crate::intel_gpu_gtt::PteFormat;
use crate::intel_gpu_ppgtt::{FramePtMemory, Ppgtt, PpgttError, WalkOutcome};
use crate::intel_gpu_uapi::{self as abi, u32_at, u64_at};

const VA_SIZE: u64 = 1 << 48;
const PAGE: u64 = 4096;

#[path = "intel_gpu_vram_clear.rs"]
pub(crate) mod vram_clear;
pub(crate) use vram_clear::{prepare_smallbar_clear, prepare_system_ccs_clear, prepare_vram_clear};

#[path = "intel_gpu_copy.rs"]
pub mod copy;

#[derive(Debug)]
pub struct ExecObject {
    pub object: narf_lib::tcb_arena::TcbArc<GemObject>,
    pub va: u64,
    pub writable: bool,
    /// i915 EXEC_OBJECT_ASYNC: skip prior implicit GPU dependencies only.
    /// The terminal READ/WRITE reservation and mandatory publication remain.
    pub asynchronous: bool,
    /// i915 EXEC_OBJECT_CAPTURE: retained diagnostic payload selection only.
    pub capture: bool,
}

#[derive(Debug)]
pub struct ExecRequest {
    pub context_id: u32,
    /// Legacy ring/index plus BSD selector bits. The context resolves its
    /// engine-map index before interpreting legacy-only selector flags.
    pub ring: u32,
    /// Linux `I915_REQUEST_NOPREEMPT` for this request: set by the
    /// execbuffer path when an OA stream pinned this context with
    /// HOLD_PREEMPTION (Linux `intel_context_set_nopreempt` at stream
    /// enable; there is no per-execbuffer perf extension in the merged
    /// ABI). Carried into the `ResidentBatch`; the scheduler honors it
    /// in the GuC Policy preemption-timeout KLV.
    pub no_preempt: bool,
    pub batch_va: u64,
    pub batch_len: u64,
    pub objects: Vec<ExecObject>,
}

/// First qualified object-ASYNC profile: source Xe2 PAT2 is uncompressed,
/// two-way coherent WB. Other families require independent qualification.
pub(crate) fn object_async_profile(platform: GtPlatform) -> bool {
    platform == GtPlatform::Battlemage
}

impl ExecRequest {
    pub(crate) fn has_async(&self) -> bool {
        self.objects.iter().any(|entry| entry.asynchronous)
    }

    fn validate_storage(&self) -> Result<(), FsError> {
        let asynchronous = self.has_async();
        if self.objects.iter().any(|entry| {
            entry.object.is_vram()
                || entry.object.is_wc()
                || entry.object.vm_owner().is_some()
                // A foreign dma-buf is bound only through native Xe VM_BIND,
                // which maps its attachment first.
                || entry.object.is_imported()
                || (entry.writable && entry.object.is_read_only())
                || (asynchronous && entry.object.is_userptr())
        }) {
            return Err(FsError::InvalidData);
        }
        Ok(())
    }

    /// Check imports and the immutable profile before context finalization,
    /// dependency waits or any private page-table/reservation publication.
    pub(crate) fn validate_for_gt(&self, platform: GtPlatform) -> Result<(), FsError> {
        self.validate_storage()?;
        if self.has_async() && !object_async_profile(platform) {
            return Err(FsError::InvalidData);
        }
        Ok(())
    }

    pub fn prepare_user(
        &self,
        platform: GtPlatform,
    ) -> Result<crate::intel_gpu_user::UserBatch, FsError> {
        self.prepare_for_gt(platform)
            .map(crate::intel_gpu_user::UserBatch)
    }
    /// Freeze a validated request into one owned batch. Revalidate even when
    /// the request was constructed by a kernel caller rather than `read`.
    pub fn prepare(&self, format: PteFormat, pat_index: u8) -> Result<ResidentBatch, FsError> {
        self.prepare_inner(format, pat_index, 0, None)
    }

    /// System-memory WB leaves with the independently installed non-leaf
    /// policy, also used by PDP0/PTBP (xe_vm.c, xe_pat.c).
    pub fn prepare_for_gt(&self, platform: GtPlatform) -> Result<ResidentBatch, FsError> {
        let (format, pat, table_pat) = match platform {
            GtPlatform::Integrated(crate::intel_gpu::Generation::MeteorLake) => {
                (PteFormat::XeLpg, 3, 2)
            }
            // Gen9/Gen11 legacy PPAT: the leaf `pat` is an `i915_cache_level`
            // (`gen8_pte_encode`), and cached is the Linux default on
            // shared-LLC Gen9/Gen11 (`I915_CACHE_LLC` = 1 -> `PPAT_CACHED`).
            // The table policy is the legacy cached PDE (`PPAT_CACHED_PDE` = 0).
            // Gen9 selects the same encode (`gt/gen8_ppgtt.c`: `GRAPHICS_VER
            // >= 12` takes `gen12_pte_encode`, anything earlier takes
            // `gen8_pte_encode`).
            GtPlatform::Gen9(_) => (PteFormat::Gen8, 1, 0),
            GtPlatform::Gen11(_) => (PteFormat::Gen8, 1, 0),
            GtPlatform::Gen12(_) => (PteFormat::Gen12, 0, 0),
            _ if platform.is_dg2() => (PteFormat::Gen12, 0, 0),
            GtPlatform::Battlemage => (PteFormat::Xe2, 2, 2),
            _ if platform.is_headless_integrated() => (PteFormat::Xe2, 2, 2),
            _ => return Err(FsError::NotImplemented),
        };
        self.prepare_inner(format, pat, table_pat, Some(platform))
    }

    fn prepare_inner(
        &self,
        format: PteFormat,
        pat_index: u8,
        table_pat: u8,
        platform: Option<GtPlatform>,
    ) -> Result<ResidentBatch, FsError> {
        self.validate_storage()?;
        if self.has_async() && !platform.is_some_and(object_async_profile) {
            return Err(FsError::InvalidData);
        }
        // The VM's `vm->total`: 64 GiB on EHL/JSL, 48 bits elsewhere.
        let va_size = platform.map_or(VA_SIZE, GtPlatform::ppgtt_va_size);
        if self.objects.is_empty()
            || self.objects.iter().any(|entry| {
                entry.va < PAGE
                    || entry.va % PAGE != 0
                    || entry
                        .va
                        .checked_add(entry.object.size())
                        .is_none_or(|end| end > va_size - PAGE)
            })
        {
            return Err(FsError::InvalidData);
        }
        let end = self
            .batch_va
            .checked_add(self.batch_len)
            .ok_or(FsError::InvalidData)?;
        if self.batch_len == 0
            || self.batch_va % 8 != 0
            || self.batch_len % 8 != 0
            || end > va_size
            || !self.objects.iter().any(|entry| {
                self.batch_va >= entry.va
                    && entry
                        .va
                        .checked_add(entry.object.size())
                        .is_some_and(|limit| end <= limit)
            })
        {
            return Err(FsError::InvalidData);
        }
        let space = self.address_space_inner(format, pat_index, table_pat)?;
        if platform.is_some_and(|p| !space.within_dma_bits(p)) {
            return Err(FsError::InvalidData);
        }
        Ok(ResidentBatch {
            space,
            format,
            platform,
            no_preempt: self.no_preempt,
            address: self.batch_va,
            length: self.batch_len,
            user_fence: None,
            skip_batch: false,
            implicit_sync: true,
            parallel: None,
            fault_vm: None,
        })
    }

    /// Admit the modern no-relocation, fixed-placement subset. Rejection
    /// changes no object, VM or context and never writes an output offset.
    pub fn read(user: &dyn IoctlContext, address: u64, gem: &GemState) -> Result<Self, FsError> {
        ExecWire::read(user, address, false)?.resolve(gem)
    }

    /// i915_gem_execbuffer2_ioctl:3555 and i915_gem_do_execbuffer:3339 in
    /// their order: the argument checks and the exec-object copy
    /// (ExecWire::read), then the fences (parse_execbuf2_extensions,
    /// add_fence_array, the IN/SUBMIT sync_file), and only then the objects
    /// eb_lookup_vmas resolves.
    #[allow(dead_code)]
    pub(crate) fn read_submission(
        user: &dyn IoctlContext,
        address: u64,
        gem: &GemState,
        syncobjs: &narf_lib::sync::IrqSafeSpinLock<crate::drm::syncobj::SyncObjTable>,
    ) -> Result<(Self, crate::intel_gpu_exec_sync::SyncRequest), FsError> {
        let wire = ExecWire::read(user, address, true)?;
        let sync = crate::intel_gpu_exec_sync::SyncRequest::read(user, &wire.request, syncobjs)?;
        Ok((wire.resolve(gem)?, sync))
    }
}

/// The copied drm_i915_gem_execbuffer2 and its exec-object array: what
/// i915_gem_execbuffer2_ioctl hands i915_gem_do_execbuffer.
pub(crate) struct ExecWire {
    request: [u8; 64],
    objects: Vec<u8>,
}

impl ExecWire {
    /// i915_gem_execbuffer2_ioctl's check_buffer_count:3541 and
    /// i915_gem_check_execbuffer:2180 (each -EINVAL), the exec-object copy
    /// (-EFAULT), then i915_gem_do_execbuffer's first refusal: I915_EXEC_SECURE
    /// is -ENODEV on GRAPHICS_VER >= 11. No fence, handle or context is read.
    pub(crate) fn read(
        user: &dyn IoctlContext,
        address: u64,
        explicit: bool,
    ) -> Result<Self, FsError> {
        let mut request = [0; 64];
        user.read(address, &mut request)?;
        let count = u32_at(&request, 8) as usize;
        let flags = u64_at(&request, 40);
        // __I915_EXEC_ILLEGAL_FLAGS is every unknown bit, CONSTANTS_MASK and
        // RESOURCE_STREAMER. IS_PINNED only steers gen2 dispatch.
        let mut supported = 0x3f
            | abi::EXEC_BSD_MASK
            | abi::EXEC_SECURE
            | abi::EXEC_IS_PINNED
            | abi::EXEC_NO_RELOC
            | abi::EXEC_HANDLE_LUT
            | abi::EXEC_BATCH_FIRST;
        if explicit {
            supported |= abi::EXEC_FENCE_IN
                | abi::EXEC_FENCE_OUT
                | abi::EXEC_FENCE_ARRAY
                | abi::EXEC_FENCE_SUBMIT
                | abi::EXEC_USE_EXTENSIONS;
        }
        // DRI1 cliprects: FENCE_ARRAY and USE_EXTENSIONS reuse the fields.
        let cliprects = flags & (abi::EXEC_FENCE_ARRAY | abi::EXEC_USE_EXTENSIONS) == 0
            && (u32_at(&request, 28) != 0 || u64_at(&request, 32) != 0);
        // "UXA submitting garbage DR4, fixing up": 0xffffffff counts as 0.
        let dr4 = u32_at(&request, 24);
        // check_buffer_count refuses no buffers and counts past INT_MAX
        // (its LUT bound; otherwise the list is allocation-bound), then
        // i915_gem_check_execbuffer's illegal
        // flags, cliprects, DR1/DR4 and batch alignment. NARF also refuses
        // here what it cannot execute: relocations, and on the synchronous
        // kernel path fences. rsvd1's upper half is ignored, as
        // i915_gem_context_lookup takes a u32, and rsvd2 is read only by
        // the fence flags.
        if count == 0
            || count > i32::MAX as usize
            || flags & !supported != 0
            || flags & abi::EXEC_NO_RELOC == 0
            || cliprects
            || u32_at(&request, 20) != 0
            || (dr4 != 0 && dr4 != u32::MAX)
            || (u32_at(&request, 12) | u32_at(&request, 16)) % 8 != 0
        {
            return Err(FsError::InvalidData);
        }
        // kvmalloc_array's fallible allocation: a huge count is ENOMEM,
        // never an allocation-failure panic.
        let mut objects = Vec::new();
        objects
            .try_reserve_exact(count * 56)
            .map_err(|_| FsError::OutOfMemory)?;
        objects.resize(count * 56, 0);
        user.read(u64_at(&request, 0), &mut objects)?;
        if flags & abi::EXEC_SECURE != 0 {
            return Err(FsError::NoDevice);
        }
        Ok(Self { request, objects })
    }

    pub(crate) fn raw_request(&self) -> &[u8; 64] {
        &self.request
    }

    pub(crate) fn context_id(&self) -> u32 {
        u64_at(&self.request, 48) as u32
    }

    pub(crate) fn ring(&self) -> u32 {
        u64_at(&self.request, 40) as u32
    }

    pub(crate) fn resolve_ioctl(
        self,
        gem: &GemState,
        cmd: u32,
        user: &dyn IoctlContext,
        address: u64,
    ) -> Result<ExecRequest, FsError> {
        let report_dr4 = cmd == abi::GEM_EXECBUFFER2_WR && u32_at(&self.request, 24) == u32::MAX;
        let request = self.resolve(gem);
        // i915_gem_check_execbuffer normalizes UXA's DR4 sentinel. Only the
        // read/write ioctl returns that field to the caller.
        if report_dr4 {
            user.write(
                address.checked_add(24).ok_or(FsError::BadAddress)?,
                &0u32.to_le_bytes(),
            )?;
        }
        request
    }

    /// eb_lookup_vmas and the batch selection, after the fences.
    pub(crate) fn resolve(self, gem: &GemState) -> Result<ExecRequest, FsError> {
        let request = &self.request;
        let count = u32_at(request, 8) as usize;
        let start = u32_at(request, 12) as u64;
        let length = u32_at(request, 16) as u64;
        let flags = u64_at(request, 40);
        let mut handles = BTreeSet::new();
        let mut objects = Vec::new();
        objects
            .try_reserve_exact(count)
            .map_err(|_| FsError::OutOfMemory)?;
        for entry in self.objects.chunks_exact(56) {
            let handle = u32_at(entry, 0);
            let alignment = u64_at(entry, 16);
            let offset = u64_at(entry, 24);
            let object_flags = u64_at(entry, 32);
            let allowed = abi::OBJECT_WRITE
                | abi::OBJECT_SUPPORTS_48B
                | abi::OBJECT_PINNED
                | abi::OBJECT_ASYNC
                | abi::OBJECT_CAPTURE;
            if !handles.insert(handle)
                || u32_at(entry, 4) != 0
                || u64_at(entry, 8) != 0
                || object_flags & !allowed != 0
                || object_flags & abi::OBJECT_PINNED == 0
                || u64_at(entry, 40) != 0
                || u64_at(entry, 48) != 0
                || (alignment != 0 && (!alignment.is_power_of_two() || alignment < PAGE))
            {
                return Err(FsError::InvalidData);
            }
            let va = decanonicalize(offset)?;
            let object = gem.object(handle)?;
            let end = va.checked_add(object.size()).ok_or(FsError::InvalidData)?;
            if va < PAGE
                || va % PAGE != 0
                || (alignment != 0 && va % alignment != 0)
                || end > VA_SIZE - PAGE
                || (object_flags & abi::OBJECT_SUPPORTS_48B == 0 && end > 1 << 32)
            {
                return Err(FsError::InvalidData);
            }
            objects.push(ExecObject {
                object,
                va,
                writable: object_flags & abi::OBJECT_WRITE != 0,
                asynchronous: object_flags & abi::OBJECT_ASYNC != 0,
                capture: object_flags & abi::OBJECT_CAPTURE != 0,
            });
        }
        // Detect overlap without sorting the original residency order: batch
        // selection is defined by the first/last element of that original list.
        let mut ranges = Vec::new();
        ranges
            .try_reserve_exact(objects.len())
            .map_err(|_| FsError::OutOfMemory)?;
        ranges.extend(
            objects
                .iter()
                .map(|entry| (entry.va, entry.va + entry.object.size())),
        );
        ranges.sort_unstable();
        if ranges.windows(2).any(|pair| pair[0].1 > pair[1].0) {
            return Err(FsError::InvalidData);
        }
        let batch_index = if flags & abi::EXEC_BATCH_FIRST != 0 {
            0
        } else {
            count - 1
        };
        let batch = &objects[batch_index];
        let batch_len = if length == 0 {
            batch
                .object
                .size()
                .checked_sub(start)
                .ok_or(FsError::InvalidData)?
        } else {
            length
        };
        if batch_len == 0
            || start
                .checked_add(batch_len)
                .is_none_or(|end| end > batch.object.size())
        {
            return Err(FsError::InvalidData);
        }
        Ok(ExecRequest {
            context_id: u64_at(request, 48) as u32,
            ring: (flags & (0x3f | abi::EXEC_BSD_MASK)) as u32,
            // Set by the execbuffer path after the HOLD_PREEMPTION check;
            // resolution alone cannot see the pin namespace.
            no_preempt: false,
            batch_va: batch.va + start,
            batch_len,
            objects,
        })
    }
}

impl ExecRequest {
    /// Build private tables without touching any engine or existing VM. A
    /// failed build drops all table pages; successful ownership includes all
    /// leaf objects and survives GEM_CLOSE or the submitting fd's destruction.
    pub fn address_space(&self, format: PteFormat, pat_index: u8) -> Result<AddressSpace, FsError> {
        if self.has_async() {
            return Err(FsError::InvalidData); // this entry has no qualified GT profile
        }
        self.address_space_inner(format, pat_index, 0)
    }

    fn address_space_inner(
        &self,
        format: PteFormat,
        pat_index: u8,
        table_pat: u8,
    ) -> Result<AddressSpace, FsError> {
        self.validate_storage()?;
        let mut memory = FramePtMemory::new();
        let tables = Ppgtt::with_root_level(
            &mut memory,
            format,
            table_pat,
            if format == PteFormat::Xe2 { 4 } else { 3 },
        )
        .map_err(map_error)?;
        let mut space = AddressSpace {
            tables: Some(tables),
            memory,
            objects: Vec::new(),
            asynchronous: Vec::new(),
            dumpable: Vec::new(),
            dma_leaves: BTreeMap::new(),
            dma_mappings: Vec::new(),
        };
        space
            .dumpable
            .try_reserve_exact(self.objects.iter().filter(|entry| entry.capture).count())
            .map_err(|_| FsError::OutOfMemory)?;
        for entry in &self.objects {
            // A purged object has no pages to bind (i915_vma_pin: EFAULT).
            if entry.object.is_purged() {
                return Err(FsError::BadAddress);
            }
            // Compatibility owns a separate private VM and uses one WB host
            // PAT for every leaf. Shared Xe handles retain explicit native
            // cache placement and optional VM ownership; passing a handle
            // through softpin cannot grant a different VM or cache policy.
            if entry.object.is_vram()
                || entry.object.is_wc()
                || entry.object.vm_owner().is_some()
                || entry.object.is_imported()
            {
                return Err(FsError::InvalidData);
            }
            space.objects.push((entry.object.clone(), entry.writable));
            space.asynchronous.push(entry.asynchronous);
            if entry.capture {
                space.dumpable.push(VmMapping {
                    object: Some(entry.object.clone()),
                    va: entry.va,
                    offset: 0,
                    length: entry.object.size(),
                    writable: entry.writable,
                    pat: pat_index,
                    dumpable: true,
                });
            }
            space
                .tables
                .as_mut()
                .expect("owned tables")
                .map_pages_with_pat(
                    &mut space.memory,
                    entry.va,
                    entry.object.page_list()?.into_iter(),
                    pat_index,
                    entry.writable,
                )
                .map_err(map_error)?;
        }
        Ok(space)
    }
}

/// Tables and leaf objects move together into the hardware request. The
/// engine may release them only after verified completion or a proven reset.
#[derive(Debug)]
pub struct ResidentBatch {
    space: AddressSpace,
    format: PteFormat,
    platform: Option<GtPlatform>,
    /// HOLD_PREEMPTION hold on the submitting i915 context (see
    /// `ExecRequest::no_preempt`); native Xe batches leave it clear and
    /// carry the OA NO_PREEMPT override on the claimed queue instead.
    no_preempt: bool,
    address: u64,
    length: u64,
    user_fence: Option<(u64, u64)>,
    skip_batch: bool,
    implicit_sync: bool,
    /// All lanes share this owned immutable VM graph. Lane zero retains
    /// the ordinary address; children are copied before any wait.
    parallel: Option<Vec<u64>>,
    /// The job of a VM with an ASID (`narf.intel.svm=1` on a USM device).
    fault_vm: Option<FaultVm>,
}

/// A job's VM as the GPU page-fault service sees it: the ASID its LRC
/// carries (`CTX_ASID`), whether unmapped pages read scratch, and the bytes
/// its tables map against the 512 MiB job budget.
#[derive(Clone, Copy, Debug)]
struct FaultVm {
    asid: u32,
    scratch: bool,
    bytes: u64,
}

#[derive(Clone, Debug)]
pub(crate) struct VmMapping {
    pub object: Option<narf_lib::tcb_arena::TcbArc<GemObject>>,
    pub va: u64,
    pub offset: u64,
    pub length: u64,
    pub writable: bool,
    pub pat: u8,
    /// DRM_XE_VM_BIND_FLAG_DUMPABLE; copied with every split/replacement.
    pub dumpable: bool,
}

/// Whether `[address, address + size)` is fully covered by writable VM
/// mappings. The exec path uses this to fail closed before submitting a
/// batch whose OA query sampler would write its report outside the
/// context's resident-writable VM (the MI write would otherwise fault
/// the batch on the GPU). Coverage is computed over the mappings that
/// overlap the range, walked in VA order, so a range spanning several
/// mappings is handled; a read-only mapping does not cover (the query
/// writes the report).
pub(crate) fn mappings_cover(mappings: &[VmMapping], address: u64, size: u64) -> bool {
    mappings_cover_any(mappings, address, size, true)
}

pub(crate) fn mappings_cover_any(
    mappings: &[VmMapping],
    address: u64,
    size: u64,
    writable_only: bool,
) -> bool {
    if size == 0 {
        return false;
    }
    let Some(end) = address.checked_add(size) else {
        return false;
    };
    let mut spans: Vec<(u64, u64)> = Vec::new();
    for m in mappings {
        if writable_only && !m.writable {
            continue;
        }
        let Some(m_end) = m.va.checked_add(m.length) else {
            continue;
        };
        if m.va < end && address < m_end {
            spans.push((m.va.max(address), m_end.min(end)));
        }
    }
    spans.sort_unstable();
    let mut covered = address;
    for (start, span_end) in spans {
        if start > covered {
            return false;
        }
        covered = covered.max(span_end);
        if covered >= end {
            return true;
        }
    }
    covered >= end
}

pub(crate) struct DiagnosticVm<'a> {
    pub address: u64,
    pub length: u64,
    pub root: u64,
    pub flags: u32,
    pub memory: &'a FramePtMemory,
    pub mappings: &'a [VmMapping],
}

impl ResidentBatch {
    pub(crate) fn from_vm(
        platform: GtPlatform,
        mappings: &[VmMapping],
        address: Option<u64>,
        scratch: bool,
        user_fence: Option<(u64, u64)>,
    ) -> Result<Self, FsError> {
        let (format, leaf_pat, table_pat) = match platform {
            GtPlatform::Integrated(crate::intel_gpu::Generation::MeteorLake) => {
                (PteFormat::XeLpg, 3, 2)
            }
            // Gen9/Gen11 legacy PPAT (see `prepare_for_gt`): leaf 1 is
            // `I915_CACHE_LLC` -> `PPAT_CACHED`; table policy 0 is the
            // legacy cached PDE (`PPAT_CACHED_PDE`).
            GtPlatform::Gen9(_) => (PteFormat::Gen8, 1, 0),
            GtPlatform::Gen11(_) => (PteFormat::Gen8, 1, 0),
            GtPlatform::Gen12(_) => (PteFormat::Gen12, 0, 0),
            _ if platform.is_dg2() => (PteFormat::Gen12, 0, 0),
            GtPlatform::Battlemage => (PteFormat::Xe2, 2, 2),
            _ if platform.is_headless_integrated() => (PteFormat::Xe2, 2, 2),
            _ => return Err(FsError::NotImplemented),
        };
        let mut bytes = 0u64;
        for m in mappings {
            if m.va % PAGE != 0
                || m.length == 0
                || m.length % PAGE != 0
                || m.offset % PAGE != 0
                || m.va.checked_add(m.length).is_none_or(|end| end > VA_SIZE)
            {
                return Err(FsError::InvalidData);
            }
            if let Some(object) = &m.object {
                if m.offset
                    .checked_add(m.length)
                    .is_none_or(|end| end > object.size())
                    || (m.writable && object.is_read_only())
                {
                    return Err(FsError::InvalidData);
                }
                // Only DG1 among the Gen12 parts has local memory; its 4 KiB
                // pages map with GEN12_PPGTT_PTE_LM.
                let dg1 = platform == GtPlatform::Gen12(crate::intel_gpu_gt::Gen12Platform::Dg1);
                if ((platform.is_gen12() && !dg1) || platform.is_headless_integrated())
                    && object.is_vram()
                {
                    return Err(FsError::InvalidData);
                }
                if object.is_vram()
                    && object.vram_page_size() == 65536
                    && (!platform.is_dg2() || (m.va | m.offset | m.length) & 65535 != 0)
                {
                    return Err(FsError::InvalidData);
                }
            }
            if m.object.is_some() || !scratch {
                bytes = bytes.checked_add(m.length).ok_or(FsError::OutOfMemory)?;
            }
        }
        if bytes > 512 * 1024 * 1024 {
            return Err(FsError::OutOfMemory);
        }
        let length = if let Some(address) = address {
            if address & 7 != 0 {
                return Err(FsError::InvalidData);
            }
            let batch = mappings
                .iter()
                .find(|m| m.object.is_some() && address >= m.va && address < m.va + m.length)
                .ok_or(FsError::InvalidData)?;
            batch.va + batch.length - address
        } else {
            0
        };
        if let Some((addr, _)) = user_fence {
            if addr & 7 != 0
                || mappings.iter().any(|m| {
                    m.object.as_ref().is_some_and(|o| o.is_gpu_only())
                        && addr >= m.va
                        && addr < m.va + m.length
                })
                || !mappings.iter().any(|m| {
                    m.object.is_some()
                        && m.writable
                        && addr >= m.va
                        && addr
                            .checked_add(8)
                            .is_some_and(|end| end <= m.va + m.length)
                })
            {
                return Err(FsError::InvalidData);
            }
        }
        let mut memory = FramePtMemory::new();
        let tables = if scratch {
            Ppgtt::with_scratch_root_level(
                &mut memory,
                format,
                table_pat,
                leaf_pat,
                platform.ppgtt_root_level(),
            )
        } else {
            Ppgtt::with_root_level(
                &mut memory,
                format,
                table_pat,
                if format == PteFormat::Xe2 { 4 } else { 3 },
            )
        }
        .map_err(map_error)?;
        let mut space = AddressSpace {
            tables: Some(tables),
            memory,
            objects: Vec::new(),
            asynchronous: Vec::new(),
            dumpable: Vec::new(),
            dma_leaves: BTreeMap::new(),
            dma_mappings: Vec::new(),
        };
        space
            .dumpable
            .try_reserve_exact(mappings.iter().filter(|m| m.dumpable).count())
            .map_err(|_| FsError::OutOfMemory)?;
        space
            .dumpable
            .extend(mappings.iter().filter(|m| m.dumpable).cloned());
        // Residency dedup by object identity: a set, not a linear scan
        // per mapping (O(n^2) at the mapping bound).
        let mut resident: BTreeSet<usize> = BTreeSet::new();
        for mapping in mappings {
            if let Some(object) = &mapping.object {
                if resident.insert(&**object as *const _ as usize) {
                    space.objects.push((object.clone(), mapping.writable));
                } else if let Some((_, writable)) = space
                    .objects
                    .iter_mut()
                    .find(|(old, _)| narf_lib::tcb_arena::TcbArc::ptr_eq(old, object))
                {
                    *writable |= mapping.writable;
                }
                // The tables are allocated while this is walked.
                let list = object.page_list()?;
                let pages = || {
                    list.iter()
                        .copied()
                        .skip((mapping.offset / PAGE) as usize)
                        .take((mapping.length / PAGE) as usize)
                };
                let mapped = if object.is_vram() {
                    let mut mapped = 0u64;
                    for (i, phys) in pages().enumerate() {
                        mapped += 1;
                        let tables = space.tables.as_mut().expect("owned tables");
                        let va = mapping.va + i as u64 * PAGE;
                        if object.vram_page_size() == 65536 {
                            if i % 16 != 0 {
                                continue;
                            }
                            tables.map_device_64k_with_pat(
                                &mut space.memory,
                                va,
                                phys,
                                mapping.pat,
                                mapping.writable,
                            )
                        } else {
                            tables.map_device_with_pat(
                                &mut space.memory,
                                va,
                                phys,
                                mapping.pat,
                                mapping.writable,
                            )
                        }
                        .map_err(map_error)?;
                    }
                    mapped
                } else {
                    space
                        .tables
                        .as_mut()
                        .expect("owned tables")
                        .map_pages_with_pat(
                            &mut space.memory,
                            mapping.va,
                            pages(),
                            mapping.pat,
                            mapping.writable,
                        )
                        .map_err(map_error)?
                };
                // A foreign import whose exporter moved since its pages were
                // installed has none: never submit tables with holes. The
                // exec maps it again and retries (`intel_gpu_prime`).
                if object.is_imported() && mapped != mapping.length / PAGE {
                    return Err(FsError::WouldBlock);
                }
            } else if !scratch {
                space
                    .tables
                    .as_mut()
                    .expect("owned tables")
                    .map_null_pages(
                        &mut space.memory,
                        mapping.va,
                        mapping.length / PAGE,
                        mapping.pat,
                    )
                    .map_err(map_error)?;
            }
        }
        if !space.within_dma_bits(platform) {
            return Err(FsError::InvalidData);
        }
        Ok(Self {
            space,
            format,
            platform: Some(platform),
            no_preempt: false,
            address: address.unwrap_or(0),
            length,
            user_fence,
            skip_batch: address.is_none(),
            implicit_sync: false,
            parallel: None,
            fault_vm: None,
        })
    }

    pub(crate) fn from_vm_parallel(
        platform: GtPlatform,
        mappings: &[VmMapping],
        addresses: Option<&[u64]>,
        width: usize,
        scratch: bool,
        user_fence: Option<(u64, u64)>,
    ) -> Result<Self, FsError> {
        if !(2..=crate::intel_gpu_user::MAX_PARALLEL_WIDTH).contains(&width)
            || addresses.is_some_and(|a| a.len() != width)
        {
            return Err(FsError::InvalidData);
        }
        if let Some(addresses) = addresses {
            for &address in &addresses[1..] {
                if address & 7 != 0
                    || !mappings.iter().any(|m| {
                        m.object.is_some()
                            && address
                                .checked_sub(m.va)
                                .is_some_and(|delta| delta < m.length)
                    })
                {
                    return Err(FsError::InvalidData);
                }
            }
        }
        let mut children = Vec::new();
        children
            .try_reserve_exact(width - 1)
            .map_err(|_| FsError::OutOfMemory)?;
        if let Some(addresses) = addresses {
            children.extend_from_slice(&addresses[1..]);
        } else {
            children.resize(width - 1, 0);
        }
        let mut batch = Self::from_vm(
            platform,
            mappings,
            addresses.map(|a| a[0]),
            scratch,
            user_fence,
        )?;
        batch.parallel = Some(children);
        Ok(batch)
    }
    pub(crate) fn parallel(&self) -> Option<&[u64]> {
        self.parallel.as_deref()
    }

    /// Tag the job with its VM's ASID (`xe_lrc_init`'s `CTX_ASID`), built
    /// from `mappings` on a VM with `scratch` pages; 0 leaves it untagged.
    pub(crate) fn set_fault_vm(&mut self, asid: u32, scratch: bool, mappings: &[VmMapping]) {
        if asid == 0 {
            return;
        }
        let bytes = mappings
            .iter()
            .filter(|m| m.object.is_some() || !scratch)
            .map(|m| m.length)
            .fold(0, u64::saturating_add);
        self.fault_vm = Some(FaultVm {
            asid,
            scratch,
            bytes,
        });
    }

    /// The ASID the job's LRC carries, or 0 for none.
    pub(crate) fn asid(&self) -> u32 {
        self.fault_vm.map_or(0, |vm| vm.asid)
    }

    /// The GPU page-fault service's rebind of `mappings` into this job's
    /// tables, which a running job may be walking (`xe_vma_rebind`,
    /// `xe_svm_range_bind`): each page is bound with [`Ppgtt::rebind`], which
    /// never frees a table, and each object is retained, and reserved for
    /// the job's `completion` as at submission, before any of its pages is
    /// written, so the job keeps every page it can reach until it retires and
    /// no eviction moves one meanwhile. Returns whether any leaf changed; the
    /// caller publishes the tables and invalidates the TLB before the GPU
    /// retries. The job budget still holds: past 512 MiB of mapped bytes is
    /// ENOMEM.
    pub(crate) fn fault_map(
        &mut self,
        mappings: &[VmMapping],
        completion: &narf_lib::tcb_arena::TcbArc<crate::intel_gpu_fence::CompletionFence>,
    ) -> Result<bool, FsError> {
        let mut vm = self.fault_vm.ok_or(FsError::InvalidData)?;
        let platform = self.platform.ok_or(FsError::InvalidData)?;
        let bits = platform.physical_bits();
        let mut changed = false;
        for m in mappings {
            if m.va % PAGE != 0
                || m.length == 0
                || m.length % PAGE != 0
                || m.offset % PAGE != 0
                || m.va.checked_add(m.length).is_none_or(|end| end > VA_SIZE)
            {
                return Err(FsError::InvalidData);
            }
            let counted = m.object.is_some() || !vm.scratch;
            if counted
                && vm
                    .bytes
                    .checked_add(m.length)
                    .is_none_or(|bytes| bytes > 512 * 1024 * 1024)
            {
                return Err(FsError::OutOfMemory);
            }
            let mut written = 0u64;
            if let Some(object) = &m.object {
                if let Some(dma) = self.space.memory.requester().cloned() {
                    self.space.map_object(object, &dma)?;
                }
                // A 64 KiB VRAM page (DG2 only, no USM) is never rebound in
                // place, nor VRAM on an iGPU; every page must fit the DMA mask.
                if m.offset
                    .checked_add(m.length)
                    .is_none_or(|end| end > object.size())
                    || (m.writable && object.is_read_only())
                    || (object.is_vram()
                        && (object.vram_page_size() == 65536 || platform.is_headless_integrated()))
                    || object
                        .pages()
                        .skip((m.offset / PAGE) as usize)
                        .take((m.length / PAGE) as usize)
                        .any(|physical| {
                            self.space
                                .device_page(object, physical)
                                .is_none_or(|address| address >> bits != 0)
                        })
                {
                    return Err(FsError::InvalidData);
                }
                let reserve = if let Some((_, writable)) = self
                    .space
                    .objects
                    .iter_mut()
                    .find(|(old, _)| narf_lib::tcb_arena::TcbArc::ptr_eq(old, object))
                {
                    let upgrade = m.writable && !*writable;
                    *writable |= m.writable;
                    upgrade
                } else {
                    self.space
                        .objects
                        .try_reserve(1)
                        .map_err(|_| FsError::OutOfMemory)?;
                    self.space.objects.push((object.clone(), m.writable));
                    true
                };
                if reserve {
                    crate::intel_gpu_gem::reserve_gpu_explicit(
                        &[(object.clone(), m.writable)],
                        completion,
                    );
                }
                let mut pages = 0u64;
                for (i, phys) in object
                    .page_list()?
                    .into_iter()
                    .skip((m.offset / PAGE) as usize)
                    .take((m.length / PAGE) as usize)
                    .enumerate()
                {
                    pages += 1;
                    let phys = self
                        .space
                        .device_page(object, phys)
                        .ok_or(FsError::NoDevice)?;
                    let page = if object.is_vram() {
                        crate::intel_gpu_ppgtt::Rebind::Device(phys)
                    } else {
                        crate::intel_gpu_ppgtt::Rebind::System(phys)
                    };
                    let tables = self.space.tables.as_mut().expect("owned tables");
                    if tables
                        .rebind(
                            &mut self.space.memory,
                            m.va + i as u64 * PAGE,
                            page,
                            m.pat,
                            m.writable,
                        )
                        .map_err(map_error)?
                    {
                        written += 1;
                    }
                }
                // An import whose exporter moved has no pages: the GPU faults
                // again once it is mapped (`intel_gpu_prime`).
                if pages != m.length / PAGE {
                    return Err(FsError::WouldBlock);
                }
            } else if !vm.scratch {
                for page in 0..m.length / PAGE {
                    let tables = self.space.tables.as_mut().expect("owned tables");
                    if tables
                        .rebind(
                            &mut self.space.memory,
                            m.va + page * PAGE,
                            crate::intel_gpu_ppgtt::Rebind::Null,
                            m.pat,
                            true,
                        )
                        .map_err(map_error)?
                    {
                        written += 1;
                    }
                }
            }
            if counted {
                vm.bytes += written * PAGE;
                self.fault_vm = Some(vm);
            }
            changed |= written != 0;
        }
        if !self.space.within_dma_bits(platform) {
            return Err(FsError::InvalidData);
        }
        Ok(changed)
    }

    pub(crate) fn no_preempt(&self) -> bool {
        self.no_preempt
    }
    pub(crate) fn user_fence(&self) -> Option<(u64, u64)> {
        self.user_fence
    }
    pub(crate) fn skip_batch(&self) -> bool {
        self.skip_batch
    }
    pub fn format(&self) -> PteFormat {
        self.format
    }
    pub fn address(&self) -> u64 {
        self.address
    }
    pub fn length(&self) -> u64 {
        self.length
    }
    pub fn space(&self) -> &AddressSpace {
        &self.space
    }

    pub(crate) fn platform(&self) -> Option<GtPlatform> {
        self.platform
    }

    pub(crate) fn reserve(
        &self,
        completion: &narf_lib::tcb_arena::TcbArc<crate::intel_gpu_fence::CompletionFence>,
    ) -> Result<(), FsError> {
        if self.implicit_sync && self.space.asynchronous.iter().any(|value| *value) {
            crate::intel_gpu_gem::reserve_gpu_mixed(
                &self.space.objects,
                &self.space.asynchronous,
                completion,
            )
        } else if self.implicit_sync {
            crate::intel_gpu_gem::reserve_gpu(&self.space.objects, completion)
        } else {
            crate::intel_gpu_gem::reserve_gpu_explicit(&self.space.objects, completion);
            Ok(())
        }
    }

    /// Bind the complete private graph before root/context publication. This
    /// consumes its one binding opportunity; no live graph can be retargeted.
    pub(crate) fn prepare_dma(&mut self, dma: Option<narf_io::DmaDevice>) -> Result<(), FsError> {
        let Some(dma) = dma else {
            return if narf_io::iommu::mode().identity_dma_allowed() {
                Ok(())
            } else {
                Err(FsError::NoDevice)
            };
        };
        if let Some(old) = self.space.memory.requester() {
            let same_domain = match (old.iommu_domain(), dma.iommu_domain()) {
                (Some(old), Some(new)) => Arc::ptr_eq(old, new),
                (None, None) => narf_io::iommu::mode().identity_dma_allowed(),
                _ => false,
            };
            return if same_domain
                && old.dma_mask() == dma.dma_mask()
                && old.coherent_dma_mask() == dma.coherent_dma_mask()
                && old.coherence() == dma.coherence()
            {
                Ok(())
            } else {
                Err(FsError::InvalidData)
            };
        }
        let objects: Vec<_> = self
            .space
            .objects
            .iter()
            .map(|(object, _)| object.clone())
            .collect();
        for object in objects {
            self.space.map_object(&object, &dma)?;
        }
        self.space
            .memory
            .bind_requester(
                self.space.tables.as_mut().expect("owned tables"),
                &dma,
                &self.space.dma_leaves,
            )
            .map_err(map_error)?;
        if self
            .platform
            .is_some_and(|platform| !self.space.within_dma_bits(platform))
        {
            return Err(FsError::InvalidData);
        }
        Ok(())
    }

    /// Tables are private and immutable; CPU WB mappings therefore need a
    /// one-time clean, even on Xe-LPG's non-snooping table walker. The caller
    /// must also prevent writes to the leaf objects until terminal completion.
    pub(crate) fn publish_for_device(&self) -> bool {
        self.space.memory.publish_for_device()
            && self
                .space
                .objects
                .iter()
                .all(|(object, _)| object.publish_for_device())
    }

    /// The execution owns this immutable graph even after VM/GEM close.
    /// No VM mutex, allocation, device read or reservation wait is needed.
    pub(crate) fn diagnostic_vm(&self) -> DiagnosticVm<'_> {
        DiagnosticVm {
            address: self.address,
            length: self.length,
            root: self.space.root_phys(),
            flags: u32::from(self.skip_batch) | u32::from(self.parallel.is_some()) << 1,
            memory: &self.space.memory,
            mappings: &self.space.dumpable,
        }
    }

    /// Per-lane batch addresses (xe_sched_job_snapshot_capture), lane zero
    /// first; none for a batchless submission.
    pub(crate) fn diagnostic_batches(&self) -> impl Iterator<Item = u64> + '_ {
        (!self.skip_batch)
            .then_some(self.address)
            .into_iter()
            .chain(
                self.parallel
                    .iter()
                    .flatten()
                    .copied()
                    .filter(|_| !self.skip_batch),
            )
    }
}

/// Read-only ownership of the private kernel probe's code and result. Neither
/// object is installed in a GEM namespace, exported or mapped to userspace.
#[derive(Debug)]
pub struct PpgttProbeResult {
    code: narf_lib::tcb_arena::TcbArc<GemObject>,
    data: narf_lib::tcb_arena::TcbArc<GemObject>,
}

#[derive(Debug)]
pub struct PpgttProbeSubmission {
    pub context_id: u16,
    pub completion: narf_lib::tcb_arena::TcbArc<crate::intel_gpu_fence::CompletionFence>,
    pub result: PpgttProbeResult,
}

const PROBE_CODE: u64 = 0x1234_0000_0000;
const PROBE_DATA: u64 = 0x2345_0000_0000;
const PROBE_VALUE: u32 = 0x4e41_5246;
const PROBE_WORDS: [u32; 6] = [
    0x10000002, // MI_STORE_DATA_IMM, PPGTT, one dword (xe_mi_commands.h)
    (PROBE_DATA + 0x80) as u32,
    ((PROBE_DATA + 0x80) >> 32) as u32,
    PROBE_VALUE,
    0x05000000, // MI_BATCH_BUFFER_END
    0,
];

impl PpgttProbeResult {
    #[cfg(feature = "kernel-test")]
    pub(crate) fn weak_objects(&self) -> [narf_lib::tcb_arena::TcbWeak<GemObject>; 2] {
        [
            narf_lib::tcb_arena::TcbArc::downgrade(&self.code),
            narf_lib::tcb_arena::TcbArc::downgrade(&self.data),
        ]
    }

    pub(crate) fn prepare(platform: GtPlatform) -> Result<(ResidentBatch, Self), FsError> {
        let gem = GemState::new();
        let code = gem.object(gem.create(PAGE, |_, _| Ok(()))?)?;
        let data = gem.object(gem.create(PAGE, |_, _| Ok(()))?)?;
        for (i, word) in PROBE_WORDS.into_iter().enumerate() {
            code.write(i as u64 * 4, &word.to_le_bytes())?;
        }
        let batch = ExecRequest {
            ring: 0,
            context_id: 0,
            no_preempt: false,
            batch_va: PROBE_CODE,
            batch_len: PROBE_WORDS.len() as u64 * 4,
            objects: alloc::vec![
                ExecObject {
                    object: code.clone(),
                    va: PROBE_CODE,
                    writable: false,
                    asynchronous: false,
                    capture: false,
                },
                ExecObject {
                    object: data.clone(),
                    va: PROBE_DATA,
                    writable: true,
                    asynchronous: false,
                    capture: false,
                },
            ],
        }
        .prepare_for_gt(platform)?;
        Ok((batch, Self { code, data }))
    }

    /// Call after a successful terminal fence. Check the complete destination
    /// and unchanged code page, including all bytes outside the written word.
    pub fn verify(&self) -> Result<(), FsError> {
        let mut bytes = Vec::new();
        bytes
            .try_reserve_exact(PAGE as usize)
            .map_err(|_| FsError::OutOfMemory)?;
        bytes.resize(PAGE as usize, 0);
        self.data.read(0, &mut bytes)?;
        for (i, byte) in bytes.iter().enumerate() {
            let expected = if (0x80..0x84).contains(&i) {
                PROBE_VALUE.to_le_bytes()[i - 0x80]
            } else {
                0
            };
            if *byte != expected {
                return Err(FsError::InvalidData);
            }
        }
        self.code.read(0, &mut bytes)?;
        for (i, word) in bytes.chunks_exact(4).enumerate() {
            if u32::from_le_bytes(word.try_into().expect("dword"))
                != PROBE_WORDS.get(i).copied().unwrap_or(0)
            {
                return Err(FsError::InvalidData);
            }
        }
        Ok(())
    }
}

pub(crate) fn decanonicalize(address: u64) -> Result<u64, FsError> {
    let low = address & (VA_SIZE - 1);
    // Accept the canonical sign-extended representation or the zero-extended
    // 48-bit address. Reject arbitrary high bits rather than truncating them.
    let canonical = (((low << 16) as i64) >> 16) as u64;
    if address != low && address != canonical {
        return Err(FsError::InvalidData);
    }
    Ok(low)
}

fn map_error(error: PpgttError) -> FsError {
    match error {
        PpgttError::OutOfMemory => FsError::OutOfMemory,
        _ => FsError::InvalidData,
    }
}

#[derive(Debug)]
pub struct AddressSpace {
    tables: Option<Ppgtt>,
    memory: FramePtMemory,
    objects: Vec<(narf_lib::tcb_arena::TcbArc<GemObject>, bool)>,
    // Aligned with objects for compatibility; native Xe uses its existing
    // globally explicit path and leaves this empty.
    asynchronous: Vec<bool>,
    dumpable: Vec<VmMapping>,
    dma_leaves: BTreeMap<u64, u64>,
    dma_mappings: Vec<Arc<narf_io::sg::PageList>>,
}

impl AddressSpace {
    // The common PTE format admits more bits than the Gen12 PCI DMA mask.
    // Validate the entire owned graph before publishing its root to GuC.
    fn within_dma_bits(&self, platform: GtPlatform) -> bool {
        let bits = platform.physical_bits();
        let translated = narf_io::iommu::mode() == narf_io::iommu::IommuMode::PerDomain;
        // CPU physical backing is not limited by the requester's address mask.
        // Private unbound graphs are checked again after requester binding.
        ((translated && self.memory.requester().is_none()) || self.memory.addresses_fit(bits))
            && self.objects.iter().all(|(object, _)| {
                (!platform.is_gen12()
                    || platform == GtPlatform::Gen12(crate::intel_gpu_gt::Gen12Platform::Dg1)
                    || !object.is_vram())
                    && object.pages().all(|physical| {
                        if object.is_vram() || !translated {
                            physical >> bits == 0
                        } else if self.memory.requester().is_some() {
                            self.dma_leaves
                                .get(&physical)
                                .is_some_and(|address| address >> bits == 0)
                        } else {
                            true
                        }
                    })
            })
    }

    fn map_object(
        &mut self,
        object: &narf_lib::tcb_arena::TcbArc<GemObject>,
        dma: &narf_io::DmaDevice,
    ) -> Result<(), FsError> {
        if object.is_vram() {
            return Ok(());
        }
        let mapping = crate::intel_gpu_gem::GemObject::map_system_for_device(object, dma)?;
        for index in 0..mapping.page_count() {
            let physical = mapping.page(index).ok_or(FsError::BadAddress)?.raw();
            let address = mapping.dma_addr(index).ok_or(FsError::NoDevice)?;
            self.dma_leaves.entry(physical).or_insert(address);
        }
        self.dma_mappings.push(mapping);
        Ok(())
    }

    fn device_page(&self, object: &GemObject, physical: u64) -> Option<u64> {
        if object.is_vram() || self.memory.requester().is_none() {
            Some(physical)
        } else {
            self.dma_leaves.get(&physical).copied()
        }
    }

    /// CPU physical backing, for inspection only; hardware uses root_dma.
    pub fn root_phys(&self) -> u64 {
        self.memory.cpu_table_address(self.root_dma())
    }
    pub(crate) fn root_dma(&self) -> u64 {
        self.tables.as_ref().expect("owned tables").root_phys()
    }
    pub fn root_descriptor(&self) -> u64 {
        self.tables
            .as_ref()
            .expect("owned tables")
            .root_descriptor()
    }
    pub fn translate(&self, address: u64) -> Result<WalkOutcome, PpgttError> {
        self.tables
            .as_ref()
            .expect("owned tables")
            .translate(&self.memory, address)
    }
}

impl Drop for AddressSpace {
    fn drop(&mut self) {
        if let Some(tables) = self.tables.take() {
            tables.teardown(&mut self.memory);
        }
    }
}

#[cfg(any(test, feature = "kernel-test"))]
pub mod tests {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    fn smoke_intel_requester_graph_model_iommu_lifetime_and_fault_tables() -> TestResult {
        use narf_io::iommu::{self, Bdf, IommuPerms, PageTableFormat};
        use narf_io::iommu_model::ModelIommu;
        static MODEL: ModelIommu = ModelIommu::new(PageTableFormat::VtdSecondStage);
        if MODEL.install().is_err() {
            return TestResult::Fail("model IOMMU install");
        }
        let result = (|| -> Result<(), &'static str> {
            let object =
                GemObject::private_system(8192).map_err(|_| "frame allocator unavailable")?;
            let physical = object.pages().next().ok_or("system page")?;
            let retained = narf_lib::tcb_arena::TcbArc::downgrade(&object);
            let mappings = vec![VmMapping {
                object: Some(object.clone()),
                va: 0x100000,
                offset: 0,
                length: 8192,
                writable: true,
                pat: 0,
                dumpable: false,
            }];
            let platform = GtPlatform::Gen12(crate::intel_gpu_gt::Gen12Platform::TigerLake);
            let mut batch =
                ResidentBatch::from_vm(platform, &mappings, Some(0x100000), false, None)
                    .map_err(|_| "private graph")?;
            let cpu_root = batch.space().root_phys();
            let bdf = Bdf::new(0x71, 2, 0);
            let domain = iommu::default_domain(bdf).map_err(|_| "requester domain")?;
            let mut dma = narf_io::DmaDevice::coherent().with_iommu_domain(domain.clone());
            dma.dma_set_mask_and_coherent(narf_io::dma_bit_mask(39))
                .map_err(|_| "requester mask")?;
            batch
                .prepare_dma(Some(dma.clone()))
                .map_err(|_| "bind graph")?;
            let device_root = batch.space().root_dma();
            if device_root == cpu_root
                || batch.space().root_phys() != cpu_root
                || domain.translate(device_root) != Some((cpu_root, IommuPerms::READ_WRITE))
            {
                return Err("root did not separate CPU and requester views");
            }
            let leaf = match batch.space().translate(0x100000).map_err(|_| "GPU walk")? {
                WalkOutcome::Mapped(address) => address,
                _ => return Err("GPU leaf missing"),
            };
            if leaf == physical
                || domain.translate(leaf) != Some((physical, IommuPerms::READ_WRITE))
            {
                return Err("GEM leaf did not map through requester");
            }
            let count = domain.mapping_count();
            batch
                .prepare_dma(Some(dma.clone()))
                .map_err(|_| "same requester retry")?;
            if domain.mapping_count() != count {
                return Err("same requester remapped live graph");
            }
            let other_bdf = Bdf::new(0x70, 2, 0);
            let other = iommu::default_domain(other_bdf).map_err(|_| "other requester")?;
            if batch
                .prepare_dma(Some(
                    narf_io::DmaDevice::coherent().with_iommu_domain(other.clone()),
                ))
                .is_ok()
                || domain.mapping_count() != count
                || other.mapping_count() != 0
            {
                return Err("graph was retargeted to a foreign requester");
            }
            let old_tables = batch.space.memory.diagnostic_tables().len();
            batch.set_fault_vm(7, false, &mappings);
            let fault_object = GemObject::private_system(4096).map_err(|_| "fault backing")?;
            let fault_physical = fault_object.pages().next().ok_or("fault page")?;
            let completion =
                narf_lib::tcb_arena::TcbArc::new(crate::intel_gpu_fence::CompletionFence::new());
            batch
                .fault_map(
                    &[VmMapping {
                        object: Some(fault_object.clone()),
                        va: 0x2345_0000_0000,
                        offset: 0,
                        length: 4096,
                        writable: true,
                        pat: 0,
                        dumpable: false,
                    }],
                    &completion,
                )
                .map_err(|_| "fault rebind")?;
            let fault_dma = match batch
                .space()
                .translate(0x2345_0000_0000)
                .map_err(|_| "fault GPU walk")?
            {
                WalkOutcome::Mapped(address) => address,
                _ => return Err("fault leaf missing"),
            };
            if batch.space.memory.diagnostic_tables().len() <= old_tables
                || domain.translate(fault_dma) != Some((fault_physical, IommuPerms::READ_WRITE))
            {
                return Err("fault allocations lost requester mapping");
            }
            completion.signal(Ok(()));
            drop(mappings);
            drop(object);
            drop(fault_object);
            if retained.upgrade().is_none() {
                return Err("mapping did not retain backing");
            }
            drop(batch);
            if retained.upgrade().is_some() || domain.mapping_count() != 0 {
                return Err("terminal release retained mappings or backing");
            }
            iommu::release_default_domain(bdf).map_err(|_| "release requester")?;
            iommu::release_default_domain(other_bdf).map_err(|_| "release other requester")?;
            Ok(())
        })();
        iommu::__reset_for_test();
        MODEL.clear();
        match result {
            Ok(()) => TestResult::Pass,
            Err("frame allocator unavailable") => TestResult::Skip("frame allocator unavailable"),
            Err(error) => TestResult::Fail(error),
        }
    }
    kernel_test_in!(
        "drivers/gpu/intel/dma",
        smoke_intel_requester_graph_model_iommu_lifetime_and_fault_tables
    );

    fn smoke_gen9_gen11_exec_maps_to_gen8_and_gen12_unchanged() -> TestResult {
        // `ResidentBatch::from_vm` builds the platform's address space,
        // so its recorded format pins the platform -> PTE format mapping
        // of both `from_vm` and (by the shared match) `prepare_for_gt`.
        let no_mappings: &[VmMapping] = &[];
        for (platform, expected) in [
            (
                GtPlatform::Gen9(crate::intel_gpu_gt::Gen9Platform::Skylake),
                PteFormat::Gen8,
            ),
            (
                GtPlatform::Gen9(crate::intel_gpu_gt::Gen9Platform::KabyLake),
                PteFormat::Gen8,
            ),
            (
                GtPlatform::Gen9(crate::intel_gpu_gt::Gen9Platform::CometLake),
                PteFormat::Gen8,
            ),
            (
                GtPlatform::Gen11(crate::intel_gpu_gt::Gen11Platform::IceLake),
                PteFormat::Gen8,
            ),
            (
                GtPlatform::Gen11(crate::intel_gpu_gt::Gen11Platform::ElkhartLake),
                PteFormat::Gen8,
            ),
            (
                GtPlatform::Gen11(crate::intel_gpu_gt::Gen11Platform::JasperLake),
                PteFormat::Gen8,
            ),
            (
                GtPlatform::Gen12(crate::intel_gpu_gt::Gen12Platform::TigerLake),
                PteFormat::Gen12,
            ),
            (
                GtPlatform::Integrated(crate::intel_gpu::Generation::MeteorLake),
                PteFormat::XeLpg,
            ),
        ] {
            let batch = match ResidentBatch::from_vm(platform, no_mappings, None, false, None) {
                Ok(batch) => batch,
                Err(_) => return TestResult::Fail("from_vm refused a platform mapping"),
            };
            if batch.format() != expected {
                return TestResult::Fail("platform must select its PTE format");
            }
            if batch.no_preempt() {
                return TestResult::Fail("native Xe batch must not carry the i915 hold");
            }
        }
        // Linux parity: no 4096-mapping cap on a job's tables. Null
        // mappings on a scratch VM map no pages, so this pins admission
        // past the old bound without allocating leaf tables per page.
        let mappings: Vec<VmMapping> = (0..4097u64)
            .map(|i| VmMapping {
                object: None,
                va: 0x10_0000 + i * PAGE,
                offset: 0,
                length: PAGE,
                writable: false,
                pat: 0,
                dumpable: false,
            })
            .collect();
        if ResidentBatch::from_vm(
            GtPlatform::Integrated(crate::intel_gpu::Generation::MeteorLake),
            &mappings,
            None,
            true,
            None,
        )
        .is_err()
        {
            return TestResult::Fail("from_vm refused past 4096 mappings");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/gpu/intel_gpu_exec",
        smoke_gen9_gen11_exec_maps_to_gen8_and_gen12_unchanged
    );
}
