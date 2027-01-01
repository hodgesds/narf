// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! `DRM_IOCTL_AMDGPU_CS` — `amdgpu_cs_ioctl` (`amdgpu_cs.c`).
//!
//! Command submission: the ioctl that hands the GPU work to do. This module
//! is the parser and validator; it stops short of queueing, for the reason in
//! "What this does not do" below.
//!
//! ## The trust boundary, stated plainly
//!
//! **The contents of an indirect buffer are not validated, here or in Linux.**
//! Modern amdgpu does not parse IBs for the graphics and compute rings —
//! `ring->funcs->parse_cs` is NULL for GFX11 — because the command processor
//! executes them through the submitting client's own GPU virtual address
//! space. The page tables ARE the boundary: an IB that names an address the
//! client has not mapped faults, and one that names an address it HAS mapped
//! reaches only its own memory. That is why `amdgpu_vm`'s correctness matters
//! more than anything in this file, and why the protection-fault-enable bits
//! in the VM context register are load-bearing rather than decorative.
//!
//! What this file must get right is narrower and still sharp: every pointer it
//! follows comes from userspace, it follows them two levels deep, and a count
//! it is told determines how much it reads.
//!
//! ## The two-level pointer walk
//!
//! `cs.in.chunks` is a user pointer to an array of `num_chunks` **user
//! pointers**, each naming a `drm_amdgpu_cs_chunk`, which in turn carries
//! `chunk_data` — a third user pointer to `length_dw` dwords. Three
//! dereferences, all attacker-controlled, with two attacker-controlled counts
//! bounding them. Every one is bounded here before it is followed.
//!
//! ## What this does not do
//!
//! A card whose queue can run client work registers a [`Submitter`]; on
//! such a card the `/dev/dri` ioctl route ([`dispatch_async`]) queues a
//! validated submission and returns its sequence as the fence handle, and
//! `AMDGPU_WAIT_CS` parks until that sequence completes or the client's
//! deadline passes. The Navi48 graphics queue is the first such engine.
//!
//! LINUX-GAP: on a card without one, a validated submission is **not queued**. The pieces it would
//! need now all exist separately — the GFX11 and compute queue descriptors
//! (`amdgpu_mqd`), the ring with its doorbell and writeback slots
//! (`amdgpu_ring`), the MES `ADD_QUEUE` transport in both its process and its
//! legacy-kernel-queue shapes (`amdgpu_mes`), the CP's clear-state preamble
//! (`amdgpu_clearstate`), and materialised page tables (`amdgpu_vm`).
//! `GfxContext` assembles the descriptions — it owns the ring, the writeback
//! page and the queue descriptor, and derives the register sequence's
//! arguments and the MES mapping from the same addresses — and
//! `apply_gfx11_sequence` executes the register half.
//!
//! What is missing is the MES itself. Registering the queue needs a live
//! `MesQueue`, which needs the MES microcode loaded and `SET_HW_RSRC` issued
//! against hardware, and no bring-up path does either: `build_set_hw_resources`
//! and `MesQueue::new` are called by tests and by nothing else. Until that
//! runs, nothing tells the firmware the queue exists, so there is still no ring
//! an engine is reading — and a fence handle returned for work that will never
//! run is worse than a refusal, because a client waits on it forever. A
//! well-formed request therefore parses, validates, and then reports ENODEV.
//! The GFX11 submitter surface (`amdgpu_gfx11_submit`) now exists for
//! Navi31/32/33 — the frame encoder, fences, context switch and the
//! clear-state preamble install — but it has no ring backend until the CP
//! rings and PSP dispatch land, so a Navi31 card still reports ENODEV.
//! `AMDGPU_INFO_ACCEL_WORKING` reports false for the same reason, so no Mesa
//! client reaches this ioctl at all; it is reachable only by something that
//! ignored that answer.
//!
//! Besides IBs, `SYNCOBJ_IN`/`_OUT`, `SYNCOBJ_TIMELINE_WAIT`/`_SIGNAL`,
//! `BO_HANDLES` (or a `BO_LIST` handle), `FENCE` (see [`Submission`]) and the
//! two dependency chunks are accepted, with `amdgpu_cs_pass1`/`pass2`'s
//! errnos: one post-dependency chunk per submission, an unknown out-syncobj
//! is -EINVAL, an unknown in-syncobj -ENOENT and one without a fence (or
//! point) -EINVAL unless the timeline entry asks WAIT_FOR_SUBMIT (then up to
//! 5 s, -ETIME), a dependency on a job its context's ring never emitted
//! -EINVAL.
//!
//! The ioctl no longer waits for a submission's dependencies: in-syncobj
//! fences, legacy `DEPENDENCIES` and implicit sync on listed BOs travel
//! with the job as scheduler-side dependencies ([`Submitter::submit`]),
//! and the job is emitted once they signal. Only the `WAIT_FOR_SUBMIT`
//! timeline wait (5 s cap) and the kernel-fence waits stay in the ioctl.

use alloc::boxed::Box;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::future::Future;
use core::pin::Pin;
use narf_lib::sync::IrqSafeSpinLock;

use narf_filesystem::dma_buf::{DmaResvFence, DmaResvSnapshot, DmaResvUsage};
use narf_filesystem::killable::killable;
use narf_filesystem::FsError;

use crate::amdgpu_uapi as uapi;
use crate::amdgpu_vm::{self, VmState};
use crate::drm_ioctl_bridge::{copy_in, copy_out};
use crate::drm_uapi;
use narf_lib::tcb_arena::{TcbArc, TcbWeak};

/// `AMDGPU_GFX_SDMA_IB_PACKET_SIZE_MAX_DW`.
const IB_PACKET_SIZE_MAX_DW: u64 = 0xF_FFFF;

/// `amdgpu_ring_max_ibs(AMDGPU_RING_TYPE_GFX)` — "need to keep at least 192
/// on GFX7+ for old radv".
const MAX_IBS_GFX: usize = 192;
/// `amdgpu_ring_max_ibs(AMDGPU_RING_TYPE_COMPUTE)`.
const MAX_IBS_COMPUTE: usize = 125;
/// `AMDGPU_RING_TYPE_VCN_JPEG`.
const MAX_IBS_JPEG: usize = 16;
/// Everything else.
const MAX_IBS_OTHER: usize = 49;

/// A bound on `num_chunks`, which userspace supplies and which sizes an
/// allocation. Linux bounds it by `memdup_array_user`'s own overflow check and
/// by the allocator failing; an explicit cap is cheaper and says what it means.
/// A submission with more than this many chunks is not a real client.
const MAX_CHUNKS: u32 = 64;

/// Every `AMDGPU_IB_FLAG_*` a client may set.
///
/// `CE` is refused separately below. The rest are accepted into the parsed
/// form so a future queueing path can act on them, and none of them change
/// what is validated here.
const IB_FLAGS_KNOWN: u32 = uapi::AMDGPU_IB_FLAG_CE
    | uapi::AMDGPU_IB_FLAG_PREAMBLE
    | uapi::AMDGPU_IB_FLAG_PREEMPT
    | uapi::AMDGPU_IB_FLAG_TC_WB_NOT_INVALIDATE
    | uapi::AMDGPU_IB_FLAG_RESET_GDS_MAX_WAVE_ID
    | uapi::AMDGPU_IB_FLAGS_SECURE
    | uapi::AMDGPU_IB_FLAG_EMIT_MEM_SYNC;

/// One indirect buffer, as validated.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Ib {
    /// GPU virtual address, with the canonical hole already stripped (the
    /// form VM lookups use). Packets must carry
    /// [`amdgpu_vm::sign_extend`]`(va_start)`, as Linux emits `ib->gpu_addr`.
    pub va_start: u64,
    pub length_dw: u32,
    pub ip_type: u32,
    pub ip_instance: u32,
    pub ring: u32,
    pub flags: u32,
}

/// A parsed, validated submission.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Submission {
    pub ctx_id: u32,
    pub ibs: Vec<Ib>,
    /// Syncobj points the job waits for (`AMDGPU_CHUNK_ID_SYNCOBJ_IN`, point
    /// 0, and `SYNCOBJ_TIMELINE_WAIT`), in chunk order.
    pub in_syncobjs: Vec<SyncobjPoint>,
    /// Syncobj points that get the job's fence (`SYNCOBJ_OUT`, point 0, or
    /// `SYNCOBJ_TIMELINE_SIGNAL`; one such chunk per submission).
    pub out_syncobjs: Vec<SyncobjPoint>,
    /// The BO list (`AMDGPU_CHUNK_ID_BO_HANDLES`), at most one per job.
    pub bo_handles: Option<Vec<u32>>,
    /// Earlier submissions the job waits for (`AMDGPU_CHUNK_ID_DEPENDENCIES`),
    /// or only needs scheduled (`SCHEDULED_DEPENDENCIES`, `scheduled` set).
    pub dependencies: Vec<Dependency>,
    /// The user fence (`AMDGPU_CHUNK_ID_FENCE`): a GEM handle and the byte
    /// offset the job's handle is written at once it completes.
    pub user_fence: Option<(u32, u32)>,
    /// The buffer that handle names (`p->uf_bo`), once the ioctl has looked it
    /// up. The job's ring writes the fence, after the IBs and before the job's
    /// own fence. A job that never runs leaves the old value.
    pub fence_buffer: Option<Arc<crate::amdgpu_gart::FenceBuffer>>,
}

// NARF (https://github.com/hodgesds/narf), drivers/gpu/src/amdgpu_navi22_cs.rs
// at 948971b0ae. Share the RDNA2 queue payload and short IB conversion.
impl Submission {
    /// The ioctl has resolved handles, syncobjs and legacy waits. The job
    /// owns its dependency fences separately. Copy only what the ring needs,
    /// before reserving a ticket so allocation failure leaves no hole.
    pub(crate) fn for_queue(&self) -> Result<Self, FsError> {
        let mut ibs = Vec::new();
        ibs.try_reserve_exact(self.ibs.len())
            .map_err(|_| FsError::OutOfMemory)?;
        ibs.extend_from_slice(&self.ibs);
        Ok(Self {
            ctx_id: self.ctx_id,
            ibs,
            user_fence: self.user_fence,
            fence_buffer: self.fence_buffer.clone(),
            in_syncobjs: Vec::new(),
            out_syncobjs: Vec::new(),
            bo_handles: None,
            dependencies: Vec::new(),
        })
    }

    /// Keep a preamble and a few command buffers inline. Larger requests
    /// use the same native conversion and retain their original ring limits.
    pub(crate) fn native_ibs<'a, T>(
        &self,
        inline: &'a mut [T],
    ) -> Result<alloc::borrow::Cow<'a, [T]>, FsError>
    where
        T: Copy + for<'ib> From<&'ib Ib>,
    {
        use alloc::borrow::Cow;
        let converted = self.ibs.iter().map(T::from);
        if let Some(slots) = inline.get_mut(..self.ibs.len()) {
            for (slot, ib) in slots.iter_mut().zip(converted) {
                *slot = ib;
            }
            return Ok(Cow::Borrowed(slots));
        }
        let mut out = Vec::new();
        out.try_reserve_exact(self.ibs.len())
            .map_err(|_| FsError::OutOfMemory)?;
        out.extend(converted);
        Ok(Cow::Owned(out))
    }
}

/// One `drm_amdgpu_cs_chunk_syncobj { handle, flags, point }` (a binary
/// `drm_amdgpu_cs_chunk_sem` is point 0, flags 0).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SyncobjPoint {
    pub handle: u32,
    pub flags: u32,
    pub point: u64,
}

/// `drm_amdgpu_cs_chunk_dep`: a submission named by its context, ring and
/// handle.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Dependency {
    pub ip_type: u32,
    pub ip_instance: u32,
    pub ring: u32,
    pub ctx_id: u32,
    pub handle: u64,
    pub scheduled: bool,
}

/// Bound on one chunk's syncobjs: far beyond what Mesa sends.
const MAX_SYNCOBJS: u32 = 1024;
/// `amdgpu_cs_p1_bo_handles`: a `drm_amdgpu_bo_list_in` { operation,
/// list_handle, bo_number, bo_info_size, bo_info_ptr } (shorter is EINVAL)
/// whose entries each begin with a GEM handle
/// (`amdgpu_bo_create_list_entry_array`).
fn parse_bo_handles(words: &[u32]) -> Result<Vec<u32>, FsError> {
    if words.len() < 6 {
        return Err(FsError::InvalidData);
    }
    let pointer = u64::from(words[4]) | u64::from(words[5]) << 32;
    Ok(
        crate::amdgpu_bo_list::read_entries(words[2], words[3], pointer)?
            .into_iter()
            .map(|(handle, _)| handle)
            .collect(),
    )
}

/// How many IBs one ring type accepts (`amdgpu_ring_max_ibs`).
fn max_ibs(ip_type: u32) -> usize {
    match ip_type {
        uapi::AMDGPU_HW_IP_GFX => MAX_IBS_GFX,
        uapi::AMDGPU_HW_IP_COMPUTE => MAX_IBS_COMPUTE,
        uapi::AMDGPU_HW_IP_VCN_JPEG => MAX_IBS_JPEG,
        _ => MAX_IBS_OTHER,
    }
}

/// A chunk body that may be empty (`vmemdup_array_user` of zero dwords is
/// no error): the syncobj and dependency chunks.
///
/// # Safety
/// As [`read_dwords`].
unsafe fn read_dwords_or_empty(uptr: u64, count: u32, max: u32) -> Result<Vec<u32>, FsError> {
    if count == 0 {
        return Ok(Vec::new());
    }
    // SAFETY: delegated.
    unsafe { read_dwords(uptr, count, max) }
}

/// Read `count` dwords from a user array, with the count bounded first.
///
/// # Safety
/// `uptr` is a user pointer; `copy_in` bounds-checks and SMAP-brackets it.
unsafe fn read_dwords(uptr: u64, count: u32, max: u32) -> Result<Vec<u32>, FsError> {
    if count > max {
        return Err(FsError::InvalidData);
    }
    let bytes = (count as usize)
        .checked_mul(4)
        .ok_or(FsError::InvalidData)?;
    if uptr == 0 || bytes == 0 {
        return Err(FsError::InvalidData);
    }
    // SAFETY: delegated to the caller's contract; `copy_in` checks the length
    // against its own cap and brackets the read.
    let raw = unsafe { copy_in(uptr as usize, bytes)? };
    Ok(raw
        .chunks_exact(4)
        .map(|c| u32::from_le_bytes(c.try_into().unwrap()))
        .collect())
}

/// Validate one `drm_amdgpu_cs_chunk_ib`, already copied in as dwords.
fn parse_ib(words: &[u32], vm: &VmState) -> Result<Ib, FsError> {
    // `size < sizeof(struct drm_amdgpu_cs_chunk_ib)` is EINVAL. The struct is
    // 32 bytes — 8 dwords.
    if words.len() < 8 {
        return Err(FsError::InvalidData);
    }
    // words[0] is `_pad`, which Linux does not check and neither does this.
    let flags = words[1];
    let va_start = u64::from(words[2]) | (u64::from(words[3]) << 32);
    let ib_bytes = words[4];
    let ip_type = words[5];
    let ip_instance = words[6];
    let ring = words[7];

    if flags & !IB_FLAGS_KNOWN != 0 {
        return Err(FsError::InvalidData);
    }
    // `!adev->debug_enable_ce_cs && flags & AMDGPU_IB_FLAG_CE` — the constant
    // engine is blocked on modern amdgpu behind a debug knob, and there is no
    // knob here.
    if flags & uapi::AMDGPU_IB_FLAG_CE != 0 {
        return Err(FsError::InvalidData);
    }
    // amdgpu_ib_schedule refuses SECURE on a ring without secure
    // submission; there is no TMZ here, so no ring has it, and DEV_INFO
    // never offers it.
    if flags & uapi::AMDGPU_IB_FLAGS_SECURE != 0 {
        return Err(FsError::InvalidData);
    }
    // Only the engines that exist. Linux resolves `ip_type` to a ring and
    // fails if there is none; the effect is the same and the list is the
    // honest one for this driver.
    if !matches!(
        ip_type,
        uapi::AMDGPU_HW_IP_GFX
            | uapi::AMDGPU_HW_IP_COMPUTE
            | uapi::AMDGPU_HW_IP_DMA
            | uapi::AMDGPU_HW_IP_VCN_DEC
            | uapi::AMDGPU_HW_IP_VCN_ENC
            | uapi::AMDGPU_HW_IP_VCN_JPEG
    ) {
        return Err(FsError::InvalidData);
    }
    // An IB is a whole number of dwords, and a zero-length one names no work.
    if ib_bytes == 0 || ib_bytes % 4 != 0 {
        return Err(FsError::InvalidData);
    }
    let length_dw = u64::from(ib_bytes) / 4;
    if length_dw > IB_PACKET_SIZE_MAX_DW {
        return Err(FsError::InvalidData);
    }

    // The hole is stripped before the address is used, as `amdgpu_cs` strips
    // it (`ib->gpu_addr & AMDGPU_GMC_HOLE_MASK`).
    let va = amdgpu_vm::strip_hole(va_start);
    if va & 3 != 0 {
        return Err(FsError::InvalidData);
    }

    // Linux checks this only for rings that carry a CS parser, which GFX11
    // does not — there, an unmapped IB simply faults the GPU and the VM
    // fault handler reports it. NARF has no VM fault handler wired to this
    // path, so an unmapped IB would be a hang with no diagnosis rather than
    // an error. Checking at submit is strictly stronger than Linux and costs
    // a client nothing: an IB must live in a mapped buffer to be fetched at
    // all, so a request this refuses could never have run.
    let end = va.checked_add(length_dw * 4).ok_or(FsError::InvalidData)?;
    let mapping = vm.lookup(va).ok_or(FsError::InvalidData)?;
    if end > mapping.va.saturating_add(mapping.size) {
        return Err(FsError::InvalidData);
    }
    // And it must be readable by the shader core, or the fetch itself faults.
    if mapping.vm_flags & uapi::AMDGPU_VM_PAGE_READABLE == 0 {
        return Err(FsError::PermissionDenied);
    }

    Ok(Ib {
        va_start: va,
        length_dw: length_dw as u32,
        ip_type,
        ip_instance,
        ring,
        flags,
    })
}

/// Parse and validate the whole submission.
///
/// Separated from [`dispatch`] so the validation can be tested directly — it
/// is the part with a security argument attached, and a test that could only
/// reach it through a path that ends in ENODEV would be testing very little.
pub fn parse(
    ctx_id: u32,
    num_chunks: u32,
    chunks_ptr: u64,
    vm: &VmState,
    ctx: &crate::amdgpu_ctx::CtxState,
) -> Result<Submission, FsError> {
    // A submission names a context the client owns. Linux resolves it through
    // `amdgpu_ctx_get` and fails with -EINVAL when it does not exist.
    if ctx.get(ctx_id).is_none() {
        return Err(FsError::InvalidData);
    }
    if num_chunks == 0 || num_chunks > MAX_CHUNKS {
        return Err(FsError::InvalidData);
    }
    if chunks_ptr == 0 {
        return Err(FsError::BadAddress);
    }

    // Level one: the array of pointers.
    let bytes = (num_chunks as usize) * 8;
    // SAFETY: `chunks_ptr` is the user pointer the caller supplied; `copy_in`
    // bounds-checks `bytes` and SMAP-brackets the read.
    let raw = unsafe { copy_in(chunks_ptr as usize, bytes)? };
    let pointers: Vec<u64> = raw
        .chunks_exact(8)
        .map(|c| u64::from_le_bytes(c.try_into().unwrap()))
        .collect();

    let mut ibs: Vec<Ib> = Vec::new();
    let mut in_syncobjs = Vec::new();
    let mut out_syncobjs = Vec::new();
    let mut bo_handles = None;
    let mut dependencies = Vec::new();
    let mut user_fence = None;
    let mut post_deps = false;
    for pointer in pointers {
        if pointer == 0 {
            return Err(FsError::BadAddress);
        }
        // Level two: the chunk header, 16 bytes.
        // SAFETY: as above.
        let header = unsafe { copy_in(pointer as usize, 16)? };
        let chunk_id = u32::from_le_bytes(header[0..4].try_into().unwrap());
        let length_dw = u32::from_le_bytes(header[4..8].try_into().unwrap());
        let chunk_data = u64::from_le_bytes(header[8..16].try_into().unwrap());

        match chunk_id {
            uapi::AMDGPU_CHUNK_ID_IB => {
                // Level three: the chunk body. `length_dw` is the client's
                // own count and is bounded before it sizes anything — a
                // generous cap, since an IB chunk is 8 dwords and nothing
                // legitimate is near it.
                // SAFETY: as above.
                let words = unsafe { read_dwords(chunk_data, length_dw, 64)? };
                let ib = parse_ib(&words, vm)?;
                if ibs
                    .iter()
                    .filter(|old| {
                        (old.ip_type, old.ip_instance, old.ring)
                            == (ib.ip_type, ib.ip_instance, ib.ring)
                    })
                    .count()
                    >= max_ibs(ib.ip_type)
                {
                    return Err(FsError::InvalidData);
                }
                ibs.push(ib);
            }
            // `drm_amdgpu_cs_chunk_sem`: one syncobj handle per dword.
            uapi::AMDGPU_CHUNK_ID_SYNCOBJ_IN | uapi::AMDGPU_CHUNK_ID_SYNCOBJ_OUT => {
                // SAFETY: as above.
                let handles = unsafe { read_dwords_or_empty(chunk_data, length_dw, MAX_SYNCOBJS)? };
                let points = handles.into_iter().map(|handle| SyncobjPoint {
                    handle,
                    flags: 0,
                    point: 0,
                });
                if chunk_id == uapi::AMDGPU_CHUNK_ID_SYNCOBJ_IN {
                    in_syncobjs.extend(points);
                } else {
                    // amdgpu_cs_p2_syncobj_out: `if (p->post_deps) -EINVAL`.
                    if post_deps {
                        return Err(FsError::InvalidData);
                    }
                    post_deps = true;
                    out_syncobjs.extend(points);
                }
            }
            // `drm_amdgpu_cs_chunk_syncobj { handle, flags, point }`: four
            // dwords each, a partial trailing entry ignored.
            uapi::AMDGPU_CHUNK_ID_SYNCOBJ_TIMELINE_WAIT
            | uapi::AMDGPU_CHUNK_ID_SYNCOBJ_TIMELINE_SIGNAL => {
                // SAFETY: as above.
                let words =
                    unsafe { read_dwords_or_empty(chunk_data, length_dw, MAX_SYNCOBJS * 4)? };
                let points = words.chunks_exact(4).map(|w| SyncobjPoint {
                    handle: w[0],
                    flags: w[1],
                    point: u64::from(w[2]) | u64::from(w[3]) << 32,
                });
                if chunk_id == uapi::AMDGPU_CHUNK_ID_SYNCOBJ_TIMELINE_WAIT {
                    in_syncobjs.extend(points);
                } else {
                    if post_deps {
                        return Err(FsError::InvalidData);
                    }
                    post_deps = true;
                    out_syncobjs.extend(points);
                }
            }
            uapi::AMDGPU_CHUNK_ID_BO_HANDLES => {
                // Only a single BO list is allowed, as in Linux.
                if bo_handles.is_some() {
                    return Err(FsError::InvalidData);
                }
                // SAFETY: as above.
                let words = unsafe { read_dwords(chunk_data, length_dw, 64)? };
                bo_handles = Some(parse_bo_handles(&words)?);
            }
            // amdgpu_cs_p2_dependencies: `length_dw * 4 / 24` entries.
            uapi::AMDGPU_CHUNK_ID_DEPENDENCIES | uapi::AMDGPU_CHUNK_ID_SCHEDULED_DEPENDENCIES => {
                // SAFETY: as above.
                let words =
                    unsafe { read_dwords_or_empty(chunk_data, length_dw, MAX_SYNCOBJS * 6)? };
                for d in words.chunks_exact(6) {
                    dependencies.push(Dependency {
                        ip_type: d[0],
                        ip_instance: d[1],
                        ring: d[2],
                        ctx_id: d[3],
                        handle: u64::from(d[4]) | u64::from(d[5]) << 32,
                        scheduled: chunk_id == uapi::AMDGPU_CHUNK_ID_SCHEDULED_DEPENDENCIES,
                    });
                }
            }
            // `drm_amdgpu_cs_chunk_fence { handle, offset }`; a later chunk
            // replaces an earlier one, as in Linux.
            uapi::AMDGPU_CHUNK_ID_FENCE => {
                // SAFETY: as above.
                let words = unsafe { read_dwords(chunk_data, length_dw, 64)? };
                let [handle, offset, ..] = words[..] else {
                    return Err(FsError::InvalidData);
                };
                user_fence = Some((handle, offset));
            }
            // `drm_amdgpu_cs_chunk_cp_gfx_shadow { shadow_va, csa_va, gds_va,
            // flags, _pad }` (amdgpu_cs_p2_shadow): only INIT_SHADOW is a
            // defined flag. The addresses feed gfx11's register shadowing;
            // GFX10.3 emits no shadow packets for them, so after validation
            // the chunk changes nothing here, as in Linux.
            uapi::AMDGPU_CHUNK_ID_CP_GFX_SHADOW => {
                // SAFETY: as above.
                let words = unsafe { read_dwords(chunk_data, length_dw, 64)? };
                let Some(&flags) = words.get(6) else {
                    return Err(FsError::InvalidData);
                };
                if flags & !uapi::AMDGPU_CS_CHUNK_CP_GFX_SHADOW_FLAGS_INIT_SHADOW != 0 {
                    return Err(FsError::InvalidData);
                }
            }
            _ => return Err(FsError::InvalidData),
        }
    }

    // A submission with no IB asks for nothing.
    if ibs.is_empty() {
        return Err(FsError::InvalidData);
    }
    Ok(Submission {
        ctx_id,
        ibs,
        in_syncobjs,
        out_syncobjs,
        bo_handles,
        dependencies,
        user_fence,
        fence_buffer: None,
    })
}

/// The engine behind a card's command submission. A card registers one
/// once a queue can run client work; until then CS stays refused.
///
/// Jobs are named by tickets: opaque to clients (the CS handle), with the
/// ring index in the high 32 bits, so tickets of different rings are never
/// compared. A ticket is a scheduler sequence, allocated when the job is
/// queued; it is NOT the hardware fence sequence the ring writes when the
/// job is emitted. The engine translates a ticket to its hardware fence
/// in [`signalled`](Self::signalled), [`wait`](Self::wait),
/// [`error`](Self::error), [`retired`](Self::retired) and
/// [`signal_time`](Self::signal_time), so a queued job's fence answers
/// "not signalled" until the job is emitted and completes.
pub trait Submitter: Send + Sync {
    /// Queue `submission` behind `deps` in the address space `vm` and
    /// return its ticket at once — without waiting for the dependencies
    /// or the ring — as the fence handle `AMDGPU_CS` hands back. The job
    /// is emitted once its dependencies signal and its ring's throttle
    /// allows. One worker selects ready context heads on its ring. Jobs
    /// from the same context share FIFO order on overlapping rings.
    ///
    /// The job reports a hang or its cancellation to `health`, its
    /// context's.
    fn submit<'a>(
        &'a self,
        vm: &'a VmState,
        submission: &'a Submission,
        health: &'a narf_lib::tcb_arena::TcbArc<crate::amdgpu_ctx::Health>,
        deps: &'a [TcbArc<dyn narf_filesystem::DrmFence>],
    ) -> Pin<Box<dyn Future<Output = Result<u64, FsError>> + Send + 'a>>;
    /// Refuse unsupported entity combinations before dependency waits or BO
    /// placement changes; actual submission rechecks its live admission.
    fn validate_submission(&self, _submission: &Submission) -> Result<(), FsError> {
        Ok(())
    }
    /// Whether job `ticket` has ended — completed, or given up on with an
    /// [`error`](Self::error) — without waiting or blocking on an async
    /// owner (job fences in syncobjs ask this). Memory the job may reach is
    /// released by [`retire`] alone, on true completion.
    fn signalled(&self, ticket: u64) -> bool;
    /// Whether the job reached hardware or terminated before emission.
    /// Synchronous submitters have already emitted when they return.
    fn scheduled(&self, _ticket: u64) -> bool {
        true
    }
    /// Whether hardware completion (or an owned reset receipt) permits
    /// memory/PTE retirement. An API error signal alone is insufficient.
    /// Backends which acknowledge failed jobs before hardware stops must
    /// override this with their independent physical completion witness.
    fn retired(&self, ticket: u64) -> bool {
        self.signalled(ticket) && self.error(ticket).is_none()
    }
    /// Whether what waits for job `ticket` may go: it retired, or it never
    /// reached the hardware and nothing before it on its ring is left. An
    /// address space keeps only the last ticket of each context, so a job
    /// that failed before it was emitted answers for those before it. The
    /// jobs of an earlier engine ended with the reset that came before this
    /// one was registered.
    fn gone(&self, ticket: u64) -> bool {
        self.retired(ticket)
    }
    /// How job `ticket` ended if not by completing: `TimedOut` when it hung
    /// its ring, `Canceled` when it was abandoned behind such a job.
    fn error(&self, _ticket: u64) -> Option<FsError> {
        None
    }
    /// Linux `dma_fence.timestamp` of job `ticket`: the `CLOCK_MONOTONIC` ns
    /// at which the engine's fence processing saw it complete
    /// (`dma_fence_signal_timestamp` from `amdgpu_fence_process`). `None`
    /// while pending or when the engine kept no record.
    fn signal_time(&self, _ticket: u64) -> Option<u64> {
        None
    }
    /// The ring index (a ticket's high 32 bits) that runs `ip_type`
    /// instance `ip_instance`, ring `ring`, if this engine has one.
    fn ring_for(&self, ip_type: u32, ip_instance: u32, ring: u32) -> Option<u32>;
    /// How many IBs one submission on ring `ring` may carry
    /// (`AMDGPU_INFO_MAX_IBS`); more are refused.
    fn max_ibs(&self, _ring: u32) -> u32 {
        1
    }
    /// Whether sequence `seq` has completed, waiting until monotonic
    /// `deadline_ns` (0: don't wait).
    fn wait(
        &self,
        seq: u64,
        deadline_ns: u64,
    ) -> Pin<Box<dyn Future<Output = Result<bool, FsError>> + Send + '_>>;
    /// Whether a reset that keeps VRAM is about to replace this engine. New
    /// work waits for the next one, as it does in Linux while the schedulers
    /// are stopped (`lock_serving`).
    fn resetting(&self) -> bool {
        false
    }
}

/// A concrete submitter allocated in the TCB arena, behind the
/// `Arc<dyn Submitter>` the registry hands out. `TcbArc` is sized-only, so
/// the trait object itself stays a heap `Arc`; this one-word wrapper is
/// that allocation, and the submitter object (queues, job ledger, VMID
/// manager) lives in the arena where every domain that submits, samples
/// fences or runs the watchdog can reach it.
struct ArenaSubmitter<T>(narf_lib::tcb_arena::TcbArc<T>);

impl<T: Submitter> Submitter for ArenaSubmitter<T> {
    fn submit<'a>(
        &'a self,
        vm: &'a VmState,
        submission: &'a Submission,
        health: &'a narf_lib::tcb_arena::TcbArc<crate::amdgpu_ctx::Health>,
        deps: &'a [TcbArc<dyn narf_filesystem::DrmFence>],
    ) -> Pin<Box<dyn Future<Output = Result<u64, FsError>> + Send + 'a>> {
        self.0.submit(vm, submission, health, deps)
    }
    fn validate_submission(&self, submission: &Submission) -> Result<(), FsError> {
        self.0.validate_submission(submission)
    }
    fn signalled(&self, ticket: u64) -> bool {
        self.0.signalled(ticket)
    }
    fn scheduled(&self, ticket: u64) -> bool {
        self.0.scheduled(ticket)
    }
    fn retired(&self, ticket: u64) -> bool {
        self.0.retired(ticket)
    }
    fn gone(&self, ticket: u64) -> bool {
        self.0.gone(ticket)
    }
    fn error(&self, ticket: u64) -> Option<FsError> {
        self.0.error(ticket)
    }
    fn signal_time(&self, ticket: u64) -> Option<u64> {
        self.0.signal_time(ticket)
    }
    fn ring_for(&self, ip_type: u32, ip_instance: u32, ring: u32) -> Option<u32> {
        self.0.ring_for(ip_type, ip_instance, ring)
    }
    fn max_ibs(&self, ring: u32) -> u32 {
        self.0.max_ibs(ring)
    }
    fn wait(
        &self,
        seq: u64,
        deadline_ns: u64,
    ) -> Pin<Box<dyn Future<Output = Result<bool, FsError>> + Send + '_>> {
        self.0.wait(seq, deadline_ns)
    }
    fn resetting(&self) -> bool {
        self.0.resetting()
    }
}

/// Registered submitters by card, with the concrete object's identity
/// (its data address) so a watchdog holding the arena object can tell
/// whether it is still the registered one.
type SubmitterEntry = (u32, Arc<dyn Submitter>, usize);
static SUBMITTERS: IrqSafeSpinLock<narf_lib::tcb_arena::TcbVec<SubmitterEntry>> =
    IrqSafeSpinLock::new(narf_lib::tcb_arena::TcbVec::new());

/// Let DRM card `card`'s clients submit through `submitter`.
pub fn register_submitter(card: u32, submitter: Arc<dyn Submitter>) {
    let identity = Arc::as_ptr(&submitter) as *const () as usize;
    let mut s = SUBMITTERS.lock();
    s.retain(|(c, _, _)| *c != card);
    s.push((card, submitter, identity));
    // A new engine numbers its own jobs.
    ISSUED.lock().retain(|(c, _, _)| *c != card);
}

/// [`register_submitter`] for a concrete submitter allocated in the TCB
/// arena (see [`ArenaSubmitter`]).
pub fn register_submitter_arena<T: Submitter + 'static>(
    card: u32,
    submitter: narf_lib::tcb_arena::TcbArc<T>,
) {
    let identity = &*submitter as *const T as usize;
    let wrapped: Arc<dyn Submitter> = Arc::new(ArenaSubmitter(submitter));
    let mut s = SUBMITTERS.lock();
    s.retain(|(c, _, _)| *c != card);
    s.push((card, wrapped, identity));
    ISSUED.lock().retain(|(c, _, _)| *c != card);
}

/// Whether `submitter` is still card `card`'s registered engine.
pub(crate) fn submitter_is<T>(card: u32, submitter: &narf_lib::tcb_arena::TcbArc<T>) -> bool {
    let identity = &**submitter as *const T as usize;
    SUBMITTERS
        .lock()
        .iter()
        .any(|(c, _, id)| *c == card && *id == identity)
}

/// Stop accepting submissions for DRM card `card`.
pub fn unregister_submitter(card: u32) {
    SUBMITTERS.lock().retain(|(c, _, _)| *c != card);
    ISSUED.lock().retain(|(c, _, _)| *c != card);
}

pub(crate) fn submitter(card: u32) -> Option<Arc<dyn Submitter>> {
    SUBMITTERS
        .lock()
        .iter()
        .find(|(c, _, _)| *c == card)
        .map(|(_, s, _)| s.clone())
}

/// Whether a reset that keeps VRAM is about to replace `card`'s engine
/// ([`Submitter::resetting`]).
pub(crate) fn resetting(card: u32) -> bool {
    submitter(card).is_some_and(|engine| engine.resetting())
}

/// `card`'s placement admission, once no reset is replacing its engine. The
/// reset itself holds the gate from before it withdraws the old engine until
/// the new one serves, or until it gave up. `Interrupted` if the calling task
/// is killed meanwhile.
pub(crate) async fn lock_serving(card: u32) -> Result<crate::amdgpu_gem::PlacementGuard, FsError> {
    loop {
        let gate = crate::amdgpu_gem::lock_placement_live(card).await?;
        if !resetting(card) {
            return Ok(gate);
        }
        drop(gate);
        killable(nap()).await.ok_or(FsError::Interrupted)?;
    }
}

/// One job waiting for its ring: the validated submission, the address
/// space it runs in (retained so the space cannot die under a queued job),
/// its context's health, its scheduler-side dependencies, the last edit of the
/// address space when it was queued, and the ticket `AMDGPU_CS` already handed
/// back for it.
pub(crate) struct QueuedJob {
    pub order: Option<LaneOrder>,
    pub vm: VmState,
    pub submission: Submission,
    pub health: narf_lib::tcb_arena::TcbArc<crate::amdgpu_ctx::Health>,
    pub deps: Vec<TcbArc<dyn narf_filesystem::DrmFence>>,
    pub update: Option<TcbArc<crate::amdgpu_vm::Update>>,
    pub ticket: u64,
}
impl core::fmt::Debug for QueuedJob {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("QueuedJob")
            .field("ticket", &self.ticket)
            .field("ctx_id", &self.submission.ctx_id)
            .field("ibs", &self.submission.ibs.len())
            .field("deps", &self.deps.len())
            .finish()
    }
}

#[path = "amdgpu_cs_queue.rs"]
mod queue;
pub(crate) use queue::{serve_queue, LaneOrder, LaneTails, SchedJob, SubmitQueue};

impl SchedJob for QueuedJob {
    fn health(&self) -> &narf_lib::tcb_arena::TcbArc<crate::amdgpu_ctx::Health> {
        &self.health
    }
    fn deps(&self) -> &[TcbArc<dyn narf_filesystem::DrmFence>] {
        &self.deps
    }
    fn update(&self) -> Option<&crate::amdgpu_vm::Update> {
        self.update.as_deref()
    }
    fn order(&self) -> Option<&LaneOrder> {
        self.order.as_ref()
    }
}

/// Bound on waiting for the fences of others that a queued job depends on
/// before failing it with `TimedOut`. The ioctl's other waits cap at 5 s, and
/// an unbounded head would stall its context. A fence of this driver has no
/// such bound, as in Linux: its job ends or its hang is found, and it may
/// itself wait for long work.
const DEP_WAIT_NS: u64 = 5_000_000_000;

/// The deadline a ring's drainer waits for one queued job's dependencies.
pub(crate) fn dep_deadline() -> u64 {
    narf_time::monotonic_ns().saturating_add(DEP_WAIT_NS)
}

/// An earlier job on the same ordered entity is already ahead of this job.
/// Other entities, gangs and foreign fences retain their dependencies.
pub(crate) fn elide_ordered_deps(
    context: u64,
    ticket: u64,
    deps: Vec<TcbArc<dyn narf_filesystem::DrmFence>>,
) -> Vec<TcbArc<dyn narf_filesystem::DrmFence>> {
    deps.into_iter()
        .filter(|f| {
            !(f.context() == Some(context)
                && (ticket as u32).wrapping_sub(f.seqno() as u32) as i32 > 0)
        })
        .collect()
}

/// The last ticket each (card, ring) handed out — `centity->sequence - 1`,
/// kept per ring rather than per context entity (tickets are per ring).
static ISSUED: IrqSafeSpinLock<narf_lib::tcb_arena::TcbVec<(u32, u32, u64)>> =
    IrqSafeSpinLock::new(narf_lib::tcb_arena::TcbVec::new());

fn note_issued(card: u32, ticket: u64) {
    let ring = (ticket >> 32) as u32;
    let mut issued = ISSUED.lock();
    match issued.iter_mut().find(|(c, r, _)| *c == card && *r == ring) {
        Some(entry) => {
            // Submissions on one ring can return out of order; keep the newest.
            if (ticket as u32).wrapping_sub(entry.2 as u32) as i32 > 0 {
                entry.2 = ticket;
            }
        }
        None => issued.push((card, ring, ticket)),
    }
}

fn last_issued(card: u32, ring: u32) -> Option<u64> {
    ISSUED
        .lock()
        .iter()
        .find(|(c, r, _)| *c == card && *r == ring)
        .map(|(_, _, t)| *t)
}

/// `amdgpu_ctx_get_fence` for `drm_amdgpu_fence`-shaped requests (WAIT_CS,
/// WAIT_FENCES, FENCE_TO_HANDLE, DEPENDENCIES): the context must be this
/// open's and the IP/ring one the engine runs (else -EINVAL); handle 0 names
/// no job (`None`, signalled), `!0` the ring's last job; a handle of another
/// ring, or past the last job the ring emitted, is -EINVAL.
///
/// Legacy watermark fallback for entities without retained job history.
/// Its `!0` is ring-wide; normal submissions resolve through History first
/// and use the context entity's own last fence and original submitter.
fn resolve_ticket(
    card: u32,
    engine: Option<&Arc<dyn Submitter>>,
    ctx: &crate::amdgpu_ctx::CtxState,
    ctx_id: u32,
    ip: (u32, u32, u32),
    handle: u64,
) -> Result<Option<u64>, FsError> {
    if ctx.get(ctx_id).is_none() {
        return Err(FsError::InvalidData);
    }
    let Some(engine) = engine else {
        // No engine ever ran a job of this card's contexts.
        return if handle == 0 {
            Ok(None)
        } else {
            Err(FsError::InvalidData)
        };
    };
    let ring = engine
        .ring_for(ip.0, ip.1, ip.2)
        .ok_or(FsError::InvalidData)?;
    if handle == 0 {
        return Ok(None);
    }
    let last = last_issued(card, ring);
    if handle == u64::MAX {
        return Ok(last);
    }
    if handle >> 32 != u64::from(ring) {
        return Err(FsError::InvalidData);
    }
    match last {
        Some(last) if (handle as u32).wrapping_sub(last as u32) as i32 <= 0 => Ok(Some(handle)),
        _ => Err(FsError::InvalidData),
    }
}

#[path = "amdgpu_cs_history.rs"]
mod history;
pub(crate) use history::History;

fn resolve_job(
    card: u32,
    engine: Option<&Arc<dyn Submitter>>,
    ctx: &crate::amdgpu_ctx::CtxState,
    ctx_id: u32,
    ip: (u32, u32, u32),
    handle: u64,
    owner: u64,
) -> Result<Option<TcbArc<JobFence>>, FsError> {
    if ctx.get(ctx_id).is_none() {
        return Err(FsError::InvalidData);
    }
    if let Some(recorded) = ctx.jobs.resolve(card, ctx_id, ip, handle) {
        return recorded;
    }
    Ok(resolve_ticket(card, engine, ctx, ctx_id, ip, handle)?
        .zip(engine)
        .map(|(ticket, engine)| JobFence::new(engine, card, ticket, owner)))
}

/// A job's completion as a dma-fence, for the syncobjs a submission
/// signals (`AMDGPU_CHUNK_ID_SYNCOBJ_OUT`) and the buffers it lists.
pub struct JobFence {
    engine: Arc<dyn Submitter>,
    card: u32,
    signalled: core::sync::atomic::AtomicBool,
    seq: u64,
    /// The submitting address space (`VmState::owner`), Linux's scheduler
    /// fence owner (`amdgpu_sync_get_owner`).
    owner: u64,
    timeline: Option<u64>,
    self_weak: TcbWeak<Self>,
}
impl core::fmt::Debug for JobFence {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("JobFence")
            .field("card", &self.card)
            .field("seq", &self.seq)
            .finish()
    }
}
impl crate::drm::syncobj::DmaFence for JobFence {
    fn completion_hint(
        &self,
        _this: &TcbArc<dyn crate::drm::syncobj::DmaFence>,
        deadline_ns: u64,
    ) -> Option<narf_filesystem::FsFuture<'static, bool>> {
        let engine = self.engine.clone();
        let seq = self.seq;
        Some(Box::pin(async move { engine.wait(seq, deadline_ns).await }))
    }

    fn is_signalled(&self) -> bool {
        self.poll_signalled()
    }
    fn wait(&self, timeout_ns: u64) -> bool {
        if self.poll_signalled() {
            return true;
        }
        let deadline = narf_time::monotonic_ns().saturating_add(timeout_ns);
        // IRQ-driven, not a 50 µs busy-spin: the engine's async wait parks
        // on the fence interrupt (with its poll fallback) and re-samples
        // only the signalled ring. Sync callers only — this bridges through
        // `block_on_spin`, so it must not run inside an executor poll, as
        // with every other `block_on_spin` user. An errored or lost device
        // reads as signalled, as `is_signalled` does, so a waiter can never
        // wedge on a fence that will never land.
        narf_scheduler::block_on_spin(self.engine.wait(self.seq, deadline)).unwrap_or(true)
    }
    /// Only the engine signals a job; a CPU signal is ignored, as a
    /// dma-fence from a driver's ring is not CPU-signallable.
    fn signal(&self) {}
    fn context(&self) -> Option<u64> {
        self.timeline
    }
    fn seqno(&self) -> u64 {
        self.seq
    }
    fn driver_name(&self) -> &str {
        "amdgpu"
    }
    /// A sync_file of a job holds the job itself.
    fn drm_leaves(
        &self,
        _this: &TcbArc<dyn crate::drm::syncobj::DmaFence>,
    ) -> Option<Vec<TcbArc<dyn narf_filesystem::DrmFence>>> {
        Some(alloc::vec![
            self.self_weak.upgrade()? as TcbArc<dyn narf_filesystem::DrmFence>
        ])
    }
}
impl JobFence {
    // Based on NARF's shared JobFence (https://github.com/hodgesds/narf,
    // drivers/gpu/src/amdgpu_cs.rs at 3b27c6607e).
    // One job fence is shared by every BO on its list. Once the engine
    // reports a terminal result, later observations need no ledger lock.
    // This is the dma-fence signal only. Retirement and the error code
    // still come from the engine, including across recovery.
    fn poll_signalled(&self) -> bool {
        use core::sync::atomic::Ordering;
        if self.signalled.load(Ordering::Acquire) {
            return true;
        }
        if !self.engine.signalled(self.seq) {
            return false;
        }
        self.signalled.store(true, Ordering::Release);
        true
    }

    fn new(engine: &Arc<dyn Submitter>, card: u32, seq: u64, owner: u64) -> TcbArc<Self> {
        Self::on_timeline(engine, card, seq, owner, None)
    }
    pub(crate) fn on_timeline(
        engine: &Arc<dyn Submitter>,
        card: u32,
        seq: u64,
        owner: u64,
        timeline: Option<u64>,
    ) -> TcbArc<Self> {
        TcbArc::new_cyclic(|self_weak| JobFence {
            timeline,
            engine: engine.clone(),
            card,
            signalled: core::sync::atomic::AtomicBool::new(false),
            seq,
            owner,
            self_weak: self_weak.clone(),
        })
    }
}
/// A job as a reservation fence (implicit sync on shared buffers).
impl narf_filesystem::DrmFence for JobFence {
    fn completion_hint(
        &self,
        _this: &TcbArc<dyn narf_filesystem::DrmFence>,
        deadline_ns: u64,
    ) -> Option<narf_filesystem::FsFuture<'static, bool>> {
        let _instance_scope =
            narf_filesystem::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_2);
        let this: TcbArc<dyn crate::drm::syncobj::DmaFence> = self.self_weak.upgrade()?;
        let __inner = { crate::drm::syncobj::DmaFence::completion_hint(self, &this, deadline_ns) };
        __inner.map(|__fut| {
            narf_filesystem::ioctl_domain::scope_future(narf_lib::id::DomainId::DRIVER_2, __fut)
        })
    }

    fn is_signalled(&self) -> bool {
        let _instance_scope =
            narf_filesystem::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_2);
        self.poll_signalled()
    }
    fn is_submit_ready(&self) -> bool {
        let _instance_scope =
            narf_filesystem::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_2);
        self.engine.scheduled(self.seq)
    }
    fn wait(&self, timeout_ms: u64) -> bool {
        crate::drm::syncobj::DmaFence::wait(self, timeout_ms.saturating_mul(1_000_000))
    }
    fn context(&self) -> Option<u64> {
        let _instance_scope =
            narf_filesystem::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_2);
        self.timeline
    }
    fn seqno(&self) -> u64 {
        let _instance_scope =
            narf_filesystem::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_2);
        self.seq
    }
    fn driver_name(&self) -> &str {
        "amdgpu"
    }
    fn owner(&self) -> Option<u64> {
        let _instance_scope =
            narf_filesystem::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_2);
        Some(self.owner)
    }
    /// `dma_fence.timestamp`: when the engine saw the job complete.
    fn timestamp_ns(&self) -> Option<u64> {
        let _instance_scope =
            narf_filesystem::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_2);
        self.engine.signal_time(self.seq)
    }
}

/// Linux scheduled dependencies observe dispatch before the completion fence.
struct Scheduled(TcbArc<JobFence>);
impl narf_filesystem::DrmFence for Scheduled {
    fn is_signalled(&self) -> bool {
        let _instance_scope =
            narf_filesystem::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_2);
        self.0.engine.scheduled(self.0.seq)
    }
    fn driver_name(&self) -> &str {
        "amdgpu"
    }
    fn wait(&self, timeout_ms: u64) -> bool {
        if self.is_signalled() {
            return true;
        }
        if timeout_ms == 0 {
            return false;
        }
        let deadline = narf_time::Deadline::after_ms(timeout_ms);
        // Iteration ceiling (#963): synchronous wait, nap is
        // 100 us; the ceiling only fires if the clock does
        // not advance as modelled.
        let ceiling = crate::fixture_deadline::ceiling_for_ms(timeout_ms, 100);
        let mut iterations = 0u64;
        narf_scheduler::block_on_spin(async {
            while !self.is_signalled() {
                iterations += 1;
                if iterations >= ceiling || deadline.expired() {
                    return false;
                }
                nap().await;
            }
            true
        })
    }
}

/// Memory a running job may still reach, freed once its card's engine
/// completes every ticket it waits for.
type Held = Box<dyn core::any::Any + Send + Sync>;
static DEFERRED: IrqSafeSpinLock<
    narf_lib::tcb_arena::TcbVec<(u32, narf_lib::tcb_arena::TcbVec<u64>, Held)>,
> = IrqSafeSpinLock::new(narf_lib::tcb_arena::TcbVec::new());

// A hold can be registered after its ticket completed, including from
// another CPU. Let native reapers cheaply detect that case on a cache hit.
static DEFERRED_REGISTRATIONS: core::sync::atomic::AtomicU64 =
    core::sync::atomic::AtomicU64::new(0);

pub(crate) fn deferred_registrations() -> u64 {
    DEFERRED_REGISTRATIONS.load(core::sync::atomic::Ordering::Acquire)
}

/// Keep `held` until DRM card `card`'s engine completes all of `tickets`.
pub fn defer_until(card: u32, tickets: Vec<u64>, held: Held) {
    let tickets = tickets.into_iter().collect();
    let mut deferred = crate::tcb_map::lock_with_room(&DEFERRED, 1).expect("deferred frees");
    deferred.push((card, tickets, held));
    DEFERRED_REGISTRATIONS.fetch_add(1, core::sync::atomic::Ordering::Release);
}

/// Whether none of `jobs` can still reach memory on card `card`.
pub(crate) fn jobs_gone(card: u32, jobs: &[u64]) -> bool {
    jobs.is_empty()
        || submitter(card).is_some_and(|engine| jobs.iter().all(|&ticket| engine.gone(ticket)))
}

/// Keep `held` until every one of `jobs` is gone from card `card`'s hardware
/// ([`Submitter::gone`]). Jobs that already are, are not waited for: with
/// none left, `held` is freed at once. Without an engine to ask, it stays
/// until the card's next [`retire`] that reports them.
pub(crate) fn hold_for_jobs(card: u32, mut jobs: Vec<u64>, held: Held) {
    let engine = submitter(card);
    if let Some(engine) = &engine {
        jobs.retain(|&ticket| !engine.gone(ticket));
    }
    if jobs.is_empty() {
        return;
    }
    defer_until(card, jobs, held);
    // The last of them may have ended before the hold was registered.
    if let Some(engine) = engine {
        retire(card, &|ticket| engine.gone(ticket));
    }
}

/// Wait until `jobs` are gone from the hardware of `gate`'s card, until
/// monotonic `deadline_ns`, and free what was held for them. One that is still
/// there then keeps its holds. A job can be behind an edit that needs the gate.
pub(crate) async fn settle_jobs(
    gate: &crate::amdgpu_gem::PlacementGuard,
    jobs: Vec<u64>,
    deadline_ns: u64,
) {
    let card = gate.card();
    let Some(engine) = submitter(card) else {
        return;
    };
    'jobs: for ticket in jobs {
        while !engine.gone(ticket) {
            // How the wait ended does not decide: a failed job can report its
            // error before its ring has stopped.
            if crate::amdgpu_vm::make_edits(gate) {
                nap().await;
            } else {
                let _ = engine.wait(ticket, deadline_ns).await;
            }
            if engine.gone(ticket) {
                break;
            }
            if narf_time::monotonic_ns() >= deadline_ns
                || crate::amdgpu_gem::ensure_placement_live(card).is_err()
            {
                break 'jobs;
            }
            nap().await;
        }
    }
    retire(card, &|ticket| engine.gone(ticket));
}

/// How long [`wait_gone`] lets an engine report its device lost before it
/// takes the card for lost too. A recovery asked for by a fault first gets a
/// task of its own and then the placement gate, which others hold for up to
/// five seconds.
const RESET_START_MS: u64 = 10_000;

/// Wait until `jobs` are gone from card `card`'s hardware, however long that
/// takes and however they end: `amdgpu_sync_wait` has no time limit and does
/// not look at a fence's error. The caller holds no placement gate, which the
/// reset that ends a hung job may need.
///
/// `NoDevice` once the card is lost, or its engine is and no reset brings a
/// new one; `Restart` if the calling task is killed.
pub(crate) async fn wait_gone(card: u32, jobs: &[u64]) -> Result<(), FsError> {
    let mut lost = None;
    loop {
        crate::amdgpu_gem::ensure_placement_live(card)?;
        // A reset begins before it withdraws the engine and ends after it
        // registered the next one, so ask for it on both sides.
        let reset = crate::amdgpu_ctx::in_reset();
        let engine = submitter(card);
        let reset = reset || crate::amdgpu_ctx::in_reset();
        if let Some(engine) = engine {
            let Some(&ticket) = jobs.iter().find(|&&t| !engine.gone(t)) else {
                return Ok(());
            };
            let error = engine.error(ticket);
            if error == Some(FsError::NoDevice) && !reset {
                let now = narf_time::monotonic_ns();
                let (since, polls) = lost.get_or_insert_with(|| {
                    let cap = crate::fixture_poll_budget::FixturePollCap::for_deadline_ms(1);
                    (now, cap)
                });
                if polls.tripped() || now.saturating_sub(*since) >= RESET_START_MS * 1_000_000 {
                    return Err(FsError::NoDevice);
                }
            } else {
                lost = None;
            }
            // The engine's own wait, while the job is healthy. Its end is not
            // the job's: an error is reported before the hardware has stopped.
            if error.is_none() {
                let deadline = narf_time::monotonic_ns().saturating_add(100_000_000);
                let wait = engine.wait(ticket, deadline);
                let _ = killable(wait).await.ok_or(FsError::Restart)?;
                if engine.gone(ticket) {
                    continue;
                }
            }
        } else if !reset {
            return Err(FsError::NoDevice);
        }
        killable(nap()).await.ok_or(FsError::Restart)?;
    }
}

/// Free what card `card` deferred for jobs `done` reports complete. A card's
/// submitter calls this whenever it learns its engine's progress.
pub fn retire(card: u32, done: &dyn Fn(u64) -> bool) {
    // A completion query may itself reap a native ring and re-enter retire.
    // Sample it outside DEFERRED, then revalidate the immutable tickets under
    // the lock. Newly queued holds are released only for sampled completions.
    let of_card = |entry: &&(u32, narf_lib::tcb_arena::TcbVec<u64>, Held)| entry.0 == card;
    let mut tickets = narf_lib::sync::snapshot_pre_reserved(
        || DEFERRED.lock(),
        |all| all.iter().filter(of_card).map(|entry| entry.1.len()).sum(),
        |all, tickets: &mut Vec<u64>| {
            tickets.extend(
                all.iter()
                    .filter(of_card)
                    .flat_map(|entry| entry.1.iter().copied()),
            );
        },
    );
    tickets.sort_unstable();
    tickets.dedup();
    let completed: Vec<_> = tickets.into_iter().filter(|&ticket| done(ticket)).collect();
    // Room for all that wait now. One registered later whose jobs were done
    // when sampled may find none left: it takes another round.
    let mut again = true;
    while again {
        let mut freed: Vec<Held> = Vec::with_capacity(self::deferred(card).max(1));
        let mut deferred = DEFERRED.lock();
        again = false;
        let mut i = 0;
        while i < deferred.len() {
            if deferred[i].0 == card
                && deferred[i]
                    .1
                    .iter()
                    .all(|t| completed.binary_search(t).is_ok())
            {
                if freed.len() == freed.capacity() {
                    again = true;
                    break;
                }
                freed.push(deferred.swap_remove(i).2);
            } else {
                i += 1;
            }
        }
        // Dropped outside the lock: freeing memory can be slow.
        drop(deferred);
        drop(freed);
    }
}

/// How many deferred frees card `card` has outstanding.
pub fn deferred(card: u32) -> usize {
    DEFERRED.lock().iter().filter(|d| d.0 == card).count()
}

/// Whether `cmd` is one of the amdgpu ioctls [`dispatch_async`] answers
/// (they may park): CS, WAIT_CS, GEM_WAIT_IDLE, WAIT_FENCES,
/// FENCE_TO_HANDLE.
pub fn is_async_ioctl(cmd: u32) -> bool {
    let nr = drm_uapi::ioc_nr(cmd);
    [
        uapi::DRM_AMDGPU_CS,
        uapi::DRM_AMDGPU_WAIT_CS,
        uapi::DRM_AMDGPU_GEM_WAIT_IDLE,
        uapi::DRM_AMDGPU_WAIT_FENCES,
        uapi::DRM_AMDGPU_FENCE_TO_HANDLE,
    ]
    .iter()
    .any(|&n| nr == drm_uapi::DRM_COMMAND_BASE + n)
}

/// One open's state the asynchronous amdgpu ioctls act on.
#[allow(missing_debug_implementations)]
pub struct CsOpen<'a> {
    pub vm: &'a VmState,
    pub gem: &'a crate::amdgpu_gem::GemState,
    pub ctx: &'a crate::amdgpu_ctx::CtxState,
    pub syncobjs: &'a narf_lib::sync::SharedRegistryLock<crate::drm::syncobj::SyncObjTable>,
    pub bo_lists: &'a crate::amdgpu_bo_list::BoListTable,
    /// The caller's descriptor table (FENCE_TO_HANDLE's fd forms); `None`
    /// for a kernel caller.
    pub files: Option<&'a dyn narf_filesystem::IoctlContext>,
}

/// `amdgpu_gem_timeout`: a negative (as s64) timeout waits forever,
/// otherwise it is an absolute monotonic deadline.
fn gem_deadline(timeout: u64) -> u64 {
    if (timeout as i64) < 0 {
        u64::MAX
    } else {
        timeout
    }
}

/// Sleep briefly inside an ioctl that waits: until the next Navi22 fence
/// interrupt, and never longer than the previous 100 µs poll period (other
/// families' fences, and any change between the caller's sample and here,
/// still re-sample on that period).
async fn nap() {
    let observed = crate::amdgpu_fence_navi22::change_sequence();
    crate::amdgpu_fence_navi22::wait_change(
        observed,
        narf_time::monotonic_ns().saturating_add(100_000),
    )
    .await;
}

/// Wait for `fences` (a buffer's clear or move), up to five seconds from
/// `started`; `NoDevice` once the card is lost. A caller that `holds_gate`
/// (placement) stops with `Canceled` once a reset waits for it.
pub(crate) async fn wait_kernel(
    card: u32,
    fences: Vec<TcbArc<dyn narf_filesystem::DrmFence>>,
    started: u64,
    holds_gate: bool,
) -> Result<(), FsError> {
    let mut poll_cap = crate::fixture_poll_budget::FixturePollCap::for_deadline_ms(5000);
    for fence in fences {
        while !fence.is_signalled() {
            crate::amdgpu_gem::ensure_placement_live(card)?;
            if holds_gate && resetting(card) {
                return Err(FsError::Canceled);
            }
            if poll_cap.tripped()
                || narf_time::monotonic_ns() >= started.saturating_add(5_000_000_000)
            {
                return Err(FsError::TimedOut);
            }
            nap().await;
        }
    }
    Ok(())
}

struct SubmissionAdmission<'a> {
    // Drop the guard before the sampled foreign fence references.
    guard: crate::amdgpu_gem::PlacementGuard,
    snapshots: Vec<DmaResvSnapshot<'a>>,
    implicit: Vec<TcbArc<dyn narf_filesystem::DrmFence>>,
}

/// `amdgpu_sync_test_fence`: whether a job of the space `own` waits for a fence
/// of `owner` that it finds on a buffer. A move, a clear or another device's
/// work has no owner, and every job waits for it. Of the others a job skips
/// those of its own space (`AMDGPU_SYNC_NE_OWNER`), and for an `explicit`
/// buffer all (`AMDGPU_SYNC_EXPLICIT`).
fn syncs_to(owner: Option<u64>, own: u64, explicit: bool) -> bool {
    owner.is_none_or(|owner| !explicit && owner != own)
}

/// Sample foreign fences outside placement admission. Validate every sampled
/// generation under the card gate before publishing the job's own fences.
async fn admit_submission<'a>(
    card: u32,
    vm: &VmState,
    objects: impl Iterator<Item = &'a TcbArc<crate::amdgpu_gem::GemObject>> + Clone,
    started: u64,
) -> Result<SubmissionAdmission<'a>, FsError> {
    let mut poll_cap = crate::fixture_poll_budget::FixturePollCap::for_deadline_ms(5000);
    loop {
        crate::amdgpu_gem::ensure_placement_live(card)?;
        let mut pending = vm.kernel_fences();
        if vm.clear_abandoned() {
            return Err(FsError::NoDevice);
        }
        let mut snapshots = Vec::new();
        snapshots
            .try_reserve_exact(objects.size_hint().0)
            .map_err(|_| FsError::OutOfMemory)?;
        let mut implicit = Vec::new();
        for object in objects.clone() {
            let snapshot = object.dma_buf().resv.snapshot();
            pending.extend(snapshot.pending(DmaResvUsage::Kernel).cloned());
            let explicit = object.flags & u64::from(uapi::AMDGPU_GEM_CREATE_EXPLICIT_SYNC) != 0;
            implicit.extend(
                snapshot
                    .pending(DmaResvUsage::Read)
                    .filter(|f| syncs_to(f.owner(), vm.owner(), explicit))
                    .cloned(),
            );
            snapshots.push(snapshot);
        }
        if pending.is_empty() {
            let guard = crate::amdgpu_gem::lock_placement_live(card).await?;
            if vm.kernel_fences_clear() && snapshots.iter().all(DmaResvSnapshot::is_current) {
                return Ok(SubmissionAdmission {
                    guard,
                    snapshots,
                    implicit,
                });
            }
        }
        if poll_cap.tripped() || narf_time::monotonic_ns() >= started.saturating_add(5_000_000_000)
        {
            return Err(FsError::TimedOut);
        }
        if pending.is_empty() {
            narf_scheduler::yield_now().await;
        } else {
            wait_kernel(card, pending, started, false).await?;
        }
    }
}

/// `AMDGPU_CS`, `AMDGPU_WAIT_CS`, `AMDGPU_GEM_WAIT_IDLE`,
/// `AMDGPU_WAIT_FENCES` and `AMDGPU_FENCE_TO_HANDLE` on DRM card `card`.
/// CS needs a registered submitter (`Unsupported` without one sends it to the
/// synchronous path). WAIT_IDLE looks at the buffer's reservation without one.
/// Fence queries also resolve retained context jobs while a reset has
/// unregistered or replaced the submitter.
///
/// A CS that meets a reset which keeps VRAM waits for its end and goes to the
/// new submitter, so only a context that lost a job sees an error. A CS whose
/// job was queued is never made again, whatever its answer.
pub async fn dispatch_async(
    card: u32,
    cmd: u32,
    arg: usize,
    open: &CsOpen<'_>,
) -> Result<u64, FsError> {
    let cs = drm_uapi::ioc_nr(cmd) == drm_uapi::DRM_COMMAND_BASE + uapi::DRM_AMDGPU_CS;
    loop {
        let engine = submitter(card);
        let mut queued = false;
        let result = dispatch_on(card, engine.as_ref(), cmd, arg, open, &mut queued).await;
        let reset = engine.is_none_or(|engine| engine.resetting());
        if !cs || queued || !reset || matches!(result, Ok(_) | Err(FsError::Restart)) {
            return result;
        }
        drop(lock_serving(card).await?);
        if submitter(card).is_none() {
            return result;
        }
    }
}

/// [`dispatch_async`] on `engine`, the submitter registered when it began.
/// Sets `queued` once `engine` has a job for the request.
async fn dispatch_on(
    card: u32,
    engine: Option<&Arc<dyn Submitter>>,
    cmd: u32,
    arg: usize,
    open: &CsOpen<'_>,
    queued: &mut bool,
) -> Result<u64, FsError> {
    let nr = drm_uapi::ioc_nr(cmd);
    if nr == drm_uapi::DRM_COMMAND_BASE + uapi::DRM_AMDGPU_CS {
        crate::amdgpu_gem::ensure_placement_live(card)?;
    }
    if nr == drm_uapi::DRM_COMMAND_BASE + uapi::DRM_AMDGPU_WAIT_FENCES {
        return wait_fences(card, engine, arg, open).await;
    }
    if nr == drm_uapi::DRM_COMMAND_BASE + uapi::DRM_AMDGPU_FENCE_TO_HANDLE {
        return fence_to_handle(card, engine, arg, open);
    }
    if nr == drm_uapi::DRM_COMMAND_BASE + uapi::DRM_AMDGPU_WAIT_CS {
        return wait_cs(card, engine, arg, open).await;
    }
    let (vm, gem, ctx) = (open.vm, open.gem, open.ctx);
    if nr == drm_uapi::DRM_COMMAND_BASE + uapi::DRM_AMDGPU_GEM_WAIT_IDLE {
        // `drm_amdgpu_gem_wait_idle_in { handle, flags, timeout }`.
        // SAFETY: `arg` is the ioctl pointer the trap layer validated.
        let bytes = unsafe { copy_in(arg, 16)? };
        let handle = u32::from_le_bytes(bytes[0..4].try_into().unwrap());
        let timeout = gem_deadline(u64::from_le_bytes(bytes[8..16].try_into().unwrap()));
        let object = gem.lookup(handle).ok_or(FsError::NotFound)?;
        // Linux waits on the buffer's reservation (dma_resv_wait_timeout,
        // READ usage): every job that listed it, from any open sharing it
        // through PRIME. A VM_ALWAYS_VALID buffer shares the VM root's
        // reservation, which every job of this address space fences — its
        // last job per ring here. As in Linux a job that failed has ended.
        let mut poll_cap = crate::fixture_poll_budget::FixturePollCap::for_deadline_ms(5000);
        let mut idle = true;
        let always_valid = object.flags & u64::from(uapi::AMDGPU_GEM_CREATE_VM_ALWAYS_VALID) != 0;
        if let Some(engine) = engine.filter(|_| always_valid) {
            for ticket in vm.last_jobs() {
                idle &= engine.wait(ticket, timeout).await.unwrap_or(true);
            }
        }
        for fence in object
            .dma_buf()
            .resv
            .fences(narf_filesystem::dma_buf::DmaResvUsage::Read)
        {
            while idle && !fence.is_signalled() {
                if poll_cap.tripped() || narf_time::monotonic_ns() >= timeout {
                    idle = false;
                    break;
                }
                nap().await;
            }
        }
        let mut out = [0u8; 8];
        out[0..4].copy_from_slice(&u32::from(!idle).to_le_bytes());
        out[4..8].copy_from_slice(&(object.preferred_domains() as u32).to_le_bytes());
        // SAFETY: as above.
        unsafe { copy_out(arg, &out)? };
        return Ok(0);
    }
    if nr != drm_uapi::DRM_COMMAND_BASE + uapi::DRM_AMDGPU_CS {
        return Err(FsError::Unsupported);
    }
    let Some(engine) = engine else {
        return Err(FsError::Unsupported);
    };
    // Terminal recovery can retain admission forever. Refuse before user
    // dependency waits as well, and recheck on each polling iteration.
    crate::amdgpu_gem::ensure_placement_live(card)?;
    let started = narf_time::monotonic_ns();
    let (mut submission, bo_list_handle) = validated(arg, vm, ctx)?;
    engine.validate_submission(&submission)?;
    // amdgpu_ctx_get_entity: a context whose job hung or was canceled
    // fails every later submission with that error.
    let health = ctx.health(submission.ctx_id).ok_or(FsError::InvalidData)?;
    if let Some(error) = health.error() {
        return Err(error);
    }
    // amdgpu_cs_parser_bos: a BO list handle, or the BO_HANDLES chunk, not
    // both (EINVAL); an unknown list is ENOENT. Every listed BO is one this
    // open holds (ENOENT). LINUX-GAP: the list sets no residency.
    // A named list is immutable. Holding its Arc pins the exact version
    // looked up here, including across concurrent replacement or deletion.
    let named;
    let mut resolved = Vec::new();
    let listed: &[TcbArc<crate::amdgpu_gem::GemObject>] =
        match (&submission.bo_handles, bo_list_handle) {
            (Some(_), h) if h != 0 => return Err(FsError::InvalidData),
            (Some(handles), _) => {
                resolved
                    .try_reserve_exact(handles.len())
                    .map_err(|_| FsError::OutOfMemory)?;
                for &handle in handles {
                    resolved.push(gem.lookup(handle).ok_or(FsError::NotFound)?);
                }
                &resolved
            }
            (None, 0) => &[],
            (None, h) => {
                named = open.bo_lists.get(h)?;
                &named
            }
        };
    // amdgpu_cs_p2_syncobj_out / _timeline_signal: unknown handles EINVAL.
    let out: Vec<(
        narf_lib::tcb_arena::TcbArc<crate::drm::syncobj::SyncObjCore>,
        u64,
    )> = {
        let mut out = Vec::with_capacity(submission.out_syncobjs.len());
        let table = open.syncobjs.lock();
        for p in &submission.out_syncobjs {
            let core = table.get(p.handle).map_err(|_| FsError::InvalidData)?;
            out.push((core.core().clone(), p.point));
        }
        out
    };
    // amdgpu_cs_p2_syncobj_in / _timeline_wait: drm_syncobj_find_fence,
    // waiting up to 5 s for an unsubmitted point under WAIT_FOR_SUBMIT.
    let mut waits: Vec<TcbArc<dyn crate::drm::syncobj::DmaFence>> = Vec::new();
    for p in &submission.in_syncobjs {
        let core = open
            .syncobjs
            .lock()
            .get(p.handle)
            .map(|o| o.core().clone())
            .map_err(|_| FsError::NotFound)?;
        loop {
            match crate::drm::syncobj_ioctl::find_fence_step(
                &core,
                p.point,
                u64::from(p.flags),
                started,
            ) {
                Ok(Some(fence)) => {
                    waits.push(fence);
                    break;
                }
                Ok(None) => {
                    crate::amdgpu_gem::ensure_placement_live(card)?;
                    nap().await;
                }
                Err(result) => return result,
            }
        }
    }
    // amdgpu_cs_p2_dependencies: each names a context this open owns, a ring
    // the engine runs and a job that ring emitted (EINVAL otherwise). A
    // scheduled dependency waits only for hardware submission or failure.
    let mut after = Vec::new();
    for d in &submission.dependencies {
        let job = resolve_job(
            card,
            Some(engine),
            ctx,
            d.ctx_id,
            (d.ip_type, d.ip_instance, d.ring),
            d.handle,
            vm.owner(),
        )?;
        if let Some(job) = job {
            let dep: TcbArc<dyn narf_filesystem::DrmFence> = if d.scheduled {
                TcbArc::new(Scheduled(job))
            } else {
                job
            };
            after.push(dep);
        }
    }
    // amdgpu_cs_p1_user_fence: a one-page buffer of this open, with the
    // 8-byte fence inside it, and never a userptr (EINVAL). The rings write
    // aligned values only.
    let user_fence = match submission.user_fence {
        Some((handle, offset)) => {
            let object = gem.lookup(handle).ok_or(FsError::InvalidData)?;
            if object.byte_len != 4096
                || offset > 4096 - 8
                || object.is_userptr()
                || offset % 8 != 0
            {
                return Err(FsError::InvalidData);
            }
            submission.fence_buffer = Some(crate::amdgpu_gart::FenceBuffer::new(
                crate::amdgpu_gem::GemObject::mapping(&object),
                u64::from(offset),
            ));
            Some(object)
        }
        None => None,
    };
    // Scheduler-side dependencies (Linux `amdgpu_cs` + `drm_sched`): the
    // ioctl no longer waits for full GPU completion of the legacy
    // dependencies, the in-syncobj fences, or the implicit sync below
    // before queueing — that serialized the submitting CPU behind the GPU
    // once per frame. The fences travel with the job; its ring's drainer
    // emits it once they signal. A dependency whose job already failed
    // does not refuse the submission: its fence signals (with the error on
    // the failed job's own fence), and the dependent runs, as in Linux.
    // Only the WAIT_FOR_SUBMIT timeline wait above (5 s cap) and the
    // kernel-fence waits below stay in the ioctl.
    let mut deps = after;
    for fence in waits {
        deps.extend(crate::drm::syncobj::to_drm_leaves(&fence));
    }
    // amdgpu_cs_sync_rings: implicit sync on each locked buffer's
    // reservation. The listed BOs and the user fence BO receive the job's
    // write fence. AMDGPU_SYNC_NE_OWNER skips this VM's own job fences.
    let own = vm.owner();
    // Slice and Option iterators have exact bounds. Reuse the same order
    // for every admission attempt and for publishing the new writer.
    let locked = listed.iter().chain(user_fence.as_ref());
    // Hold admission from the final fence check through queue publication,
    // note_job and reservation-fence attachment so a relocator sees the job.
    // Retired foreign references may enter their driver on drop. Declare
    // them before admission so every exit releases the card gate first.
    let mut retired = Vec::new();
    retired
        .try_reserve_exact(locked.size_hint().0)
        .map_err(|_| FsError::OutOfMemory)?;
    let mut admission = admit_submission(card, vm, locked.clone(), started).await?;
    // An edit of this address space that is still queued then goes before the
    // job, which waits for it in its ring's queue.
    vm.make_edits();
    vm.serve_edits();
    deps.append(&mut admission.implicit);
    // One time for all buffers: the card's other clients wait for this gate.
    let moves_until = narf_time::monotonic_ns().saturating_add(crate::amdgpu_vm::RELOCATE_WAIT_NS);
    for object in listed {
        if engine.resetting() {
            // The reset needs the gate held here.
            return Err(FsError::Canceled);
        }
        let to_vram = object.preferred_domains() & u64::from(uapi::AMDGPU_GEM_DOMAIN_VRAM) != 0;
        if object.system() == to_vram && object.cpu_visible() {
            // Failed promotion preserves the current valid placement. A
            // successful move rewrites every affected VM before this job.
            match crate::amdgpu_vm::relocate_until(&admission.guard, object, to_vram, moves_until)
                .await
            {
                Ok(()) => {}
                // These refusals leave the source valid and any submitted
                // move still covered by the real KERNEL-fence wait below.
                Err(
                    FsError::Busy | FsError::NoSpace | FsError::OutOfMemory | FsError::Unsupported,
                ) => {}
                // Lost/uncertain hardware progress is not ordinary pressure
                // fallback, even if a later progress sample becomes readable.
                Err(error) => return Err(error),
            }
            // A failed copy can still own queued DMA. Falling back to the
            // old placement is safe only after that move fence settles.
            wait_kernel(
                card,
                object
                    .dma_buf()
                    .resv
                    .fences(narf_filesystem::dma_buf::DmaResvUsage::Kernel),
                started,
                true,
            )
            .await?;
        }
    }
    // Queue the job behind its scheduler-side dependencies and return its
    // ticket at once; the ring's drainer emits it once they signal.
    let last = submission.ibs.last().ok_or(FsError::InvalidData)?;
    let leader = engine
        .ring_for(last.ip_type, last.ip_instance, last.ring)
        .ok_or(FsError::InvalidData)?;
    let gang = submission.ibs.iter().any(|ib| {
        ib.ip_type != last.ip_type
            && engine.ring_for(ib.ip_type, ib.ip_instance, ib.ring) != Some(leader)
    });
    let timeline = health.timeline(leader, gang);
    let receipt = vm.entity_receipt(timeline, &health, engine)?;
    let seq = engine.submit(vm, &submission, &health, &deps).await?;
    *queued = true;
    note_issued(card, seq);
    // What this space drops from now on waits for this job.
    receipt.record(seq);
    let job = JobFence::on_timeline(engine, card, seq, own, Some(timeline));
    ctx.jobs.record(
        submission.ctx_id,
        (last.ip_type, last.ip_instance, last.ring),
        job.clone(),
    );
    // amdgpu_cs_submit: the job is each locked buffer's writer.
    let addition = [(DmaResvFence::new(job.clone()), DmaResvUsage::Write)];
    for (object, snapshot) in locked.zip(&admission.snapshots) {
        retired.push(object.dma_buf().resv.add_prepared(snapshot, &addition));
    }
    // The job's fence in its reservation is what holds Linux's uf_bo in place.
    // Here the job holds it until no ring can write for it.
    if let Some(buffer) = submission.fence_buffer.take() {
        defer_until(card, alloc::vec![seq], Box::new(buffer));
        // A job that ended before this has no completion left to release it.
        if engine.gone(seq) {
            retire(card, &|ticket| engine.gone(ticket));
        }
    }
    // amdgpu_cs_post_dependencies: a timeline point for a non-zero point,
    // the payload otherwise.
    for (core, point) in out {
        let fence = job.clone() as TcbArc<dyn crate::drm::syncobj::DmaFence>;
        if point != 0 {
            core.add_point(fence, point);
        } else {
            core.replace_fence(Some(fence));
        }
    }
    // `drm_amdgpu_cs_out.handle`. The store may have to wait for its page, so
    // not under the placement gate, which other clients and a reset need.
    drop(admission);
    // SAFETY: as above.
    unsafe { copy_out(arg, &seq.to_le_bytes())? };
    Ok(0)
}

/// `drm_amdgpu_fence { ctx_id, ip_type, ip_instance, ring, seq_no }`.
const FENCE_SIZE: usize = 24;

async fn wait_cs(
    card: u32,
    engine: Option<&Arc<dyn Submitter>>,
    arg: usize,
    open: &CsOpen<'_>,
) -> Result<u64, FsError> {
    // SAFETY: bounded drm_amdgpu_wait_cs input from the ioctl caller.
    let bytes = unsafe { copy_in(arg, 32)? };
    let word = |at: usize| u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap());
    let handle = u64::from_le_bytes(bytes[0..8].try_into().unwrap());
    let deadline = gem_deadline(u64::from_le_bytes(bytes[8..16].try_into().unwrap()));
    let job = resolve_job(
        card,
        engine,
        open.ctx,
        word(28),
        (word(16), word(20), word(24)),
        handle,
        open.vm.owner(),
    )?;
    let done = match &job {
        Some(job) => job.engine.wait(job.seq, deadline).await?,
        None => true,
    };
    if let Some(error) = job.filter(|_| done).and_then(|j| j.engine.error(j.seq)) {
        return Err(error);
    }
    // SAFETY: the output overlays the bounded ioctl input.
    unsafe { copy_out(arg, &u64::from(!done).to_le_bytes())? };
    Ok(0)
}

fn fence_entry(b: &[u8]) -> (u32, (u32, u32, u32), u64) {
    let word = |at: usize| u32::from_le_bytes(b[at..at + 4].try_into().unwrap());
    (
        word(0),
        (word(4), word(8), word(12)),
        u64::from_le_bytes(b[16..24].try_into().unwrap()),
    )
}

/// `amdgpu_cs_wait_fences_ioctl`: in { fences, fence_count, wait_all,
/// timeout_ns }; out { status, first_signaled }. A zero count is EINVAL;
/// WAIT_ALL resolves and waits in order, stopping at the first timeout
/// (status 0); WAIT_ANY resolves every fence first (an error fails the
/// call), an already-signalled one answers at once, a timeout leaves
/// `first_signaled` all-ones.
async fn wait_fences(
    card: u32,
    engine: Option<&Arc<dyn Submitter>>,
    arg: usize,
    open: &CsOpen<'_>,
) -> Result<u64, FsError> {
    // SAFETY: `arg` is the ioctl struct pointer; 24 bytes.
    let b = unsafe { copy_in(arg, 24)? };
    let fences_ptr = u64::from_le_bytes(b[0..8].try_into().unwrap());
    let count = u32::from_le_bytes(b[8..12].try_into().unwrap()) as usize;
    let wait_all = u32::from_le_bytes(b[12..16].try_into().unwrap()) != 0;
    let deadline = gem_deadline(u64::from_le_bytes(b[16..24].try_into().unwrap()));
    if count == 0 {
        return Err(FsError::InvalidData);
    }
    if count > 1 << 16 {
        return Err(FsError::OutOfMemory);
    }
    // SAFETY: the caller's fence array; copy_in bounds and brackets it.
    let raw = unsafe { copy_in(fences_ptr as usize, count * FENCE_SIZE)? };
    let resolve = |e: &[u8]| {
        let (ctx_id, ip, seq) = fence_entry(e);
        resolve_job(card, engine, open.ctx, ctx_id, ip, seq, open.vm.owner())
    };
    let reply = |status: bool, first: u32| {
        let mut out = [0u8; 24];
        out[0..4].copy_from_slice(&u32::from(status).to_le_bytes());
        out[4..8].copy_from_slice(&first.to_le_bytes());
        // SAFETY: as above.
        unsafe { copy_out(arg, &out) }.map(|()| 0)
    };
    if wait_all {
        let mut status = true;
        for e in raw.chunks_exact(FENCE_SIZE) {
            let Some(job) = resolve(e)? else {
                continue;
            };
            if !job.engine.wait(job.seq, deadline).await? {
                status = false;
                break;
            }
            if let Some(error) = job.engine.error(job.seq) {
                return Err(error);
            }
        }
        return reply(status, 0);
    }
    let mut tickets = Vec::with_capacity(count);
    for (i, e) in raw.chunks_exact(FENCE_SIZE).enumerate() {
        match resolve(e)? {
            Some(job) => tickets.push(job),
            None => return reply(true, i as u32),
        }
    }
    let mut poll_cap = crate::fixture_poll_budget::FixturePollCap::for_deadline_ms(5000);
    loop {
        if let Some(i) = tickets.iter().position(|j| j.engine.signalled(j.seq)) {
            if let Some(error) = tickets[i].engine.error(tickets[i].seq) {
                return Err(error);
            }
            return reply(true, i as u32);
        }
        if poll_cap.tripped() || narf_time::monotonic_ns() >= deadline {
            return reply(false, !0);
        }
        nap().await;
    }
}

/// `amdgpu_cs_fence_to_handle_ioctl`: in { drm_amdgpu_fence, what, pad };
/// out { handle }. The fence resolves first (its errors win); a job never
/// named (handle 0) is the signalled stub. `what`: a new syncobj handle, a
/// syncobj fd, or a sync_file fd (both O_CLOEXEC); anything else EINVAL.
fn fence_to_handle(
    card: u32,
    engine: Option<&Arc<dyn Submitter>>,
    arg: usize,
    open: &CsOpen<'_>,
) -> Result<u64, FsError> {
    // SAFETY: `arg` is the ioctl struct pointer; 32 bytes.
    let b = unsafe { copy_in(arg, 32)? };
    let (ctx_id, ip, seq) = fence_entry(&b[0..FENCE_SIZE]);
    let what = u32::from_le_bytes(b[24..28].try_into().unwrap());
    let fence: TcbArc<dyn crate::drm::syncobj::DmaFence> =
        match resolve_job(card, engine, open.ctx, ctx_id, ip, seq, open.vm.owner())? {
            Some(job) => job,
            None => crate::drm::syncobj::stub(),
        };
    let report = |handle: u32| {
        // SAFETY: `out.handle` at offset 0.
        unsafe { copy_out(arg, &handle.to_le_bytes()) }
    };
    const EMFILE: i64 = 24;
    const EOPNOTSUPP: i64 = 95;
    match what {
        uapi::AMDGPU_FENCE_TO_HANDLE_GET_SYNCOBJ => {
            let handle = crate::drm::syncobj_ioctl::lock_with_room(open.syncobjs)?
                .create_with_fence(fence)
                .map_err(|_| FsError::OutOfMemory)?;
            report(handle)?;
            Ok(0)
        }
        uapi::AMDGPU_FENCE_TO_HANDLE_GET_SYNCOBJ_FD => {
            let Some(files) = open.files else {
                return Ok((-EOPNOTSUPP) as u64);
            };
            let core = crate::drm::syncobj::SyncObjCore::new(Some(fence));
            let Ok(fd) = files.install_file(crate::drm::syncobj_ioctl::syncobj_file(core), true)
            else {
                return Ok((-EMFILE) as u64);
            };
            report(fd as u32)?;
            Ok(0)
        }
        uapi::AMDGPU_FENCE_TO_HANDLE_GET_SYNC_FILE_FD => {
            let Some(files) = open.files else {
                return Ok((-EOPNOTSUPP) as u64);
            };
            let mut report = |fd: i32| report(fd as u32);
            match files.install_sync_file(crate::drm::syncobj::to_drm_leaves(&fence), &mut report) {
                Ok(_) => Ok(0),
                Err(narf_filesystem::InstallFdError::NoDescriptor) => Ok((-EMFILE) as u64),
                Err(narf_filesystem::InstallFdError::Report(e)) => Err(e),
            }
        }
        _ => Err(FsError::InvalidData),
    }
}

/// The `drm_amdgpu_cs` request at `arg`, read and validated, with its
/// `bo_list_handle`.
fn validated(
    arg: usize,
    vm: &VmState,
    ctx: &crate::amdgpu_ctx::CtxState,
) -> Result<(Submission, u32), FsError> {
    // `union drm_amdgpu_cs`: in { ctx_id, bo_list_handle, num_chunks, flags,
    // chunks } is 24 bytes and larger than out { handle }.
    // SAFETY: `arg` is the ioctl pointer the trap layer validated (or
    // kernel-owned on the test path).
    let bytes = unsafe { copy_in(arg, 24)? };
    let ctx_id = u32::from_le_bytes(bytes[0..4].try_into().unwrap());
    let bo_list_handle = u32::from_le_bytes(bytes[4..8].try_into().unwrap());
    let num_chunks = u32::from_le_bytes(bytes[8..12].try_into().unwrap());
    let flags = u32::from_le_bytes(bytes[12..16].try_into().unwrap());
    let chunks_ptr = u64::from_le_bytes(bytes[16..24].try_into().unwrap());
    // No submission flags are defined, so any is a client expecting something
    // this does not do.
    if flags != 0 {
        return Err(FsError::InvalidData);
    }
    Ok((
        parse(ctx_id, num_chunks, chunks_ptr, vm, ctx)?,
        bo_list_handle,
    ))
}

/// `DRM_IOCTL_AMDGPU_CS` for one open.
pub fn dispatch(
    cmd: u32,
    arg: usize,
    vm: &VmState,
    ctx: &crate::amdgpu_ctx::CtxState,
) -> Result<u64, FsError> {
    if drm_uapi::ioc_nr(cmd) != drm_uapi::DRM_COMMAND_BASE + uapi::DRM_AMDGPU_CS {
        return Err(FsError::Unsupported);
    }
    let (submission, bo_list_handle) = validated(arg, vm, ctx)?;
    let _ = (submission, bo_list_handle);

    // Parsed and valid — and refused, because there is no engine reading a
    // ring. Returning a fence handle here would have a client wait forever on
    // work that will never run. See the module LINUX-GAP.
    //
    // `out.handle` is deliberately NOT written: a client that ignores the
    // error must not find a plausible handle in its buffer.
    let _ = copy_out;
    Err(FsError::NotFound)
}

#[cfg(feature = "kernel-test")]
#[path = "amdgpu_cs_liveness_tests.rs"]
mod liveness_tests;

#[cfg(feature = "kernel-test")]
#[path = "amdgpu_ioctl_parity_tests.rs"]
mod ioctl_parity_tests;
