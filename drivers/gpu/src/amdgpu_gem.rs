// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md#linux-kernel-credits.
// Modified 2026-12-26: requester-scoped DMA and CPU/device address separation.

//! amdgpu GEM buffer objects — `amdgpu_gem.c`.
//!
//! The four ioctls a Mesa client needs before it can put anything in memory:
//! `GEM_CREATE` allocates a buffer, `GEM_MMAP` hands back an offset the client
//! `mmap`s, `GEM_OP` reads a buffer's creation parameters back, and
//! `GEM_WAIT_IDLE` waits for the GPU to stop touching it. `GEM_CLOSE` (a
//! generic DRM ioctl) destroys one.
//!
//! ## Handles are per-open, and that is a security property
//!
//! Linux's GEM handles live in `struct drm_file`, so handle 3 in one client's
//! fd and handle 3 in another's are unrelated objects. That is what stops one
//! client reaching another's buffers by guessing a small integer, and it
//! matters here because the render node is opened by every GL client on the
//! system. The state therefore hangs off the per-open file object, not off the
//! card — unlike the KMS dumb-buffer table, which is card-global because a
//! dumb handle is shared deliberately between a compositor's own opens.
//!
//! Render opens and native-display primary opens allocate compact handles
//! starting at one. Native dumb buffers use this same per-open table. This
//! matters to libdrm's dense handle-indexed pointer array: starting at
//! 0x40000000 makes its first insertion allocate and zero over 8 GiB.
//! Fake mmap offsets have a separate high namespace; their routing tag must
//! never become the userspace GEM handle. Legacy primary cards that still
//! own dumb buffers in a separate card-global table retain their disjoint
//! handle range until that older KMS path also gains per-open ownership.
//!
//! ## Placement
//!
//! A buffer allowed in VRAM, on a card that registered a [`VramHeap`], is a
//! reservation in that card's owned VRAM pool: its entries carry the
//! physical VRAM address (`gmc_v1x_0_get_vm_pde`'s translation) without
//! SYSTEM, and the CPU maps it through the BAR. Anything else — every APU
//! buffer, a GTT buffer, or VRAM falling back to GTT when the heap is full —
//! is system memory from the buddy allocator, which the GPU reaches as
//! SYSTEM pages through its requester DMA domain: power-of-two chunks
//! covering exactly its pages, as TTM backs a GTT BO with scattered pages,
//! within a GTT limit of half of RAM (TTM's default page limit).
//!
//! A `NO_CPU_ACCESS` buffer goes first to the heap's VRAM past the BAR
//! ([`UnmappedHeap`]), when the card has some. The CPU cannot clear that, so
//! the card's engine does ([`VramClear`]), and the clear's fence becomes the
//! buffer's KERNEL fence: every job that may touch the buffer waits for it
//! (`amdgpu_cs`, `GEM_VA`), as Linux attaches amdgpu_fill_buffer's fence to
//! the new BO. Such a buffer has no CPU mapping at all.
//!
//! Visible VRAM buffers can be evicted to GTT under pressure and promoted
//! on validation. Promotion is a single async move through the card's SDMA
//! copy engine when it has one (`KernelOp::Copy`): the move is issued with a
//! move fence and does not wait for the buffer to go idle, so a buffer in
//! flight every frame can still be promoted — Linux's TTM move shape. The
//! replaced source backing is retained until the buffer's fences signal and
//! the jobs of every space that maps it have ended, so in-flight readers
//! never see freed memory. Only the CPU-copy fallback
//! waits for idle. `NO_CPU_ACCESS` promotion goes to the heap's VRAM past
//! the BAR (the hidden pool), never to scarce visible VRAM; a lookup that
//! cannot place it there leaves the buffer in GTT rather than misplacing
//! it. Every VRAM buffer is cleared before anyone can read it, as
//! amdgpu_gem_create_ioctl always sets `AMDGPU_GEM_CREATE_VRAM_CLEARED`: by
//! an async SDMA fill, or through the BAR on a card without one. Jobs and
//! CPU mappings wait for the fill's KERNEL fence. Shared handles and PRIME
//! exports retain identity, while address leases pin backing. The
//! async move path rebinds their VMs under card admission exclusion. CPU
//! mappings, the rings' user-fence writes and invisible VRAM still pin
//! placement. Allocation or copy failure preserves the source.
//! GEM_SET_PLACEMENT records the normal-domain preference; eligible buffers
//! apply it on lookup or CS validation. GEM_WAIT_IDLE is handled by
//! amdgpu_cs::dispatch_async on running cards.
//!
//! `GEM_USERPTR` pins the caller's pages at creation (Linux faults them with
//! HMM and re-validates through an MMU interval notifier). Fork copies pinned
//! pages for the child, so the pins keep aliasing the creator's memory.
//! LINUX-GAP: without a notifier the pins are a snapshot: a later CPU remap or
//! munmap leaves the GPU on the pinned frames, never on freed memory.
//! `GEM_LIST_HANDLES` is not implemented and returns EINVAL.

use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use core::future::Future;
use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

use narf_filesystem::killable::killable;
use narf_filesystem::FsError;
use narf_lib::sync::IrqSafeSpinLock;

use crate::amdgpu_uapi as uapi;
use crate::drm_ioctl_bridge::{copy_in, copy_out};
use crate::drm_uapi;
use narf_lib::tcb_arena::TcbArc;
#[path = "amdgpu_gem_accounting.rs"]
pub(crate) mod accounting;
#[path = "amdgpu_cpu_mapping.rs"]
pub(crate) mod cpu_mapping;
#[path = "amdgpu_gem_stats.rs"]
pub(crate) mod stats;
pub use cpu_mapping::{release_cpu_frame, retain_cpu_frame};

const HANDLE_BASE: u32 = 1;
const LEGACY_PRIMARY_HANDLE_BASE: u32 = 0x4000_0000;
/// A routing tag in mmap's page-offset namespace, not a GEM handle.
pub(crate) const MMAP_PAGE_BASE: u64 = 0x4000_0000;

pub(crate) const fn mmap_offset(handle: u32) -> u64 {
    (MMAP_PAGE_BASE + handle as u64) << 12
}

fn mmap_handle(offset: u64) -> Option<u32> {
    if offset & (PAGE_SIZE - 1) != 0 {
        return None;
    }
    u32::try_from((offset >> 12).checked_sub(MMAP_PAGE_BASE)?)
        .ok()
        .filter(|&handle| handle != 0)
}

/// `DRM_IOCTL_GEM_CLOSE`'s command number — generic DRM, not amdgpu-private.
pub(crate) const DRM_GEM_CLOSE_NR: u32 = 0x09;

const PAGE_SIZE: u64 = 4096;

/// A discrete card's VRAM that client buffers may take: its owned pool, and
/// how a pool (GPU framebuffer) address becomes the physical VRAM address
/// page-table entries carry — `address - fb_base + fb_offset`, as
/// `gmc_v1x_0_get_vm_pde` subtracts `vram_start` and adds
/// `vram_base_offset`.
#[derive(Clone, Debug)]
pub struct VramHeap {
    pub pool: crate::amdgpu_vram::Pool,
    pub fb_base: u64,
    pub fb_offset: u64,
    /// The card's VRAM past the CPU-visible BAR, if it has some to give.
    pub unmapped: Option<UnmappedHeap>,
}

/// VRAM no CPU mapping reaches, for `NO_CPU_ACCESS` buffers, and the engine
/// that clears it.
#[derive(Clone, Debug)]
pub struct UnmappedHeap {
    pub pool: crate::amdgpu_vram::UnmappedPool,
    pub clear: Arc<dyn VramClear>,
    pub transfer: Option<Arc<dyn VramTransfer>>,
}

/// Copy an idle allocation between invisible VRAM and private System backing.
/// Success means every byte has landed. The caller retains card admission and
/// all source mappings until the copy finishes. Queued work must independently
/// retain its allocations and attach a KERNEL fence to `object` before yielding;
/// cancellation cannot release memory or permit writers still reached by DMA.
pub trait VramTransfer: Send + Sync + core::fmt::Debug {
    fn read<'a>(
        &'a self,
        object: narf_lib::tcb_arena::TcbArc<GemObject>,
        source: narf_lib::tcb_arena::TcbArc<GemPlacement>,
        destination: &'a mut GemPlacement,
    ) -> core::pin::Pin<
        alloc::boxed::Box<dyn core::future::Future<Output = Result<(), FsError>> + Send + 'a>,
    >;
    fn write<'a>(
        &'a self,
        _object: narf_lib::tcb_arena::TcbArc<GemObject>,
        _source: narf_lib::tcb_arena::TcbArc<GemPlacement>,
        _destination: narf_lib::tcb_arena::TcbArc<GemPlacement>,
    ) -> core::pin::Pin<
        alloc::boxed::Box<dyn core::future::Future<Output = Result<(), FsError>> + Send + 'a>,
    > {
        alloc::boxed::Box::pin(async { Err(FsError::Unsupported) })
    }
}

/// Each card's engine for moves that must not be CPU copies (a GFX12 DCC
/// buffer's, `moves_by_engine`), by card index. Unlike the heap it stays
/// registered while suspend's evict_all runs with the heap withdrawn.
static TRANSFERS: IrqSafeSpinLock<narf_lib::tcb_arena::TcbVec<(u32, Arc<dyn VramTransfer>)>> =
    IrqSafeSpinLock::new(narf_lib::tcb_arena::TcbVec::new());

/// Let DRM card `card` move buffers through `transfer` (None: no engine)
/// when its heap has no transfer past the BAR, or while the heap is
/// withdrawn.
pub fn register_vram_transfer(card: u32, transfer: Option<Arc<dyn VramTransfer>>) {
    let mut table = TRANSFERS.lock();
    table.retain(|(c, _)| *c != card);
    if let Some(transfer) = transfer {
        table.push((card, transfer));
    }
}

/// Card `card`'s transfer engine: its heap's past the BAR, else the one
/// `register_vram_transfer` gave it.
pub(crate) fn vram_transfer(card: u32) -> Option<Arc<dyn VramTransfer>> {
    vram_heap(card)
        .and_then(|heap| heap.unmapped)
        .and_then(|heap| heap.transfer)
        .or_else(|| {
            TRANSFERS
                .lock()
                .iter()
                .find(|(c, _)| *c == card)
                .map(|(_, t)| t.clone())
        })
}

pub(crate) async fn readback(
    gate: &PlacementGuard,
    object: &narf_lib::tcb_arena::TcbArc<GemObject>,
    source: &narf_lib::tcb_arena::TcbArc<GemPlacement>,
    destination: &mut GemPlacement,
) -> Result<(), FsError> {
    let reader = vram_transfer(gate.card()).ok_or(FsError::Unsupported)?;
    reader
        .read(object.clone(), source.clone(), destination)
        .await
}

pub(crate) async fn upload(
    gate: &PlacementGuard,
    object: &narf_lib::tcb_arena::TcbArc<GemObject>,
    source: &narf_lib::tcb_arena::TcbArc<GemPlacement>,
    destination: &narf_lib::tcb_arena::TcbArc<GemPlacement>,
) -> Result<(), FsError> {
    let writer = vram_transfer(gate.card()).ok_or(FsError::Unsupported)?;
    writer
        .write(object.clone(), source.clone(), destination.clone())
        .await
}

pub(crate) fn hidden_destination(card: u32, object: &GemObject) -> Result<GemPlacement, FsError> {
    if object.flags & u64::from(uapi::AMDGPU_GEM_CREATE_NO_CPU_ACCESS) == 0 {
        return Err(FsError::Unsupported);
    }
    let heap = vram_heap(card).ok_or(FsError::NoDevice)?;
    let hidden = heap.unmapped.clone().ok_or(FsError::Unsupported)?;
    if hidden.transfer.is_none() {
        return Err(FsError::Unsupported);
    }
    let align = object
        .alignment
        .max(PAGE_SIZE)
        .checked_next_power_of_two()
        .ok_or(FsError::InvalidData)?;
    let held = reserve_hidden(
        &heap,
        &hidden,
        object.card,
        object.flags,
        object.byte_len,
        align,
    )
    .map_err(|_| FsError::NoSpace)?;
    let gpu = held
        .address()
        .checked_sub(heap.fb_base)
        .and_then(|a| a.checked_add(heap.fb_offset))
        .ok_or(FsError::InvalidData)?;
    crate::amdgpu_vm::make_pte(gpu, 0)?;
    crate::amdgpu_vm::make_pte(gpu + object.byte_len - PAGE_SIZE, 0)?;
    Ok(GemPlacement {
        phys: 0,
        gpu,
        system: false,
        byte_len: object.byte_len,
        backing: Backing::Unmapped {
            _held: Arc::new(held),
        },
        dma: None,
        gart: crate::amdgpu_gart::Entry::default(),
        wipe: wipe_on_release(object.card, object.flags),
    })
}

/// Clears VRAM the CPU cannot reach.
pub trait VramClear: Send + Sync + core::fmt::Debug {
    /// Queue zeroing `bytes` of VRAM at framebuffer-aperture address
    /// `address`. The fence signals once the zeros have landed; nothing
    /// may read the range before then. An error queued nothing.
    ///
    /// The request keeps `held`, which owns the range, until the engine is
    /// done with it: a buffer closed before its clear ran returns the range
    /// to its pool only then, so the zeros never land on a next owner's
    /// bytes. A clear that is given up signals too, with a negative
    /// [`status`](narf_filesystem::DrmFence::status).
    fn clear(
        &self,
        address: u64,
        bytes: u64,
        held: Arc<dyn Send + Sync>,
    ) -> Result<TcbArc<dyn narf_filesystem::DrmFence>, FsError>;
}

/// Each card's engine for clearing visible VRAM the CPU could also zero
/// (an SDMA fill), by card index. Mirrors [`TRANSFERS`]: the heap's hidden
/// pool carries its own clearer, while visible-VRAM fills come from the
/// card's registered clearer, if it has one. Stays registered while
/// suspend's evict_all runs with the heap withdrawn.
static CLEARERS: IrqSafeSpinLock<narf_lib::tcb_arena::TcbVec<(u32, Arc<dyn VramClear>)>> =
    IrqSafeSpinLock::new(narf_lib::tcb_arena::TcbVec::new());

/// Let DRM card `card` clear visible VRAM through `clearer` (None: no
/// engine; callers fall back to a CPU zero).
pub fn register_vram_clearer(card: u32, clearer: Option<Arc<dyn VramClear>>) {
    let replaced = {
        let mut table = CLEARERS.lock();
        let at = table.iter().position(|(c, _)| *c == card);
        let replaced = at.map(|at| table.swap_remove(at));
        if let Some(clearer) = clearer {
            table.push((card, clearer));
        }
        replaced
    };
    // Without the lock: what its requests keep may ask for a clearer.
    drop(replaced);
}

/// Card `card`'s visible-VRAM clearer, if one is registered.
pub(crate) fn vram_clearer(card: u32) -> Option<Arc<dyn VramClear>> {
    CLEARERS
        .lock()
        .iter()
        .find(|(c, _)| *c == card)
        .map(|(_, c)| c.clone())
}

/// Each DRM card's client VRAM heap, by card index.
static HEAPS: IrqSafeSpinLock<narf_lib::tcb_arena::TcbVec<(u32, VramHeap)>> =
    IrqSafeSpinLock::new(narf_lib::tcb_arena::TcbVec::new());

/// Let clients of DRM card `card` place buffers in `heap`, replacing any
/// earlier heap. Buffers already created keep their placement.
pub fn register_vram_heap(card: u32, heap: VramHeap) {
    stats::register(card);
    let mut heaps = HEAPS.lock();
    heaps.retain(|(c, _)| *c != card);
    heaps.push((card, heap));
}

/// Stop placing new buffers of DRM card `card` in VRAM.
pub fn unregister_vram_heap(card: u32) {
    HEAPS.lock().retain(|(c, _)| *c != card);
}

/// A card's client VRAM heap in bytes: `(size, used)` of its CPU-visible
/// pool and of its pool past the BAR (0, 0 without one).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HeapUsage {
    pub visible: (u64, u64),
    pub unmapped: (u64, u64),
}

/// What DRM card `card`'s client VRAM heap holds, if it has one.
pub fn vram_heap_usage(card: u32) -> Option<HeapUsage> {
    let heap = vram_heap(card)?;
    let visible = heap.pool.size();
    let unmapped = heap.unmapped.as_ref().map_or((0, 0), |u| {
        (u.pool.size(), u.pool.size() - u.pool.available())
    });
    Some(HeapUsage {
        visible: (visible, visible - heap.pool.available()),
        unmapped,
    })
}

fn vram_heap(card: u32) -> Option<VramHeap> {
    HEAPS
        .lock()
        .iter()
        .find(|(c, _)| *c == card)
        .map(|(_, h)| h.clone())
}

/// The GFX12 cards (whose GFX12_DCC buffers are compressed in VRAM) and
/// each one's DCC VRAM alignment (`amdgpu_gmc_get_dcc_alignment`, maybe
/// 0), by card index. Any other card treats the flag as Linux's
/// pre-GFX12 parts do: no DCC placement, plain copies. Kept across heap
/// withdrawal (suspend), so evict_all still knows what it moves.
static DCC_ALIGNMENT: IrqSafeSpinLock<narf_lib::tcb_arena::TcbVec<(u32, u64)>> =
    IrqSafeSpinLock::new(narf_lib::tcb_arena::TcbVec::new());

/// Make DRM card `card` a GFX12 card whose GFX12_DCC buffers take VRAM
/// alignment `alignment` ([`gmc_v12_dcc_alignment`]; None: not GFX12).
/// Set before its heap is registered, so every DCC placement honours it.
pub fn set_gfx12_dcc(card: u32, alignment: Option<u64>) {
    let mut table = DCC_ALIGNMENT.lock();
    table.retain(|(c, _)| *c != card);
    if let Some(alignment) = alignment {
        table.push((card, alignment));
    }
}

/// Whether `object` is a GFX12_DCC buffer of a GFX12 card: VRAM holds it
/// compressed, so moving it in or out of VRAM is a decompressing read or a
/// compressing write of its engine (amdgpu_ttm_copy_mem_to_mem's
/// READ_DECOMPRESSED / WRITE_COMPRESSED), never a CPU copy of its bytes.
pub(crate) fn moves_by_engine(object: &GemObject) -> bool {
    object.flags & u64::from(uapi::AMDGPU_GEM_CREATE_GFX12_DCC) != 0
        && object
            .card
            .is_some_and(|card| DCC_ALIGNMENT.lock().iter().any(|(c, _)| *c == card))
}

/// amdgpu_ttm_copy_mem_to_mem's copy flags for one move of `object`: from
/// VRAM (`from_vram`) READ_DECOMPRESSED for a GFX12_DCC buffer; into VRAM
/// (`to_vram`) WRITE_COMPRESSED with its tiling flags' GFX12 DCC max
/// compressed block, number type, data format and write-compress disable.
/// No TMZ (NARF has no TMZ buffers).
pub(crate) fn ttm_copy_flags(object: &GemObject, from_vram: bool, to_vram: bool) -> u32 {
    use crate::amdgpu_sdma_navi48 as sdma;
    if object.flags & u64::from(uapi::AMDGPU_GEM_CREATE_GFX12_DCC) == 0 {
        return 0;
    }
    let mut flags = 0;
    if from_vram {
        flags |= sdma::AMDGPU_COPY_FLAGS_READ_DECOMPRESSED;
    }
    if to_vram {
        let tiling = object.tiling_flags();
        let get = |shift: u32, mask: u32| (tiling >> shift) as u32 & mask;
        let max_com = get(
            uapi::AMDGPU_TILING_GFX12_DCC_MAX_COMPRESSED_BLOCK_SHIFT,
            uapi::AMDGPU_TILING_GFX12_DCC_MAX_COMPRESSED_BLOCK_MASK,
        );
        let num_type = get(
            uapi::AMDGPU_TILING_GFX12_DCC_NUMBER_TYPE_SHIFT,
            uapi::AMDGPU_TILING_GFX12_DCC_NUMBER_TYPE_MASK,
        );
        let data_format = get(
            uapi::AMDGPU_TILING_GFX12_DCC_DATA_FORMAT_SHIFT,
            uapi::AMDGPU_TILING_GFX12_DCC_DATA_FORMAT_MASK,
        );
        let write_compress_disable = get(
            uapi::AMDGPU_TILING_GFX12_DCC_WRITE_COMPRESS_DISABLE_SHIFT,
            uapi::AMDGPU_TILING_GFX12_DCC_WRITE_COMPRESS_DISABLE_MASK,
        );
        flags |= sdma::AMDGPU_COPY_FLAGS_WRITE_COMPRESSED
            | (max_com & sdma::AMDGPU_COPY_FLAGS_MAX_COMPRESSED_MASK)
                << sdma::AMDGPU_COPY_FLAGS_MAX_COMPRESSED_SHIFT
            | (num_type & sdma::AMDGPU_COPY_FLAGS_NUMBER_TYPE_MASK)
                << sdma::AMDGPU_COPY_FLAGS_NUMBER_TYPE_SHIFT
            | (data_format & sdma::AMDGPU_COPY_FLAGS_DATA_FORMAT_MASK)
                << sdma::AMDGPU_COPY_FLAGS_DATA_FORMAT_SHIFT
            | (write_compress_disable & sdma::AMDGPU_COPY_FLAGS_WRITE_COMPRESS_DISABLE_MASK)
                << sdma::AMDGPU_COPY_FLAGS_WRITE_COMPRESS_DISABLE_SHIFT;
    }
    flags
}

/// `gmc_v12_0_get_dcc_alignment` for GC `gc` with discovery's
/// `max_texture_channel_caches` (gc_info's gc_num_gl2c / gc_num_tccs):
/// TCCs / 4 (a power-of-two count) or the count rounded up to a power of
/// two, times the count, KiB; 0 on any GC but 12.0.0 and 12.0.1. In
/// unsigned int arithmetic, as Linux computes it.
pub const fn gmc_v12_dcc_alignment(gc: (u8, u8, u8), max_texture_channel_caches: u32) -> u32 {
    if !matches!(gc, (12, 0, 0) | (12, 0, 1)) {
        return 0;
    }
    let n = max_texture_channel_caches;
    let alignment = if n.is_power_of_two() {
        n / 4
    } else {
        match n.checked_next_power_of_two() {
            Some(a) => a,
            None => 0,
        }
    };
    alignment.wrapping_mul(n).wrapping_mul(1024)
}

/// amdgpu_vram_mgr_new's adjust_dcc_size for a buffer of `flags` on card
/// `card`: the card's DCC alignment for a GFX12_DCC buffer, else 0. NARF
/// places every VRAM buffer as one reservation, so a DCC buffer takes the
/// VRAM_CONTIGUOUS path's power-of-two block wherever it lands in VRAM
/// (create, every move back, and so the scanout pin, for which prepare_fb
/// sets VRAM_CONTIGUOUS) and, where no block is free, its own size at the
/// DCC alignment (`Pool::reserve_dcc`). This native range-allocation
/// fallback needs no temporary larger block and remains contiguous.
fn dcc_adjust(card: Option<u32>, flags: u64) -> u64 {
    if flags & u64::from(uapi::AMDGPU_GEM_CREATE_GFX12_DCC) == 0 {
        return 0;
    }
    let Some(card) = card else {
        return 0;
    };
    DCC_ALIGNMENT
        .lock()
        .iter()
        .find(|(c, _)| *c == card)
        .map_or(0, |(_, a)| *a)
}

/// Prefer a large aligned block for whole GPU VM fragments, as in Linux
/// amdgpu_vram_mgr_new (amdgpu_vram_mgr.c, ecd997b0189a). Fragment alignment
/// is optional: a fragmented heap can still satisfy the caller's alignment.
fn reserve_fragment_aligned<T>(
    size: u64,
    align: u64,
    mut reserve: impl FnMut(u64) -> Result<T, crate::amdgpu_vram::Error>,
) -> Result<T, crate::amdgpu_vram::Error> {
    let fragment = crate::amdgpu_vm::Geometry::GMC11.fragment_bytes();
    if align.is_power_of_two() && align < fragment && size >= fragment && size % fragment == 0 {
        match reserve(fragment) {
            Err(crate::amdgpu_vram::Error::Exhausted) => {}
            result => return result,
        }
    }
    reserve(align)
}

/// Reserve `byte_len` bytes of `heap`'s visible VRAM for a buffer of
/// `flags` on `card`: at `align` (the buffer's power-of-two alignment), or
/// for a GFX12 DCC buffer as amdgpu_vram_mgr_new places one
/// (`Pool::reserve_dcc`).
fn reserve_visible(
    heap: &VramHeap,
    card: Option<u32>,
    flags: u64,
    byte_len: u64,
    align: u64,
) -> Result<crate::amdgpu_vram::Reservation, crate::amdgpu_vram::Error> {
    match dcc_adjust(card, flags) {
        0 => reserve_fragment_aligned(byte_len, align, |a| heap.pool.reserve_aligned(byte_len, a)),
        dcc => heap.pool.reserve_dcc(byte_len, dcc, heap.fb_base),
    }
}

/// [`reserve_visible`] past the BAR.
fn reserve_hidden(
    heap: &VramHeap,
    hidden: &UnmappedHeap,
    card: Option<u32>,
    flags: u64,
    byte_len: u64,
    align: u64,
) -> Result<crate::amdgpu_vram::UnmappedReservation, crate::amdgpu_vram::Error> {
    match dcc_adjust(card, flags) {
        0 => reserve_fragment_aligned(byte_len, align, |a| {
            hidden.pool.reserve_aligned(byte_len, a)
        }),
        dcc => hidden.pool.reserve_dcc(byte_len, dcc, heap.fb_base),
    }
}

/// Whether card `card`'s VRAM has no room for `object`: past the BAR for a
/// buffer without CPU access, in the visible heap for any other. False without
/// such a heap, which the move itself reports.
pub(crate) fn vram_full(card: u32, object: &GemObject) -> bool {
    let Some(heap) = vram_heap(card) else {
        return false;
    };
    let Some(align) = object.alignment.max(PAGE_SIZE).checked_next_power_of_two() else {
        return false;
    };
    let (flags, bytes) = (object.flags, object.byte_len);
    if flags & u64::from(uapi::AMDGPU_GEM_CREATE_NO_CPU_ACCESS) == 0 {
        return reserve_visible(&heap, object.card, flags, bytes, align).is_err();
    }
    heap.unmapped
        .as_ref()
        .filter(|hidden| hidden.transfer.is_some())
        .is_some_and(|hidden| {
            reserve_hidden(&heap, hidden, object.card, flags, bytes, align).is_err()
        })
}

/// `AMDGPU_GEM_DOMAIN_MASK`, from the mirror — it was hand-composed here
/// until the mirror gained the composite the C header actually defines.
const DOMAIN_MASK: u64 = uapi::AMDGPU_GEM_DOMAIN_MASK as u64;

/// The CPU/GTT/VRAM domains, which may be combined freely.
const NORMAL_DOMAINS: u64 = (uapi::AMDGPU_GEM_DOMAIN_CPU
    | uapi::AMDGPU_GEM_DOMAIN_GTT
    | uapi::AMDGPU_GEM_DOMAIN_VRAM) as u64;

/// `AMDGPU_GEM_CREATE_SETTABLE_MASK` — the create flags userspace may set.
///
/// Spelled out rather than referenced because the mask is the ABI: a flag not
/// in it is EINVAL, and silently accepting one would let a client believe it
/// got a property (encryption, say) that it did not.
/// Transcribed from `amdgpu_gem.h`, not inferred from the flag list — the two
/// differ. `VRAM_CONTIGUOUS` looks settable and is not (the kernel sets it on
/// the caller's behalf), and four that are easy to overlook are:
/// `VRAM_WIPE_ON_RELEASE`, `COHERENT`, `UNCACHED` and `EXT_COHERENT`.
const SETTABLE_FLAGS: u64 = (uapi::AMDGPU_GEM_CREATE_CPU_ACCESS_REQUIRED
    | uapi::AMDGPU_GEM_CREATE_NO_CPU_ACCESS
    | uapi::AMDGPU_GEM_CREATE_CPU_GTT_USWC
    | uapi::AMDGPU_GEM_CREATE_VRAM_CLEARED
    | uapi::AMDGPU_GEM_CREATE_VM_ALWAYS_VALID
    | uapi::AMDGPU_GEM_CREATE_EXPLICIT_SYNC
    | uapi::AMDGPU_GEM_CREATE_VRAM_WIPE_ON_RELEASE
    | uapi::AMDGPU_GEM_CREATE_ENCRYPTED
    | uapi::AMDGPU_GEM_CREATE_GFX12_DCC
    | uapi::AMDGPU_GEM_CREATE_DISCARDABLE
    | uapi::AMDGPU_GEM_CREATE_COHERENT
    | uapi::AMDGPU_GEM_CREATE_UNCACHED
    | uapi::AMDGPU_GEM_CREATE_EXT_COHERENT) as u64;

/// amdgpu_bo_create permits GTT fallback for ordinary VRAM-preferred BOs.
fn initial_allowed_domains(preferred: u64, flags: u64) -> u64 {
    if preferred == u64::from(uapi::AMDGPU_GEM_DOMAIN_VRAM)
        && flags & u64::from(uapi::AMDGPU_GEM_CREATE_DISCARDABLE) == 0
    {
        preferred | u64::from(uapi::AMDGPU_GEM_DOMAIN_GTT)
    } else {
        preferred
    }
}

/// `amdgpu_gem_are_domains_valid`: the special domains (GDS, GWS, OA,
/// DOORBELL) are each exclusive — one at a time, and never mixed with
/// CPU/GTT/VRAM.
fn domains_valid(domains: u64) -> bool {
    let special = domains & (DOMAIN_MASK & !NORMAL_DOMAINS);
    if special == 0 {
        return true;
    }
    if domains & NORMAL_DOMAINS != 0 {
        return false;
    }
    // Exactly one bit.
    special & (special - 1) == 0
}

/// Where a buffer's memory came from, which decides how it is returned.
#[derive(Debug)]
enum Backing {
    /// Buddy blocks `(address, order)`, in buffer order.
    System(narf_lib::tcb_arena::TcbVec<(u64, u8)>),
    /// A VRAM pool reservation, held for its drop, which returns it to the
    /// pool. A clear still queued for the range holds it too ([`VramClear`]).
    Vram {
        _held: Arc<crate::amdgpu_vram::Reservation>,
    },
    /// VRAM past the BAR, which the CPU cannot reach; returned on drop, as
    /// above.
    Unmapped {
        _held: Arc<crate::amdgpu_vram::UnmappedReservation>,
    },
    /// `GEM_USERPTR`: the caller's pinned pages, one per buffer page.
    User(narf_lib::tcb_arena::TcbVec<narf_memory::address_space::UserPagePin>),
    /// An imported foreign dma-buf's RAM pages, one per buffer page, kept
    /// alive by the exporter's lease (its placement or dumb backing).
    Foreign {
        frames: narf_lib::tcb_arena::TcbVec<u64>,
        _lease: ForeignLease,
    },
}
/// What keeps a foreign dma-buf's pages allocated.
pub(crate) struct ForeignLease(
    #[allow(dead_code, reason = "held for its drop")] pub(crate) alloc::boxed::Box<dyn Send + Sync>,
);
impl core::fmt::Debug for ForeignLease {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("ForeignLease")
    }
}
/// The fence of the clear a VRAM buffer was created with.
struct CreateClear(TcbArc<dyn narf_filesystem::DrmFence>);
impl core::fmt::Debug for CreateClear {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("CreateClear")
    }
}
/// Internal BO flag (outside every AMDGPU_GEM_CREATE_* bit): GPU mappings
/// of a READONLY userptr drop WRITEABLE. Never reported to userspace.
pub(crate) const BO_GPU_READONLY: u64 = 1 << 63;

/// Shared buffer identity and placement policy, independent of backing addresses.
#[derive(Debug)]
pub struct GemObject {
    /// Address leases pin this storage, independently of shared handles.
    placement: IrqSafeSpinLock<narf_lib::tcb_arena::TcbArc<GemPlacement>>,
    /// Rounded allocation size, invariant across moves.
    pub byte_len: u64,
    /// `alignment` as requested, reported back by `GEM_OP`.
    alignment: u64,
    preferred_domains: AtomicU64,
    allowed_domains: AtomicU64,
    pub flags: u64,
    /// `GEM_METADATA`: what a DRI client tells its peer about the buffer,
    /// kept with the buffer so every handle to it sees the same.
    metadata: IrqSafeSpinLock<Metadata>,
    /// The DRM card whose open created it (None outside a card).
    card: Option<u32>,
    /// The reservation and name every PRIME export of it shares, as Linux
    /// keeps one dma_buf per GEM object.
    dma_buf: Arc<narf_filesystem::dma_buf::DmaBufObject>,
    /// `tbo.pin_count`: live [`ScanoutPin`]s. A pinned buffer never moves
    /// (no eviction, demotion or suspend eviction) until the last unpin.
    pin_count: AtomicU32,
    /// Address leases ever taken ([`GemObject::placement`], a pin, a CPU
    /// mapping): [`GemObject::relocate`] refuses to publish a copy made
    /// while one was taken.
    leases: AtomicU64,
    /// Backings an async (engine) move replaced while jobs were still in
    /// flight: the old backing must stay allocated until those jobs signal,
    /// or the GPU reads freed memory. Pruned by [`GemObject::prune_retired`]
    /// once the reservation has no outstanding fences.
    retired:
        IrqSafeSpinLock<narf_lib::tcb_arena::TcbVec<narf_lib::tcb_arena::TcbArc<GemPlacement>>>,
    /// monotonic_ns before which a lookup does not try to move the buffer
    /// again (0: no such time): set when a move was refused at publication.
    retry_ns: AtomicU64,
    /// monotonic_ns this buffer was last named by a CS validation/lookup
    /// (creation counts as the first use): evictions walk coldest first, as
    /// TTM's LRU does.
    last_used_ns: AtomicU64,
    /// The engine's clear of the buffer, kept past its completion to tell
    /// one that was given up ([`GemObject::clear_abandoned`]).
    clear: Option<CreateClear>,
    stats: Option<narf_lib::tcb_arena::TcbArc<stats::CardStats>>,
}

/// One address-stable backing generation. Retain an Arc while raw CPU frames,
/// GPU PTEs, or a ring's user-fence write can still access its addresses.
/// Sharing a GEM object or dma-buf name does not itself acquire an address lease.
#[derive(Debug)]
pub struct GemPlacement {
    /// What the CPU maps at the start of the buffer: the first system
    /// chunk, or the buffer's BAR window (0 for a buffer past the BAR,
    /// which the CPU cannot map). [`frames`](Self::frames) gives the rest.
    pub phys: u64,
    /// What the GPU's page-table entries carry for the first page: its
    /// requester-mapped DMA address, or the physical VRAM address.
    /// [`gpu_at`](Self::gpu_at) gives any page.
    pub gpu: u64,
    /// The GPU reaches it as system memory (SYSTEM/SNOOPED entries).
    pub system: bool,
    /// Rounded up to a page, as `bo_size` is reported back.
    pub byte_len: u64,
    backing: Backing,
    dma: Option<narf_io::sg::PageList>,
    /// Where the card's VMID 0 reaches a one-page buffer in system memory.
    gart: crate::amdgpu_gart::Entry,
    /// The card whose engine zeroes this VRAM before it goes back to its pool.
    wipe: Option<u32>,
}

/// A CPU mapping retains both GEM identity and its address-stable backing.
#[derive(Debug)]
pub struct GemMapping {
    _object: narf_lib::tcb_arena::TcbArc<GemObject>,
    placement: narf_lib::tcb_arena::TcbArc<GemPlacement>,
}

impl core::ops::Deref for GemMapping {
    type Target = GemPlacement;
    fn deref(&self) -> &Self::Target {
        &self.placement
    }
}

/// A buffer pinned for scanout (`GemObject::pin_scanout`): it holds the
/// buffer and its VRAM placement, which nothing moves, evicts or frees
/// while any pin lives (amdgpu_bo_unpin on drop, which
/// amdgpu_dm_plane_helper_cleanup_fb runs only after the flip that
/// replaced the framebuffer).
#[derive(Debug)]
pub struct ScanoutPin {
    object: narf_lib::tcb_arena::TcbArc<GemObject>,
    placement: narf_lib::tcb_arena::TcbArc<GemPlacement>,
    /// The placement's GPU (frame-buffer aperture) address, which display
    /// fetch takes: amdgpu_bo_gpu_offset.
    address: u64,
    /// Not a GFX12 DCC buffer, or one placed at its card's DCC alignment.
    dcc_aligned: bool,
}
impl ScanoutPin {
    /// amdgpu_bo_gpu_offset: where display fetches byte 0.
    pub fn address(&self) -> u64 {
        self.address
    }
    pub fn object(&self) -> &narf_lib::tcb_arena::TcbArc<GemObject> {
        &self.object
    }
    /// The pinned placement's size.
    pub fn byte_len(&self) -> u64 {
        self.placement.byte_len
    }
    /// The pinned placement, for CPU copies of a buffer the CPU reaches.
    pub fn placement(&self) -> &narf_lib::tcb_arena::TcbArc<GemPlacement> {
        &self.placement
    }
    /// Whether display may fetch the buffer with DCC: it is no GFX12 DCC
    /// buffer, or amdgpu_vram_mgr_new's DCC placement put its VRAM at the
    /// card's gmc_v12_0_get_dcc_alignment.
    pub fn dcc_aligned(&self) -> bool {
        self.dcc_aligned
    }
}
impl Drop for ScanoutPin {
    fn drop(&mut self) {
        self.object.pin_count.fetch_sub(1, Ordering::AcqRel);
    }
}

/// `amdgpu_bo_user`'s tiling flags and opaque metadata blob.
#[derive(Debug, Default)]
struct Metadata {
    tiling: u64,
    flags: u64,
    data: narf_lib::tcb_arena::TcbVec<u8>,
}

impl GemObject {
    /// The engine's clear of this new buffer ends with `fence`: the buffer's
    /// KERNEL fence, so no job and no CPU mapping reads it before the zeros
    /// land.
    fn cleared_by(&mut self, fence: TcbArc<dyn narf_filesystem::DrmFence>) {
        self.dma_buf.resv.add_fence(
            fence.clone(),
            narf_filesystem::dma_buf::DmaResvUsage::Kernel,
        );
        self.clear = Some(CreateClear(fence));
    }
    /// Whether the engine gave the buffer's clear up (its device was lost or
    /// reset first), so that its bytes are not known to be the buffer's own.
    pub(crate) fn clear_abandoned(&self) -> bool {
        self.clear
            .as_ref()
            .is_some_and(|clear| clear.0.status() < 0)
    }
    fn record_move(&self) {
        if let Some(stats) = &self.stats {
            stats.moved(self.byte_len);
        }
    }
    fn record_eviction(&self) {
        if let Some(stats) = &self.stats {
            if stats.evicted() {
                accounting::note_first_eviction(self.card, self.byte_len);
            }
        }
    }
    /// Stamp this buffer used now: a CS validation/lookup names it, so it
    /// moves to the hot end of the eviction order, as TTM moves a validated
    /// BO to its LRU tail.
    fn record_use(&self) {
        self.last_used_ns
            .store(narf_time::monotonic_ns(), Ordering::Relaxed);
    }
    /// The last-use stamp `record_use` writes, for eviction order.
    pub(crate) fn last_used_ns(&self) -> u64 {
        self.last_used_ns.load(Ordering::Relaxed)
    }
    /// Test-only last-use stamp, so an eviction test can order buffers
    /// without depending on the clock advancing between creations.
    #[cfg(feature = "kernel-test")]
    pub(crate) fn set_last_used_ns(&self, ns: u64) {
        self.last_used_ns.store(ns, Ordering::Relaxed);
    }
    /// Retain a backing an async move replaced while jobs were still in
    /// flight: dropping it would free memory the GPU may still read.
    pub(crate) fn retire_placement(&self, placement: narf_lib::tcb_arena::TcbArc<GemPlacement>) {
        crate::tcb_map::lock_with_room(&self.retired, 1)
            .expect("replaced backings of a buffer")
            .push(placement);
    }
    /// Free retired backings once no fence is outstanding on the
    /// reservation: every job that could read them has signalled. Cheap
    /// when the list is empty; called on lookup and at async-move entry.
    pub(crate) fn prune_retired(&self) {
        if self.retired.lock().is_empty() {
            return;
        }
        if self
            .dma_buf
            .resv
            .fences(narf_filesystem::dma_buf::DmaResvUsage::Bookkeep)
            .is_empty()
        {
            let retired = core::mem::take(&mut *self.retired.lock());
            drop(retired);
        }
    }
    /// Refuse CPU/deferred/unregistered leases before asynchronous copying,
    /// not only at commit: a ring's user-fence write could race the copy.
    pub(crate) fn check_transfer_source(
        &self,
        source: &narf_lib::tcb_arena::TcbArc<GemPlacement>,
        gpu_leases: usize,
    ) -> Result<(), FsError> {
        let placement = self.placement.lock();
        if !narf_lib::tcb_arena::TcbArc::ptr_eq(&placement, source)
            || narf_lib::tcb_arena::TcbArc::strong_count(&placement) != gpu_leases.saturating_add(2)
            || narf_lib::tcb_arena::TcbArc::weak_count(&placement) != 0
        {
            return Err(FsError::Busy);
        }
        Ok(())
    }
    pub(crate) fn allows_system(&self) -> bool {
        self.allowed_domains.load(Ordering::Acquire)
            & u64::from(uapi::AMDGPU_GEM_DOMAIN_CPU | uapi::AMDGPU_GEM_DOMAIN_GTT)
            != 0
    }
    pub(crate) fn commit_transfer(
        &self,
        source: &narf_lib::tcb_arena::TcbArc<GemPlacement>,
        destination: narf_lib::tcb_arena::TcbArc<GemPlacement>,
    ) -> Result<(), FsError> {
        let mut placement = self.placement.lock();
        let allowed = if destination.system {
            self.allows_system()
        } else {
            self.allowed_domains.load(Ordering::Acquire) & u64::from(uapi::AMDGPU_GEM_DOMAIN_VRAM)
                != 0
        };
        if !allowed
            || self.pinned()
            || !narf_lib::tcb_arena::TcbArc::ptr_eq(&placement, source)
            || narf_lib::tcb_arena::TcbArc::strong_count(&placement) != 2
            || narf_lib::tcb_arena::TcbArc::weak_count(&placement) != 0
        {
            return Err(FsError::Busy);
        }
        // A GFX12 DCC buffer leaves and enters visible VRAM through its
        // engine too (`moves_by_engine`). Any move the card's transfer
        // engine made — hidden or visible VRAM in either direction — is a
        // transfer commit as well.
        let engine = moves_by_engine(self);
        let transfer = self.card.and_then(vram_transfer).is_some();
        let readback = destination.system
            && (source.hidden_address().is_some()
                || engine && source.vram_address().is_some()
                || transfer && source.vram_address().is_some());
        let upload = source.system
            && (destination.hidden_address().is_some()
                && self.flags & u64::from(uapi::AMDGPU_GEM_CREATE_NO_CPU_ACCESS) != 0
                || engine && destination.vram_address().is_some()
                || transfer && destination.vram_address().is_some());
        if (!readback && !upload) || destination.byte_len != self.byte_len {
            return Err(FsError::InvalidData);
        }
        // No idle requirement here: an async engine move commits while jobs
        // are in flight. The caller retains the replaced source (see
        // `retire_placement`) until those jobs signal, and the CPU-copy
        // path that cannot move under a live reader still waits for idle
        // before it copies (`amdgpu_vm::relocate`).
        *placement = destination;
        self.record_move();
        Ok(())
    }
    pub fn preferred_domains(&self) -> u64 {
        self.preferred_domains.load(Ordering::Acquire)
    }
    /// Whether a [`ScanoutPin`] holds the buffer where it is.
    pub fn pinned(&self) -> bool {
        self.pin_count.load(Ordering::Acquire) != 0
    }
    /// The tiling flags `GEM_METADATA` last set (amdgpu_bo_get_tiling_flags).
    pub fn tiling_flags(&self) -> u64 {
        self.metadata.lock().tiling
    }
    /// amdgpu_dm_plane_helper_prepare_fb's pin of a framebuffer's buffer:
    /// `amdgpu_bo_pin(rbo, amdgpu_display_supported_domains(...))` with
    /// AMDGPU_GEM_CREATE_VRAM_CONTIGUOUS. On a dGPU (no gpu_vm_support) the
    /// display domain is VRAM alone, so a GFX12 DCC buffer, like any other,
    /// is scanned out of VRAM only. amdgpu_bo_pin's validation (the move
    /// of a buffer in system memory back to VRAM) runs before, in the async
    /// [`prepare_scanout`] (it may wait for jobs and copy the whole buffer,
    /// which never happens under the caller's KMS lock), so a buffer still
    /// outside VRAM here is refused with ttm_bo_validate's `-ENOMEM`
    /// (`OutOfMemory`) whatever its allowed domains; a foreign dma-buf is
    /// `-EINVAL` (`InvalidData`), a userptr `-EPERM`
    /// (`OperationNotPermitted`), as amdgpu_bo_pin answers them. Pinning
    /// forces a CPU-accessible buffer into visible VRAM
    /// (CPU_ACCESS_REQUIRED): NARF only ever places NO_CPU_ACCESS buffers
    /// past the BAR, and one that is not is refused rather than scanned out
    /// there. A VRAM placement is one reservation, so it is contiguous. The
    /// pin keeps the buffer, and that placement, until it drops.
    pub fn pin_scanout(this: &narf_lib::tcb_arena::TcbArc<Self>) -> Result<ScanoutPin, FsError> {
        // amdgpu_bo_pin checks no allowed domains: a buffer resident in
        // VRAM is pinned in place whatever it was created for.
        let placement = this.placement.lock();
        let address = match &placement.backing {
            Backing::Vram { _held } => _held.address(),
            Backing::Unmapped { _held }
                if this.flags & u64::from(uapi::AMDGPU_GEM_CREATE_NO_CPU_ACCESS) != 0 =>
            {
                _held.address()
            }
            Backing::Unmapped { .. } => return Err(FsError::InvalidData),
            Backing::User(_) => return Err(FsError::OperationNotPermitted),
            Backing::Foreign { .. } => return Err(FsError::InvalidData),
            Backing::System(_) => return Err(FsError::OutOfMemory),
        };
        // Every DCC placement is made at the card's DCC alignment
        // (`reserve_visible`); one that is not is never scanned out.
        let dcc_aligned = match dcc_adjust(this.card, this.flags) {
            0 => true,
            dcc => this
                .card
                .and_then(vram_heap)
                .and_then(|heap| address.checked_sub(heap.fb_base))
                .is_some_and(|offset| offset % dcc == 0),
        };
        if !dcc_aligned {
            return Err(FsError::InvalidData);
        }
        // Under the placement lock: no move can start between the check and
        // the count, and the pin's lease alone already stops one.
        this.pin_count.fetch_add(1, Ordering::AcqRel);
        this.leases.fetch_add(1, Ordering::AcqRel);
        Ok(ScanoutPin {
            object: this.clone(),
            placement: placement.clone(),
            address,
            dcc_aligned,
        })
    }
    /// Acquire an address lease before exposing physical frames or PTEs.
    /// Every lease is counted, so a synchronous move copying the buffer
    /// with the lock free sees one taken (and dropped) meanwhile.
    pub fn placement(&self) -> narf_lib::tcb_arena::TcbArc<GemPlacement> {
        let placement = self.placement.lock();
        self.leases.fetch_add(1, Ordering::AcqRel);
        placement.clone()
    }

    pub fn mapping(
        this: &narf_lib::tcb_arena::TcbArc<Self>,
    ) -> narf_lib::tcb_arena::TcbArc<GemMapping> {
        narf_lib::tcb_arena::TcbArc::new(GemMapping {
            _object: this.clone(),
            placement: this.placement(),
        })
    }

    /// ttm_bo_move_memcpy of an idle buffer nothing maps: copy it into the
    /// other domain and publish the copy. The placement lock is an IRQ-safe
    /// spinlock every user of the buffer's address takes, so the copy does
    /// not run under it (Linux copies under the buffer's reservation, a
    /// sleeping lock, with interrupts on): the source is leased, copied with
    /// the lock free, and the new placement published only if no address
    /// lease was taken meanwhile (`leases`) and the buffer is still
    /// eligible. A copy refused for a lease is returned and made once more
    /// (`RELOCATE_ATTEMPTS`); `Busy` when that one is refused too, or when
    /// the buffer cannot move at all (pinned, leased, busy, not allowed
    /// the domain).
    pub(crate) fn relocate(&self, to_vram: bool) -> Result<(), FsError> {
        // A lease taken while the bytes were copied refuses that copy, not
        // the move: the taker is usually gone again (a read of the address,
        // a fence write), so the move is made once more. A lease still held
        // then is `Busy` for the caller to deal with.
        for _ in 0..RELOCATE_ATTEMPTS {
            if self.relocate_once(to_vram)? {
                self.retry_ns.store(0, Ordering::Relaxed);
                return Ok(());
            }
        }
        // Refused at publication every time: something keeps taking the
        // buffer's address. The opportunistic move on lookup
        // (`GemState::validated`) stands back before copying it again.
        self.retry_ns.store(
            narf_time::monotonic_ns().saturating_add(RELOCATE_BACKOFF_NS),
            Ordering::Relaxed,
        );
        Err(FsError::Busy)
    }

    /// Whether a move was refused at publication so recently that a lookup
    /// should not copy the buffer again yet.
    fn move_deferred(&self) -> bool {
        let until = self.retry_ns.load(Ordering::Relaxed);
        until != 0 && narf_time::monotonic_ns() < until
    }

    /// One attempt of [`GemObject::relocate`]. False when the copy was
    /// made and then refused at publication because an address lease was
    /// taken while it ran; the copy has been returned.
    fn relocate_once(&self, to_vram: bool) -> Result<bool, FsError> {
        let target = if to_vram {
            u64::from(uapi::AMDGPU_GEM_DOMAIN_VRAM)
        } else {
            u64::from(uapi::AMDGPU_GEM_DOMAIN_GTT | uapi::AMDGPU_GEM_DOMAIN_CPU)
        };
        // A CPU copy would move a GFX12 DCC buffer's compressed bytes
        // without decompressing them (`moves_by_engine`).
        let eligible = |placement: &narf_lib::tcb_arena::TcbArc<GemPlacement>| {
            self.allowed_domains.load(Ordering::Acquire) & target != 0
                && !self.pinned()
                && !moves_by_engine(self)
                && !matches!(
                    placement.backing,
                    Backing::User(_) | Backing::Foreign { .. }
                )
        };
        let idle = || {
            self.dma_buf
                .resv
                .fences(narf_filesystem::dma_buf::DmaResvUsage::Bookkeep)
                .is_empty()
        };
        let (source, leases) = {
            let placement = self.placement.lock();
            if !eligible(&placement)
                || narf_lib::tcb_arena::TcbArc::strong_count(&placement) != 1
                || narf_lib::tcb_arena::TcbArc::weak_count(&placement) != 0
                || !idle()
            {
                return Err(FsError::Busy);
            }
            if placement.system != to_vram {
                return Ok(true);
            }
            (placement.clone(), self.leases.load(Ordering::Acquire))
        };
        #[cfg(feature = "kernel-test")]
        relocate_copy_hook();
        let destination = narf_lib::tcb_arena::TcbArc::new(source.copy_to(
            to_vram,
            self.card,
            self.alignment,
            self.flags,
        )?);
        let mut replaced = {
            let mut placement = self.placement.lock();
            if !narf_lib::tcb_arena::TcbArc::ptr_eq(&placement, &source)
                || !eligible(&placement)
                || !idle()
            {
                return Err(FsError::Busy);
            }
            // Ours and the object's must be the only leases, and nobody
            // may have taken (and dropped) another while the bytes were
            // copied.
            if narf_lib::tcb_arena::TcbArc::strong_count(&source) != 2
                || narf_lib::tcb_arena::TcbArc::weak_count(&source) != 0
                || self.leases.load(Ordering::Acquire) != leases
            {
                return Ok(false);
            }
            core::mem::replace(&mut *placement, destination)
        };
        self.record_move();
        // The old backing returns to its allocator with the lock free.
        drop(source);
        replaced_by_cpu(&mut replaced);
        drop(replaced);
        Ok(true)
    }

    /// The current placement's metadata, read without taking an address
    /// lease (nothing of its backing is retained or dereferenced).
    fn peek<R>(&self, read: impl FnOnce(&GemPlacement) -> R) -> R {
        read(&self.placement.lock())
    }

    pub fn phys(&self) -> u64 {
        self.placement().phys
    }
    pub fn gpu(&self) -> u64 {
        self.placement().gpu
    }
    pub fn system(&self) -> bool {
        self.peek(|p| p.system)
    }
    pub fn gpu_at(&self, offset: u64) -> Option<u64> {
        self.placement().gpu_at(offset)
    }

    /// Attach the isolated model requester's mapping to fixture backing.
    /// This requires an exclusive placement, before any VM or CPU lease.
    #[cfg(feature = "kernel-test")]
    pub(crate) fn __map_dma_for_test(
        &self,
        domain: &Arc<narf_io::iommu::IommuDomain>,
    ) -> Result<(), narf_io::IoError> {
        let mut placement = self.placement.lock();
        let placement = narf_lib::tcb_arena::TcbArc::get_mut(&mut placement)
            .ok_or(narf_io::IoError::DomainMismatch)?;
        let pages = placement.dma.as_mut().ok_or(narf_io::IoError::NotMapped)?;
        pages.map_into_masked(domain, u32::MAX as u64, true)?;
        placement.gpu = pages.dma_addr(0).ok_or(narf_io::IoError::NotMapped)?;
        Ok(())
    }
    pub fn load_u64(&self, offset: u64) -> Option<u64> {
        self.placement().load_u64(offset)
    }
    pub fn store_u64(&self, offset: u64, value: u64) -> Option<()> {
        self.placement().store_u64(offset, value)
    }
    pub fn cpu_visible(&self) -> bool {
        self.peek(GemPlacement::cpu_visible)
    }
    /// Imported from another device's dma-buf (drm_gem_is_imported).
    pub fn is_foreign(&self) -> bool {
        self.peek(|p| matches!(p.backing, Backing::Foreign { .. }))
    }
    /// Created by `GEM_USERPTR` (amdgpu_ttm_tt_get_usermm).
    pub fn is_userptr(&self) -> bool {
        self.peek(|p| matches!(p.backing, Backing::User(_)))
    }
    pub fn frames(&self, offset: u64, len: usize) -> Result<Vec<u64>, FsError> {
        self.placement().frames(offset, len)
    }
    pub fn domain(&self) -> u32 {
        self.peek(GemPlacement::domain)
    }

    /// The DRM card whose open created the buffer.
    pub fn card(&self) -> Option<u32> {
        self.card
    }

    /// The reservation and name its PRIME exports share.
    pub fn dma_buf(&self) -> &Arc<narf_filesystem::dma_buf::DmaBufObject> {
        &self.dma_buf
    }
}

impl GemPlacement {
    pub(crate) fn hidden_address(&self) -> Option<u64> {
        match &self.backing {
            Backing::Unmapped { _held } => Some(_held.address()),
            _ => None,
        }
    }
    /// The frame-buffer aperture address of a VRAM placement (visible or
    /// past the BAR), which a transfer engine reaches it at.
    pub(crate) fn vram_address(&self) -> Option<u64> {
        match &self.backing {
            Backing::Vram { _held } => Some(_held.address()),
            Backing::Unmapped { _held } => Some(_held.address()),
            _ => None,
        }
    }
    pub(crate) fn gart_entry(&self) -> &crate::amdgpu_gart::Entry {
        &self.gart
    }
    pub(crate) fn new_system(byte_len: u64) -> Result<Self, FsError> {
        if byte_len == 0 || byte_len % PAGE_SIZE != 0 {
            return Err(FsError::InvalidData);
        }
        let chunks = alloc_system(byte_len / PAGE_SIZE)?;
        let phys = chunks[0].0;
        let placement = Self {
            phys,
            gpu: phys,
            system: true,
            byte_len,
            backing: Backing::System(chunks.into_iter().collect()),
            dma: None,
            gart: crate::amdgpu_gart::Entry::default(),
            wipe: None,
        };
        if let Backing::System(chunks) = &placement.backing {
            for &(at, order) in chunks {
                crate::amdgpu_vm::make_pte(at + (PAGE_SIZE << order) - PAGE_SIZE, 0)?;
            }
        }
        placement.with_dma()
    }
    /// # Safety
    /// `source` names `bytes` CPU-readable bytes in a live, exclusively held
    /// staging allocation. This newly allocated System backing is private.
    pub(crate) unsafe fn read_staging(
        &mut self,
        offset: u64,
        source: *const u8,
        bytes: usize,
    ) -> Result<(), FsError> {
        if !matches!(self.backing, Backing::System(_))
            || offset
                .checked_add(bytes as u64)
                .is_none_or(|end| end > self.byte_len)
        {
            return Err(FsError::InvalidData);
        }
        let mut copied = 0;
        while copied < bytes {
            let (phys, run) = self
                .locate(offset + copied as u64)
                .ok_or(FsError::InvalidData)?;
            let count = (run as usize).min(bytes - copied);
            // SAFETY: caller retains and bounds the source; locate bounds
            // each disjoint destination inside this private buddy backing.
            unsafe {
                core::ptr::copy_nonoverlapping(
                    source.add(copied),
                    narf_memory::PhysAddr::new(phys).kernel_mut_ptr::<u8>(),
                    count,
                );
            }
            copied += count;
        }
        Ok(())
    }
    /// # Safety
    /// The caller excludes CPU/GPU writers of this System source and owns
    /// `bytes` writable destination bytes in a private staging allocation.
    pub(crate) unsafe fn write_staging(
        &self,
        offset: u64,
        destination: *mut u8,
        bytes: usize,
    ) -> Result<(), FsError> {
        if !matches!(self.backing, Backing::System(_))
            || offset
                .checked_add(bytes as u64)
                .is_none_or(|end| end > self.byte_len)
        {
            return Err(FsError::InvalidData);
        }
        let mut copied = 0;
        while copied < bytes {
            let (phys, run) = self
                .locate(offset + copied as u64)
                .ok_or(FsError::InvalidData)?;
            let count = (run as usize).min(bytes - copied);
            // SAFETY: source ranges are retained buddy chunks and locate
            // bounds them; the caller bounds and exclusively owns staging.
            unsafe {
                core::ptr::copy_nonoverlapping(
                    narf_memory::PhysAddr::new(phys).kernel_ptr::<u8>(),
                    destination.add(copied),
                    count,
                );
            }
            copied += count;
        }
        core::sync::atomic::fence(Ordering::SeqCst);
        Ok(())
    }
    /// This backing's bytes copied into a new placement in the other
    /// domain: visible VRAM for a system backing (`to_vram`), system pages
    /// for a visible-VRAM one. The caller holds a lease on `self` and
    /// publishes the result; dropping it returns its memory.
    fn copy_to(
        &self,
        to_vram: bool,
        card: Option<u32>,
        alignment: u64,
        flags: u64,
    ) -> Result<GemPlacement, FsError> {
        if to_vram {
            // A NO_CPU_ACCESS buffer must never land in scarce visible
            // VRAM: the CPU copy below writes through the BAR, which the
            // flag forbids, and the hidden pool is the placement Linux
            // gives it. Refuse so the caller routes it to the hidden pool
            // (or the async engine path) instead of misplacing it here.
            if flags & u64::from(uapi::AMDGPU_GEM_CREATE_NO_CPU_ACCESS) != 0 {
                return Err(FsError::Unsupported);
            }
            let Backing::System(chunks) = &self.backing else {
                return Err(FsError::Unsupported);
            };
            let heap = card.and_then(vram_heap).ok_or(FsError::NoDevice)?;
            let alignment = alignment
                .max(PAGE_SIZE)
                .checked_next_power_of_two()
                .ok_or(FsError::InvalidData)?;
            let reservation = reserve_visible(&heap, card, flags, self.byte_len, alignment)
                .map_err(|_| FsError::NoSpace)?;
            let gpu = reservation
                .address()
                .checked_sub(heap.fb_base)
                .and_then(|a| a.checked_add(heap.fb_offset))
                .ok_or(FsError::InvalidData)?;
            crate::amdgpu_vm::make_pte(gpu, 0)?;
            crate::amdgpu_vm::make_pte(gpu + self.byte_len - PAGE_SIZE, 0)?;
            let map = reservation.mapping();
            let mut offset = 0;
            for &(phys, order) in chunks {
                let bytes = PAGE_SIZE << order;
                // SAFETY: the caller's lease keeps the source chunks, which
                // exactly cover byte_len; the new reservation is this
                // copy's alone and bounds it. The mappings are disjoint.
                unsafe {
                    core::ptr::copy_nonoverlapping(
                        narf_memory::PhysAddr::new(phys).kernel_ptr::<u8>(),
                        (map.virt + offset) as *mut u8,
                        bytes as usize,
                    );
                }
                offset += bytes;
            }
            core::sync::atomic::fence(Ordering::SeqCst);
            Ok(GemPlacement {
                phys: map.phys.raw(),
                gpu,
                system: false,
                byte_len: self.byte_len,
                backing: Backing::Vram {
                    _held: Arc::new(reservation),
                },
                dma: None,
                gart: crate::amdgpu_gart::Entry::default(),
                wipe: wipe_on_release(card, flags),
            })
        } else {
            let Backing::Vram { _held } = &self.backing else {
                return Err(FsError::Unsupported);
            };
            let source = _held.mapping();
            let destination = GemPlacement::new_system(self.byte_len)?;
            let Backing::System(chunks) = &destination.backing else {
                return Err(FsError::InvalidData);
            };
            let mut offset = 0;
            for &(at, order) in chunks {
                let bytes = PAGE_SIZE << order;
                // SAFETY: the caller's lease keeps the source reservation,
                // whose BAR window covers byte_len; the new system chunks
                // are this copy's alone and cover exactly byte_len.
                unsafe {
                    core::ptr::copy_nonoverlapping(
                        (source.virt + offset) as *const u8,
                        narf_memory::PhysAddr::new(at).kernel_mut_ptr::<u8>(),
                        bytes as usize,
                    );
                }
                offset += bytes;
            }
            core::sync::atomic::fence(Ordering::SeqCst);
            Ok(destination)
        }
    }
    /// The physical address of byte `offset` (inside the buffer) and how
    /// many bytes from there lie in the same contiguous chunk.
    pub(super) fn locate(&self, offset: u64) -> Option<(u64, u64)> {
        if offset >= self.byte_len {
            return None;
        }
        match &self.backing {
            Backing::System(chunks) => {
                let mut start = 0;
                for &(phys, order) in chunks {
                    let len = PAGE_SIZE << order;
                    if offset < start + len {
                        return Some((phys + offset - start, start + len - offset));
                    }
                    start += len;
                }
                None
            }
            Backing::User(pins) => {
                let page = pins.get((offset / PAGE_SIZE) as usize)?;
                let within = offset % PAGE_SIZE;
                Some((page.phys().raw() + within, PAGE_SIZE - within))
            }
            Backing::Foreign { frames, .. } => {
                let page = frames.get((offset / PAGE_SIZE) as usize)?;
                let within = offset % PAGE_SIZE;
                Some((page + within, PAGE_SIZE - within))
            }
            _ => Some((self.gpu + offset, self.byte_len - offset)),
        }
    }

    /// The address page-table entries carry for byte `offset` of the
    /// buffer, which must lie inside it.
    pub fn gpu_at(&self, offset: u64) -> Option<u64> {
        if offset >= self.byte_len {
            return None;
        }
        match &self.dma {
            Some(pages) => pages
                .dma_addr((offset / PAGE_SIZE) as usize)
                .map(|addr| addr + offset % PAGE_SIZE),
            None if self.system
                && narf_io::iommu::mode() == narf_io::iommu::IommuMode::PerDomain =>
            {
                None
            }
            None => self.locate(offset).map(|(at, _)| at),
        }
    }

    /// Device address and verified contiguous device bytes at `offset`.
    /// GPU PTE builders must use this view, never `locate`'s CPU backing.
    /// Adjacent physical pages need not have adjacent requester IOVAs.
    pub(super) fn gpu_run(&self, offset: u64) -> Option<(u64, u64)> {
        if offset >= self.byte_len {
            return None;
        }
        match &self.dma {
            Some(pages) => {
                let first = (offset / PAGE_SIZE) as usize;
                let within = offset % PAGE_SIZE;
                let address = pages.dma_addr(first)?.checked_add(within)?;
                let remaining = self.byte_len - offset;
                let mut bytes = (PAGE_SIZE - within).min(remaining);
                while bytes < remaining {
                    let page = ((offset + bytes) / PAGE_SIZE) as usize;
                    if pages.dma_addr(page)? != address.checked_add(bytes)? {
                        break;
                    }
                    bytes += PAGE_SIZE.min(remaining - bytes);
                }
                Some((address, bytes))
            }
            None if self.system
                && narf_io::iommu::mode() == narf_io::iommu::IommuMode::PerDomain =>
            {
                None
            }
            None => self.locate(offset),
        }
    }

    fn with_dma(mut self) -> Result<Self, FsError> {
        if !self.system {
            return Ok(self);
        }
        let mut frames = Vec::new();
        frames
            .try_reserve_exact((self.byte_len / PAGE_SIZE) as usize)
            .map_err(|_| FsError::OutOfMemory)?;
        for offset in (0..self.byte_len).step_by(PAGE_SIZE as usize) {
            let (phys, _) = self.locate(offset).ok_or(FsError::InvalidData)?;
            frames.push(narf_memory::PhysAddr::new(phys));
        }
        let mut pages = narf_io::sg::PageList::new(
            frames,
            self.byte_len as usize,
            narf_lib::id::DomainId::DRIVER_2,
        )
        .map_err(|_| FsError::OutOfMemory)?;
        let result = crate::amdgpu_dma::map_sg(&mut pages);
        // Publish even a partial mapping to our teardown path before errors.
        self.dma = Some(pages);
        result.map_err(|_| FsError::OutOfMemory)?;
        self.gpu = self
            .dma
            .as_ref()
            .and_then(|p| p.dma_addr(0))
            .ok_or(FsError::InvalidData)?;
        Ok(self)
    }

    /// The CPU address of byte `offset` of the buffer, if 8 bytes from
    /// there lie inside it.
    fn cpu_ptr(&self, offset: u64) -> Option<*mut u8> {
        if offset.checked_add(8)? > self.byte_len {
            return None;
        }
        Some(match &self.backing {
            Backing::System(_) | Backing::User(_) | Backing::Foreign { .. } => {
                let (at, run) = self.locate(offset)?;
                if run < 8 {
                    return None;
                }
                narf_memory::PhysAddr::new(at).kernel_mut_ptr::<u8>()
            }
            Backing::Vram { _held } => (_held.mapping().virt + offset) as *mut u8,
            Backing::Unmapped { .. } => return None,
        })
    }

    /// Copy `out.len()` bytes from byte `offset` of a buffer the CPU
    /// reaches (system pages through the direct map, VRAM through its BAR
    /// window); None past its end or for VRAM beyond the BAR.
    pub fn read_bytes(&self, offset: u64, out: &mut [u8]) -> Option<()> {
        let end = offset.checked_add(out.len() as u64)?;
        if end > self.byte_len {
            return None;
        }
        match &self.backing {
            Backing::Unmapped { .. } => return None,
            Backing::Vram { _held } => {
                let at = _held.mapping().virt + offset;
                // SAFETY: the reservation's BAR window covers `byte_len`
                // bytes and lives while `self` does; bounds checked above.
                unsafe {
                    core::ptr::copy_nonoverlapping(at as *const u8, out.as_mut_ptr(), out.len())
                };
            }
            _ => {
                let mut done = 0;
                while done < out.len() {
                    let (phys, run) = self.locate(offset + done as u64)?;
                    let count = (run as usize).min(out.len() - done);
                    // SAFETY: locate bounds the run inside this buffer's
                    // retained frames, which the kernel maps.
                    unsafe {
                        core::ptr::copy_nonoverlapping(
                            narf_memory::PhysAddr::new(phys).kernel_ptr::<u8>(),
                            out.as_mut_ptr().add(done),
                            count,
                        );
                    }
                    done += count;
                }
            }
        }
        Some(())
    }

    /// Copy `data` to byte `offset` of a buffer the CPU reaches, as
    /// [`Self::read_bytes`] reads it.
    fn write_bytes(&self, offset: u64, data: &[u8]) -> Option<()> {
        let end = offset.checked_add(data.len() as u64)?;
        if end > self.byte_len {
            return None;
        }
        match &self.backing {
            Backing::Unmapped { .. } => return None,
            Backing::Vram { _held } => {
                let at = _held.mapping().virt + offset;
                // SAFETY: the reservation's BAR window covers `byte_len`
                // bytes and lives while `self` does; bounds checked above.
                unsafe {
                    core::ptr::copy_nonoverlapping(data.as_ptr(), at as *mut u8, data.len());
                }
            }
            _ => {
                let mut done = 0;
                while done < data.len() {
                    let (phys, run) = self.locate(offset + done as u64)?;
                    let count = (run as usize).min(data.len() - done);
                    // SAFETY: locate bounds the run inside this buffer's
                    // retained frames, which the kernel maps.
                    unsafe {
                        core::ptr::copy_nonoverlapping(
                            data.as_ptr().add(done),
                            narf_memory::PhysAddr::new(phys).kernel_mut_ptr::<u8>(),
                            count,
                        );
                    }
                    done += count;
                }
            }
        }
        // Drain the write-combining stores.
        core::sync::atomic::fence(Ordering::SeqCst);
        Some(())
    }

    /// The 64-bit value at byte `offset`, read by the CPU.
    pub fn load_u64(&self, offset: u64) -> Option<u64> {
        let at = self.cpu_ptr(offset)?;
        // SAFETY: `cpu_ptr` bounds 8 bytes inside this buffer's kernel
        // mapping (the direct map, or the reservation's BAR window), live
        // while `self` is.
        Some(u64::from_le_bytes(unsafe {
            core::ptr::read_volatile(at.cast::<[u8; 8]>())
        }))
    }

    /// Store `value` at byte `offset` from the CPU.
    pub fn store_u64(&self, offset: u64, value: u64) -> Option<()> {
        let at = self.cpu_ptr(offset)?;
        let word = at.cast::<u64>();
        // SAFETY: as `load_u64`; the one-word store, which a reader that
        // polls the value sees whole, is used where it is aligned.
        unsafe {
            if word.is_aligned() {
                core::ptr::write_volatile(word, value.to_le());
            } else {
                core::ptr::write_volatile(at.cast::<[u8; 8]>(), value.to_le_bytes());
            }
        }
        Some(())
    }

    /// Whether the CPU can map the buffer (it is not past the BAR).
    pub fn cpu_visible(&self) -> bool {
        !matches!(self.backing, Backing::Unmapped { .. })
    }

    /// The physical frames backing `len` bytes from byte `offset`, both
    /// page aligned and inside the buffer, for a CPU mapping. A userptr's
    /// pages belong to its process's own mappings, whose permissions govern
    /// them: `amdgpu_gem_object_mmap` answers EPERM for one.
    pub fn frames(&self, offset: u64, len: usize) -> Result<Vec<u64>, FsError> {
        if !self.cpu_visible() || matches!(self.backing, Backing::User(_)) {
            return Err(FsError::OperationNotPermitted);
        }
        let len = len as u64;
        if offset % PAGE_SIZE != 0
            || len == 0
            || len % PAGE_SIZE != 0
            || offset
                .checked_add(len)
                .is_none_or(|end| end > self.byte_len)
        {
            return Err(FsError::InvalidData);
        }
        let pages = len / PAGE_SIZE;
        let mut frames = Vec::new();
        frames
            .try_reserve_exact(pages as usize)
            .map_err(|_| FsError::OutOfMemory)?;
        for i in 0..pages {
            frames.push(match self.backing {
                Backing::System(_) | Backing::User(_) | Backing::Foreign { .. } => self
                    .locate(offset + i * PAGE_SIZE)
                    .map(|(at, _)| at)
                    .ok_or(FsError::InvalidData)?,
                _ => self.phys + offset + i * PAGE_SIZE,
            });
        }
        Ok(frames)
    }

    /// Where the buffer lives: `AMDGPU_GEM_DOMAIN_VRAM` or `_GTT`.
    pub fn domain(&self) -> u32 {
        if self.system {
            uapi::AMDGPU_GEM_DOMAIN_GTT
        } else {
            uapi::AMDGPU_GEM_DOMAIN_VRAM
        }
    }
}

/// Return `backing` to its allocator. The other kinds go with their owners.
fn free_backing(backing: &Backing, byte_len: u64) {
    if let Backing::System(chunks) = backing {
        free_chunks(chunks);
        GTT_USED.fetch_sub(byte_len, Ordering::Relaxed);
        SYSTEM_USED.fetch_sub(byte_len, Ordering::Relaxed);
    }
}

/// The backing of a placement that is gone, kept until VMID 0 has no
/// translation of it left (`amdgpu_gart::release`).
pub(crate) struct Unbound {
    backing: Backing,
    dma: Option<narf_io::sg::PageList>,
    byte_len: u64,
}
impl Drop for Unbound {
    fn drop(&mut self) {
        release_dma_backing(&mut self.dma, &mut self.backing, self.byte_len);
    }
}

// Strict invalidation must finish before freeing buddy pages, user pins or
// an imported exporter's lease. Failed invalidation retains all of them.
fn release_dma_backing(dma: &mut Option<narf_io::sg::PageList>, backing: &mut Backing, bytes: u64) {
    if dma.as_mut().is_some_and(|pages| pages.unmap().is_err()) {
        core::mem::forget(core::mem::replace(
            backing,
            Backing::System(narf_lib::tcb_arena::TcbVec::new()),
        ));
        return;
    }
    free_backing(backing, bytes);
}

/// `VRAM_WIPE_ON_RELEASE`: what [`GemPlacement::wipe`] is for VRAM of a buffer
/// of card `card` with create flags `flags`.
fn wipe_on_release(card: Option<u32>, flags: u64) -> Option<u32> {
    card.filter(|_| flags & u64::from(uapi::AMDGPU_GEM_CREATE_VRAM_WIPE_ON_RELEASE) != 0)
}

/// The CPU moved a buffer out of `replaced`: as after `ttm_bo_move_memcpy`, the
/// range goes back to its pool at once. `amdgpu_move_blit` alone wipes what a
/// buffer leaves. A backing that someone else still holds keeps its wipe.
fn replaced_by_cpu(replaced: &mut narf_lib::tcb_arena::TcbArc<GemPlacement>) {
    if let Some(placement) = narf_lib::tcb_arena::TcbArc::get_mut(replaced) {
        placement.wipe = None;
    }
}

/// VRAM that an engine still wipes for its release, by card.
static WIPES: IrqSafeSpinLock<narf_lib::tcb_map::TcbChunks<(u32, Weak<dyn Send + Sync>)>> =
    IrqSafeSpinLock::new(narf_lib::tcb_map::TcbChunks::new());

/// `amdgpu_bo_release_notify`, and `amdgpu_move_blit` for the VRAM that a
/// buffer leaves: the card's engine zeroes the range, which goes back to its
/// pool only then. No job can reach it any more, since the placement's leases
/// waited for them. Without an engine, or with one that takes no work (the
/// device is lost or suspended), the range goes back as it is, as in Linux; it
/// is zeroed again before its next use anyway.
fn wipe(card: u32, backing: &Backing, bytes: u64) {
    let (address, held) = match backing {
        Backing::Vram { _held } => (_held.address(), _held.clone() as Arc<dyn Send + Sync>),
        Backing::Unmapped { _held } => (_held.address(), _held.clone() as Arc<dyn Send + Sync>),
        _ => return,
    };
    let Some(clearer) = vram_clearer(card) else {
        return;
    };
    let range = Arc::downgrade(&held);
    if clearer.clear(address, bytes, held).is_ok() {
        let mut wipes = WIPES.lock();
        wipes.retain(|(_, range)| range.strong_count() != 0);
        wipes.push((card, range));
    }
}

/// Wait until the ranges that card `card`'s engine wipes are back in their
/// pools, until monotonic `deadline_ns` or until a reset waits for the gate.
async fn settle_wipes(card: u32, deadline_ns: u64) {
    loop {
        let pending = {
            let mut wipes = WIPES.lock();
            wipes.retain(|(_, range)| range.strong_count() != 0);
            wipes.iter().any(|(c, _)| *c == card)
        };
        if !pending
            || narf_time::monotonic_ns() >= deadline_ns
            || crate::amdgpu_cs::resetting(card)
            || ensure_placement_live(card).is_err()
        {
            return;
        }
        narf_time::SleepUntil::new(narf_time::Deadline::after_us(100).as_instant()).await;
    }
}

impl Drop for GemPlacement {
    fn drop(&mut self) {
        if let Some(card) = self.wipe {
            wipe(card, &self.backing, self.byte_len);
        }
        // Address leases outlive CPU/GPU mappings and the ring's user-fence
        // writes; the last lease returns this backing to its allocator.
        let Some(binding) = self.gart.take() else {
            release_dma_backing(&mut self.dma, &mut self.backing, self.byte_len);
            return;
        };
        let unbound = Unbound {
            dma: self.dma.take(),
            backing: core::mem::replace(
                &mut self.backing,
                Backing::System(narf_lib::tcb_arena::TcbVec::new()),
            ),
            byte_len: self.byte_len,
        };
        crate::amdgpu_gart::release(binding, unbound);
    }
}

/// One open's GEM handles, and the open's identity for accounting.
#[derive(Debug)]
struct GemTable {
    handles:
        IrqSafeSpinLock<narf_lib::tcb_map::TcbMap<u32, narf_lib::tcb_arena::TcbArc<GemObject>>>,
    client: accounting::Client,
}
impl core::ops::Deref for GemTable {
    type Target =
        IrqSafeSpinLock<narf_lib::tcb_map::TcbMap<u32, narf_lib::tcb_arena::TcbArc<GemObject>>>;
    fn deref(&self) -> &Self::Target {
        &self.handles
    }
}
static GEM_TABLES: IrqSafeSpinLock<
    narf_lib::tcb_arena::TcbVec<(u32, narf_lib::tcb_arena::TcbWeak<GemTable>)>,
> = IrqSafeSpinLock::new(narf_lib::tcb_arena::TcbVec::new());

// DRM registration is append-only. One permanent cell per card makes a
// quarantined reset exclude only that device, including after 16 cards.
// The publication lock makes every concurrent lookup share one gate.
static PLACEMENT_STATES: IrqSafeSpinLock<
    narf_lib::tcb_arena::TcbVec<(u32, &'static PlacementState)>,
> = IrqSafeSpinLock::new(narf_lib::tcb_arena::TcbVec::new());
static NEXT_PLACEMENT_WAITER: AtomicU64 = AtomicU64::new(1);

struct PlacementState {
    gate: narf_lib::mutex::Mutex<()>,
    ready: narf_lib::readiness::Readiness,
}
impl PlacementState {
    fn check_live(&self) -> Result<(), FsError> {
        if self.ready.mask() != 0 {
            Err(FsError::NoDevice)
        } else {
            Ok(())
        }
    }
}
fn placement_state(card: u32) -> Result<&'static PlacementState, FsError> {
    let mut states = PLACEMENT_STATES.lock();
    if let Some((_, state)) = states.iter().find(|(id, _)| *id == card) {
        return Ok(*state);
    }
    states.try_reserve(1).map_err(|_| FsError::OutOfMemory)?;
    // Vec's fallible reservation needs no allocator_api. The exact one-cell
    // allocation becomes a permanent box without a second allocation,
    // preserving the existing static guard lifetime.
    let mut cell = Vec::new();
    cell.try_reserve_exact(1)
        .map_err(|_| FsError::OutOfMemory)?;
    cell.push(PlacementState {
        gate: narf_lib::mutex::Mutex::new(()),
        ready: narf_lib::readiness::Readiness::new(0),
    });
    let state = &alloc::boxed::Box::leak(cell.into_boxed_slice())[0];
    states.push((card, state));
    Ok(state)
}

/// Terminal device loss wakes even clients already queued behind a reset
/// guard which cannot safely be released. Temporary suspend never sets it.
pub(crate) fn mark_placement_lost(card: u32) {
    // Reset owns a PlacementGuard, so its cell is already published and
    // this lookup allocates nothing.
    placement_state(card)
        .expect("reset placement cell already exists")
        .ready
        .set_wake_all(1, 0);
}

pub(crate) fn ensure_placement_live(card: u32) -> Result<(), FsError> {
    placement_state(card)?.check_live()
}

struct PlacementLossWaiter {
    ready: &'static narf_lib::readiness::Readiness,
    id: u64,
}
impl Drop for PlacementLossWaiter {
    fn drop(&mut self) {
        self.ready.disarm(self.id);
    }
}

/// Excludes new jobs and VA edits while a card's mappings are rebound.
#[derive(Debug)]
pub(crate) struct PlacementGuard {
    card: u32,
    _held: narf_lib::mutex::MutexGuard<'static, ()>,
}
impl PlacementGuard {
    pub(crate) fn card(&self) -> u32 {
        self.card
    }
}
#[cfg(feature = "kernel-test")]
pub(crate) async fn lock_placement(card: u32) -> PlacementGuard {
    PlacementGuard {
        card,
        _held: placement_state(card)
            .expect("internal placement admission allocation")
            .gate
            .lock()
            .await,
    }
}
/// Client admission races the placement mutex against terminal device loss.
/// Both waiter registrations are removed on success, refusal or cancellation.
/// `Interrupted` if the calling task is killed: the gate is taken for as long
/// as a reset of the GPU lasts.
pub(crate) async fn lock_placement_live(card: u32) -> Result<PlacementGuard, FsError> {
    let state = placement_state(card)?;
    // Only a caller that sleeps on the mutex needs a device-loss wakeup.
    if let Some(held) = state.gate.try_lock_unqueued() {
        state.check_live()?;
        return Ok(PlacementGuard { card, _held: held });
    }
    let waiter = PlacementLossWaiter {
        ready: &state.ready,
        id: NEXT_PLACEMENT_WAITER.fetch_add(1, Ordering::Relaxed),
    };
    let mut acquire = core::pin::pin!(state.gate.lock());
    killable(core::future::poll_fn(|cx| {
        if waiter.ready.arm(waiter.id, 1, cx.waker()).is_ready() {
            return core::task::Poll::Ready(Err(FsError::NoDevice));
        }
        match acquire.as_mut().poll(cx) {
            core::task::Poll::Ready(held) => {
                // Loss can race acquisition; never hand a client a guard
                // whose reset has just been quarantined.
                core::task::Poll::Ready(
                    state
                        .check_live()
                        .map(|()| PlacementGuard { card, _held: held }),
                )
            }
            core::task::Poll::Pending => core::task::Poll::Pending,
        }
    }))
    .await
    .unwrap_or(Err(FsError::Interrupted))
}
pub(crate) fn try_placement(card: u32) -> Option<PlacementGuard> {
    Some(PlacementGuard {
        card,
        _held: placement_state(card).ok()?.gate.try_lock()?,
    })
}
pub(crate) fn try_placement_live(card: u32) -> Result<Option<PlacementGuard>, FsError> {
    ensure_placement_live(card)?;
    let guard = try_placement(card);
    ensure_placement_live(card)?;
    Ok(guard)
}

/// Every live buffer created on each card, whatever holds it (a handle, a
/// framebuffer, a CPU mapping, a PRIME export): TTM's view of the device's
/// buffers, which its LRU walk evicts from.
static CARD_OBJECTS: IrqSafeSpinLock<
    narf_lib::tcb_arena::TcbVec<(u32, narf_lib::tcb_arena::TcbWeak<GemObject>)>,
> = IrqSafeSpinLock::new(narf_lib::tcb_arena::TcbVec::new());
/// The cards whose evictions walk every live buffer (`CARD_OBJECTS`) rather
/// than the opens' handle tables.
static LRU_CARDS: IrqSafeSpinLock<narf_lib::tcb_arena::TcbVec<u32>> =
    IrqSafeSpinLock::new(narf_lib::tcb_arena::TcbVec::new());

/// Make DRM card `card`'s evictions (suspend's `evict_all`, pressure's
/// `evict_visible_locked` and `reclaim_vram_locked`) walk every live buffer of the card,
/// as TTM walks its LRU, including one only a framebuffer holds (CREATE_DUMB,
/// ADDFB2, then the handle closed). Otherwise they walk the opens' handle
/// tables (a card that never sets it keeps that).
pub fn set_lru_eviction(card: u32, on: bool) {
    let mut cards = LRU_CARDS.lock();
    cards.retain(|&c| c != card);
    if on {
        cards.push(card);
    }
}

/// The buffers an eviction on card `card` considers, coldest first, each
/// once: every live buffer of an LRU card (`set_lru_eviction`), else those
/// its opens' handle tables hold. A buffer no recent CS named goes before
/// one still in use, as TTM's LRU does; ties keep creation order (the sort
/// is stable, and a fresh buffer's stamp is its creation time).
fn eviction_candidates(card: u32) -> Vec<narf_lib::tcb_arena::TcbArc<GemObject>> {
    let mut candidates = if LRU_CARDS.lock().contains(&card) {
        card_objects(card)
    } else {
        table_objects(&card_tables(card))
    };
    candidates.sort_by_key(|object| object.last_used_ns());
    candidates
}

/// Every live buffer created on card `card`, in registry (creation) order.
/// The registry's IRQ-safe lock is held only to upgrade its entries into
/// storage reserved beforehand: nothing is allocated, compared or dropped
/// under it.
fn card_objects(card: u32) -> Vec<narf_lib::tcb_arena::TcbArc<GemObject>> {
    let mut objects: Vec<narf_lib::tcb_arena::TcbArc<GemObject>> = Vec::new();
    loop {
        let wanted = CARD_OBJECTS.lock().len();
        objects.reserve(wanted);
        let all = CARD_OBJECTS.lock();
        if all.len() > objects.capacity() {
            // It grew between the two looks: make room again.
            continue;
        }
        objects.extend(
            all.iter()
                .filter(|(c, _)| *c == card)
                .filter_map(|(_, o)| o.upgrade()),
        );
        return objects;
    }
}

/// The handle tables of card `card`'s opens.
fn card_tables(card: u32) -> Vec<narf_lib::tcb_arena::TcbArc<GemTable>> {
    narf_lib::sync::snapshot_pre_reserved(
        || GEM_TABLES.lock(),
        |all| all.len(),
        |all, tables| {
            tables.extend(
                all.iter()
                    .filter(|(c, _)| *c == card)
                    .filter_map(|(_, table)| table.upgrade()),
            );
        },
    )
}

/// The buffers `tables` hold, each once, in table then handle order (a
/// table's handles are in creation order). A handle table's lock is an
/// IRQ-safe spinlock every lookup of that open takes, so it is held only
/// to clone the references into storage reserved beforehand; a buffer under
/// several handles or in several opens is dropped afterwards, outside
/// every lock, in O(n log n).
fn table_objects(
    tables: &[narf_lib::tcb_arena::TcbArc<GemTable>],
) -> Vec<narf_lib::tcb_arena::TcbArc<GemObject>> {
    let mut objects: Vec<narf_lib::tcb_arena::TcbArc<GemObject>> = Vec::new();
    for table in tables {
        loop {
            let wanted = table.lock().len();
            objects.reserve(wanted);
            let handles = table.lock();
            if handles.len() > objects.capacity() - objects.len() {
                // It grew between the two looks: make room again.
                continue;
            }
            objects.extend(handles.values().cloned());
            break;
        }
    }
    let mut seen = alloc::collections::BTreeSet::new();
    objects.retain(|object| seen.insert(&**object as *const GemObject as usize));
    objects
}

/// Reclaim idle client VRAM; address leases and unsignalled fences pin it.
/// A shared handle or PRIME export alone does not pin placement.
fn evict_visible_locked(gate: &PlacementGuard, fits: impl Fn() -> bool) {
    let card = gate.card();
    for object in eviction_candidates(card) {
        if !object.system() && !object.pinned() {
            if object.relocate(false).is_ok() {
                object.record_eviction();
            }
            if fits() {
                return;
            }
        }
    }
}

/// System suspend (`ttm_resource_manager_evict_all`): move every VRAM buffer
/// of `gate`'s card to system memory, waiting for its jobs, whatever its
/// allowed domains (each gains GTT for the move). A pinned buffer (a
/// framebuffer still scanned out) is not on TTM's LRU and stays where it
/// is, as `ttm_resource_manager_evict_all` leaves it. Returns every touched
/// buffer with its original allowed domains, which the caller restores on
/// resume or on failure ([`restore_domains`]); the first refusal stops the
/// eviction and is returned with the list so far.
pub(crate) async fn evict_all(
    gate: &PlacementGuard,
) -> (
    Vec<(narf_lib::tcb_arena::TcbArc<GemObject>, u64)>,
    Result<(), FsError>,
) {
    let card = gate.card();
    let mut touched = Vec::new();
    for object in eviction_candidates(card) {
        if object.system()
            || object.pinned()
            || touched
                .iter()
                .any(|(o, _)| narf_lib::tcb_arena::TcbArc::ptr_eq(o, &object))
        {
            continue;
        }
        let original = object
            .allowed_domains
            .fetch_or(u64::from(uapi::AMDGPU_GEM_DOMAIN_GTT), Ordering::AcqRel);
        touched.push((object.clone(), original));
        if let Err(error) = relocate_settled(gate, &object, false).await {
            return (touched, Err(error));
        }
        object.record_eviction();
    }
    // The caller stops the engine next: first it ends its wipes, as
    // `amdgpu_fence_wait_empty` has it end every job.
    let deadline = narf_time::monotonic_ns().saturating_add(crate::amdgpu_vm::RELOCATE_WAIT_NS);
    settle_wipes(card, deadline).await;
    (touched, Ok(()))
}
/// Put back the allowed domains [`evict_all`] widened. Buffers stay where
/// they are until validation promotes them.
pub(crate) fn restore_domains(touched: Vec<(narf_lib::tcb_arena::TcbArc<GemObject>, u64)>) {
    for (object, original) in touched {
        object.allowed_domains.store(original, Ordering::Release);
    }
}

/// TTM's eviction for an allocation that must land in VRAM: move card
/// `card`'s idle, unpinned VRAM buffers to system memory one by one, CPU-
/// mapped ones included (their mappings follow), until `size` bytes at
/// `align` fit in the visible heap (or, for `no_cpu`, past the BAR). True
/// once they do; the probe reservation is released again.
/// Reclaim with placement admission already held. A commit excludes its
/// complete target set, including targets promoted earlier in this loop.
async fn reclaim_vram_locked(
    gate: &PlacementGuard,
    heap: &VramHeap,
    size: u64,
    align: u64,
    flags: u64,
    excluded: &[narf_lib::tcb_arena::TcbArc<GemObject>],
) -> bool {
    let card = gate.card();
    let no_cpu = flags & u64::from(uapi::AMDGPU_GEM_CREATE_NO_CPU_ACCESS) != 0;
    let fits = || {
        reserve_visible(heap, Some(card), flags, size, align).is_ok()
            || (no_cpu
                && heap.unmapped.as_ref().is_some_and(|u| {
                    reserve_hidden(heap, u, Some(card), flags, size, align).is_ok()
                }))
    };
    let deadline = narf_time::monotonic_ns().saturating_add(crate::amdgpu_vm::RELOCATE_WAIT_NS);
    // What was released already comes back first.
    settle_wipes(card, deadline).await;
    if fits() {
        return true;
    }
    for object in eviction_candidates(card) {
        if object.system()
            || excluded
                .iter()
                .any(|target| narf_lib::tcb_arena::TcbArc::ptr_eq(target, &object))
        {
            continue;
        }
        // The time to wait is spent. Only a buffer that no job can reach
        // gives its range back at once; moving the others would empty VRAM
        // in vain.
        if narf_time::monotonic_ns() >= deadline
            && !crate::amdgpu_cs::jobs_gone(card, &crate::amdgpu_vm::jobs_reaching(card, &object))
        {
            continue;
        }
        if crate::amdgpu_vm::relocate_until(gate, &object, false, deadline)
            .await
            .is_ok()
        {
            object.record_eviction();
            if !fits() {
                // The vacated range returns once the jobs that can reach it
                // have ended. TTM hands it on at once, behind the move's
                // fence (`man->move`); here the allocation waits for them.
                let jobs = crate::amdgpu_vm::jobs_reaching(card, &object);
                crate::amdgpu_cs::settle_jobs(gate, jobs, deadline).await;
                object.prune_retired();
                settle_wipes(card, deadline).await;
            }
        }
        if fits() {
            return true;
        }
    }
    false
}

/// `amdgpu_gem_align_pitch(adev, width, cpp, false)`: a dumb buffer's line
/// is a whole number of 256-byte units for 1-4 bytes per pixel (a pixel
/// mask of 255, 127 or 63); other sizes are not padded. 0 when the padded
/// line overflows 32 bits.
pub const fn align_pitch(width: u32, cpp: u32) -> u32 {
    let mask = match cpp {
        1 => 255,
        2 => 127,
        3 | 4 => 63,
        _ => 0,
    };
    let Some(aligned) = width.checked_add(mask) else {
        return 0;
    };
    match (aligned & !mask).checked_mul(cpp) {
        Some(pitch) => pitch,
        None => 0,
    }
}

/// A dumb buffer's `(pitch, size)`: drm_mode_create_dumb's checks (no zero
/// dimension, no 32-bit overflow of the packed size or of its page
/// rounding), then amdgpu_mode_dumb_create's: [`align_pitch`] (EINVAL at 0)
/// and the pitch times the height rounded up to a page.
pub fn dumb_layout(width: u32, height: u32, bpp: u32) -> Result<(u32, u64), FsError> {
    if width == 0 || height == 0 || bpp == 0 || bpp > u32::MAX - 8 {
        return Err(FsError::InvalidData);
    }
    let cpp = bpp.div_ceil(8);
    if cpp > u32::MAX / width {
        return Err(FsError::InvalidData);
    }
    let stride = cpp * width;
    if height > u32::MAX / stride {
        return Err(FsError::InvalidData);
    }
    // PAGE_ALIGN of the u32 size: it wraps to 0 past 0xffff_f000.
    if (height * stride).wrapping_add(PAGE_SIZE as u32 - 1) & !(PAGE_SIZE as u32 - 1) == 0 {
        return Err(FsError::InvalidData);
    }
    let pitch = align_pitch(width, cpp);
    if pitch == 0 {
        return Err(FsError::InvalidData);
    }
    let size = (u64::from(pitch) * u64::from(height)).next_multiple_of(PAGE_SIZE);
    Ok((pitch, size))
}

/// amdgpu_mode_dumb_create's create flags: CPU access, USWC for a GTT
/// placement, one contiguous VRAM range, and (the card's buffer functions
/// running) cleared.
pub const DUMB_CREATE_FLAGS: u64 = (uapi::AMDGPU_GEM_CREATE_CPU_ACCESS_REQUIRED
    | uapi::AMDGPU_GEM_CREATE_CPU_GTT_USWC
    | uapi::AMDGPU_GEM_CREATE_VRAM_CONTIGUOUS
    | uapi::AMDGPU_GEM_CREATE_VRAM_CLEARED) as u64;

/// amdgpu_bo_get_preferred_domain(amdgpu_display_supported_domains(adev,
/// flags)) for a dumb buffer of a dGPU: without gpu_vm_support the display
/// fetches VRAM only, USWC or not.
pub const DUMB_DOMAIN: u64 = uapi::AMDGPU_GEM_DOMAIN_VRAM as u64;

/// `amdgpu_gem_create_ioctl` from a user open (None: another ioctl).
pub async fn dispatch_async(
    cmd: u32,
    arg: usize,
    state: &GemState,
) -> Option<Result<u64, FsError>> {
    if drm_uapi::ioc_nr(cmd) != drm_uapi::DRM_COMMAND_BASE + uapi::DRM_AMDGPU_GEM_CREATE {
        return None;
    }
    let result = create_async(state, arg).await;
    note_create_failure(state, arg, &result);
    Some(result)
}

/// Report a GEM_CREATE refused for lack of memory. Its request is read
/// again only then (a failed create leaves the input union as it was).
fn note_create_failure(state: &GemState, arg: usize, result: &Result<u64, FsError>) {
    let Err(error @ (FsError::NoSpace | FsError::OutOfMemory)) = result else {
        return;
    };
    let Ok(req) = parse_create(arg) else {
        return;
    };
    accounting::note_failure(
        state.card,
        "GEM_CREATE",
        req.byte_len,
        req.domains,
        req.flags,
        *error,
    );
}

/// Report a dumb buffer refused for lack of VRAM.
fn note_dumb_failure<T>(card: u32, bytes: u64, result: &Result<T, FsError>) {
    if let Err(error) = result {
        accounting::note_failure(
            Some(card),
            "CREATE_DUMB",
            bytes,
            DUMB_DOMAIN,
            DUMB_CREATE_FLAGS,
            *error,
        );
    }
}

/// GEM_CREATE with placement admission held only for what needs it: the
/// VRAM placement and the buffer's publication. The request is validated
/// first (a failure leaves its input union untouched), and system pages —
/// a GTT buffer's, or a VRAM-preferred one's when the heap is full and GTT
/// is allowed (amdgpu_bo_create) — are allocated and zeroed with the gate
/// released: every job, VA edit and KMS commit of the card takes that
/// gate, and Linux populates a buffer's pages (ttm_tt_populate) under the
/// buffer's own reservation, never under a device-wide lock. A strict VRAM
/// allocation (DISCARDABLE) may park to reclaim buffers mapped by idle VMs
/// before it is refused with `NoSpace`.
async fn create_async(state: &GemState, arg: usize) -> Result<u64, FsError> {
    let Some(card) = state.card else {
        return report_create(arg, create_locked(state, arg, None)?);
    };
    ensure_placement_live(card)?;
    let req = parse_create(arg)?;
    let wants_vram =
        req.domains & u64::from(uapi::AMDGPU_GEM_DOMAIN_VRAM) != 0 && vram_heap(card).is_some();
    let mut system = if wants_vram {
        None
    } else {
        Some(GemPlacement::new_system(req.byte_len)?)
    };
    loop {
        let gate = lock_placement_live(card).await?;
        let object = match system.take() {
            Some(placement) => req.object(state.card, placement),
            None => {
                let mut placed = place_vram(state, &req, Some(&gate));
                if matches!(placed, Err(FsError::NoSpace)) {
                    if let Some(heap) = vram_heap(card) {
                        if reclaim_vram_locked(
                            &gate,
                            &heap,
                            req.byte_len,
                            req.align,
                            req.flags,
                            &[],
                        )
                        .await
                        {
                            placed = place_vram(state, &req, Some(&gate));
                        }
                    }
                }
                match placed? {
                    Some(object) => object,
                    None => {
                        drop(gate);
                        system = Some(GemPlacement::new_system(req.byte_len)?);
                        continue;
                    }
                }
            }
        };
        // A failed insert drops the object, which returns its memory (once a
        // clear still queued for it is done: `VramClear`).
        let handle = state.insert(object)?;
        // The report may have to wait for its page, and other clients and a
        // reset need the gate.
        drop(gate);
        return report_create(arg, handle);
    }
}

/// [`GemState::create_dumb`] when visible VRAM is full: TTM evicts idle
/// buffers, CPU-mapped ones included, before amdgpu_mode_dumb_create gives
/// up with ENOMEM (it has no GTT fallback). `NoSpace` when even that leaves
/// no room.
pub async fn create_dumb_async(
    state: &GemState,
    width: u32,
    height: u32,
    bpp: u32,
) -> Result<(u32, u32, u64), FsError> {
    let card = state.card.ok_or(FsError::NoDevice)?;
    let gate = lock_placement_live(card).await?;
    let result = state.create_dumb_locked(width, height, bpp, &gate);
    if result != Err(FsError::NoSpace) {
        return result;
    }
    let Ok((_, size)) = dumb_layout(width, height, bpp) else {
        return result;
    };
    let Some(heap) = vram_heap(card) else {
        return result;
    };
    let result = if reclaim_vram_locked(&gate, &heap, size, PAGE_SIZE, DUMB_CREATE_FLAGS, &[]).await
    {
        state.create_dumb_locked(width, height, bpp, &gate)
    } else {
        result
    };
    drop(gate);
    note_dumb_failure(card, size, &result);
    result
}

/// Placement exclusion retained from scanout validation through KMS pinning.
/// Dropping this guard releases admission on success, error or cancellation.
#[must_use = "retain scanout preparation until the KMS commit has acquired its pins"]
#[derive(Debug)]
pub struct ScanoutPreparation {
    _gate: PlacementGuard,
}

impl PlacementGuard {
    /// Take the fast path only when no prepare_fb move or eviction can
    /// occur. Preserve the same placement exclusion through the real
    /// commit, where pin_scanout still checks visibility and DCC alignment.
    pub(crate) fn try_resident_scanout<'a>(
        self,
        mut objects: impl Iterator<Item = &'a narf_lib::tcb_arena::TcbArc<GemObject>>,
    ) -> Result<ScanoutPreparation, Self> {
        if objects.all(|bo| {
            bo.card() == Some(self.card())
                && bo.peek(|p| matches!(p.backing, Backing::Vram { .. } | Backing::Unmapped { .. }))
        }) {
            Ok(ScanoutPreparation { _gate: self })
        } else {
            Err(self)
        }
    }
}

/// amdgpu_dm_plane_helper_prepare_fb's amdgpu_bo_pin validation, ahead of
/// the commit that pins: each of `objects` that has left VRAM (suspend's
/// evict_all, or eviction for another allocation) and is not pinned moves
/// back, CPU mappings and all, so the commit's `pin_scanout` finds it in
/// VRAM. Other idle BOs are reclaimed if necessary; every commit target
/// is excluded from that reclamation. A migration failure aborts preparation.
/// Retain the returned guard through the synchronous KMS commit: neither
/// asynchronous relocation nor synchronous pressure may evict a prepared
/// buffer before `pin_scanout` takes over its lifetime protection.
pub async fn prepare_scanout(
    card: u32,
    objects: Vec<narf_lib::tcb_arena::TcbArc<GemObject>>,
) -> Result<ScanoutPreparation, FsError> {
    let gate = lock_placement_live(card).await?;
    prepare_scanout_locked(gate, objects.iter()).await
}

/// The caller resolves exact commit targets while holding this guard,
/// outside a KMS spinlock. Errors occur before any KMS state/event change.
pub(crate) async fn prepare_scanout_locked<'a>(
    gate: PlacementGuard,
    objects: impl Iterator<Item = &'a narf_lib::tcb_arena::TcbArc<GemObject>> + Clone,
) -> Result<ScanoutPreparation, FsError> {
    let card = gate.card();
    if objects.clone().any(|object| object.card() != Some(card)) {
        return Err(FsError::InvalidData);
    }
    // Only a relocation needs an owned exclusion list. The caller keeps
    // every target alive through placement and the final KMS check.
    let mut unique = Vec::new();
    for object in objects.clone() {
        // amdgpu_bo_pin's userptr refusal, and its refusal of an imported
        // buffer for a VRAM-only (dGPU) display domain.
        if object.is_userptr() {
            return Err(FsError::OperationNotPermitted);
        }
        if object.is_foreign() {
            return Err(FsError::InvalidData);
        }
        if !object.system() || object.pinned() {
            continue;
        }
        // amdgpu_bo_pin places the buffer from the pin domain
        // (amdgpu_bo_placement_from_domain), not from its allowed domains:
        // one created for GTT alone is still moved to VRAM (visible VRAM
        // unless NO_CPU_ACCESS) for scanout. The allowed domains keep
        // governing every other move, so they are widened for this move only.
        if unique.is_empty() {
            unique
                .try_reserve_exact(objects.clone().count())
                .map_err(|_| FsError::OutOfMemory)?;
            for target in objects.clone() {
                if !unique
                    .iter()
                    .any(|other| narf_lib::tcb_arena::TcbArc::ptr_eq(other, target))
                {
                    unique.push(target.clone());
                }
            }
        }
        if let Err(error) = pin_relocate(&gate, object, &unique).await {
            // The commit is refused: let the card's other clients go on
            // before the report walks its buffers and writes the log.
            drop(gate);
            accounting::note_failure(
                Some(card),
                "scanout pin (prepare_fb)",
                object.byte_len,
                u64::from(uapi::AMDGPU_GEM_DOMAIN_VRAM),
                object.flags,
                error,
            );
            return Err(error);
        }
    }
    Ok(ScanoutPreparation { _gate: gate })
}

/// [`prepare_scanout_locked`]'s move of one buffer into VRAM, with VRAM
/// added to its allowed domains for the move (as [`evict_all`] adds GTT).
/// The original domains are restored unless `GEM_OP(SET_PLACEMENT)` replaced
/// them meanwhile.
async fn pin_relocate(
    gate: &PlacementGuard,
    object: &narf_lib::tcb_arena::TcbArc<GemObject>,
    unique: &[narf_lib::tcb_arena::TcbArc<GemObject>],
) -> Result<(), FsError> {
    let vram = u64::from(uapi::AMDGPU_GEM_DOMAIN_VRAM);
    let original = object.allowed_domains.fetch_or(vram, Ordering::AcqRel);
    let result = relocate_for_scanout(gate, object, unique).await;
    if original & vram == 0 {
        let _ = object.allowed_domains.compare_exchange(
            original | vram,
            original,
            Ordering::AcqRel,
            Ordering::Acquire,
        );
    }
    result
}

/// How many times [`GemObject::relocate`] copies a buffer before it gives
/// a move up as raced: the copy, and one more.
const RELOCATE_ATTEMPTS: usize = 2;
/// How long a lookup leaves a buffer where it is after a move of it was
/// refused at publication.
const RELOCATE_BACKOFF_NS: u64 = 100_000_000;
/// How long a move that must happen waits before its second try.
const RELOCATE_SETTLE_US: u64 = 1_000;

/// `amdgpu_vm::relocate` for a move that must happen (a framebuffer into
/// VRAM for prepare_fb, a buffer out of it for suspend): tried once more,
/// a moment later, when it is refused `Busy`. A client that maps the
/// buffer while its bytes are copied refuses that copy, and a mapping not
/// yet published refuses the mapped move; both are over in microseconds,
/// and neither a commit nor a suspend may fail for them (Linux's fault
/// path waits on the buffer's reservation while it moves). A buffer busy
/// for a lasting reason is refused again; a pinned one, and one whose
/// jobs or fences did not finish within the move's own wait
/// (`amdgpu_vm::RELOCATE_WAIT_NS`), is not asked a second time.
async fn relocate_settled(
    gate: &PlacementGuard,
    object: &narf_lib::tcb_arena::TcbArc<GemObject>,
    to_vram: bool,
) -> Result<(), FsError> {
    let waited_out = narf_time::monotonic_ns().saturating_add(crate::amdgpu_vm::RELOCATE_WAIT_NS);
    match crate::amdgpu_vm::relocate(gate, object, to_vram).await {
        Err(FsError::Busy) if !object.pinned() && narf_time::monotonic_ns() < waited_out => {
            narf_time::sleep_us(RELOCATE_SETTLE_US).await;
            crate::amdgpu_vm::relocate(gate, object, to_vram).await
        }
        result => result,
    }
}

async fn relocate_for_scanout(
    gate: &PlacementGuard,
    object: &narf_lib::tcb_arena::TcbArc<GemObject>,
    unique: &[narf_lib::tcb_arena::TcbArc<GemObject>],
) -> Result<(), FsError> {
    let card = gate.card();
    match relocate_settled(gate, object, true).await {
        Ok(()) => {}
        Err(FsError::NoSpace | FsError::OutOfMemory) => {
            let heap = vram_heap(card).ok_or(FsError::NoDevice)?;
            if !reclaim_vram_locked(
                gate,
                &heap,
                object.byte_len,
                object.alignment,
                object.flags,
                unique,
            )
            .await
            {
                return Err(FsError::OutOfMemory);
            }
            relocate_settled(gate, object, true).await?;
        }
        Err(error) => return Err(error),
    }
    Ok(())
}

/// Per-open GEM state. One of these per `/dev/dri/*` open on an amdgpu card.
#[derive(Debug)]
pub struct GemState {
    objects: IrqSafeSpinLock<Option<narf_lib::tcb_arena::TcbArc<GemTable>>>,
    next_handle: AtomicU32,
    /// The DRM card whose VRAM heap this open may place buffers in.
    card: Option<u32>,
}

impl Default for GemState {
    fn default() -> Self {
        Self::new()
    }
}

impl GemState {
    /// Acquire a revocable CPU mapping and its exact frame snapshot together.
    pub fn mmap_backing(
        &self,
        offset: u64,
        len: usize,
    ) -> Result<narf_filesystem::MmapBacking, FsError> {
        let handle = mmap_handle(offset).ok_or(FsError::InvalidData)?;
        let object = self.get(handle).ok_or(FsError::InvalidData)?;
        cpu_mapping::backing(object, 0, len)
    }

    /// What an `mmap` at `offset` waits for before [`Self::mmap_backing`]
    /// ([`cpu_mapping::prepare`]).
    pub(crate) fn prepare_mmap(
        &self,
        offset: u64,
    ) -> Option<narf_filesystem::FsFuture<'static, ()>> {
        let object = self.get(mmap_handle(offset)?)?;
        cpu_mapping::prepare(&object)
    }

    /// An open with no VRAM heap: every buffer is system memory.
    pub const fn new() -> Self {
        GemState {
            objects: IrqSafeSpinLock::new(None),
            next_handle: AtomicU32::new(HANDLE_BASE),
            card: None,
        }
    }

    /// An open of DRM card `index`, placing VRAM buffers in its heap once
    /// one is registered.
    pub const fn for_card(index: u32) -> Self {
        GemState {
            objects: IrqSafeSpinLock::new(None),
            next_handle: AtomicU32::new(HANDLE_BASE),
            card: Some(index),
        }
    }

    /// Native primary opens share one compact table for dumb and render BOs.
    /// The legacy primary path still has a separate card-global dumb table;
    /// retain its disjoint range rather than aliasing two live objects.
    pub(crate) fn for_primary_card(index: u32) -> Self {
        let mut state = Self::for_card(index);
        let native = crate::drm_registry::mode_state(index).is_some_and(|mode| {
            let card = mode.lock();
            card.gfx12_modifiers || crate::amdgpu_native_kms::linear_gem_card(&card)
        });
        if !native {
            state.next_handle = AtomicU32::new(LEGACY_PRIMARY_HANDLE_BASE);
        }
        state
    }

    fn insert(&self, mut object: GemObject) -> Result<u32, FsError> {
        object.stats = stats::for_card(object.card);
        let object = narf_lib::tcb_arena::TcbArc::new(object);
        if let Some(card) = object.card {
            let mut all = crate::tcb_map::lock_with_room(&CARD_OBJECTS, 1)
                .map_err(|()| FsError::OutOfMemory)?;
            all.retain(|(_, o)| o.strong_count() != 0);
            all.push((card, narf_lib::tcb_arena::TcbArc::downgrade(&object)));
        }
        self.insert_shared(object)
    }

    fn insert_shared(
        &self,
        object: narf_lib::tcb_arena::TcbArc<GemObject>,
    ) -> Result<u32, FsError> {
        // Exhaustion is permanent: never wrap onto an existing object's id.
        let handle = self
            .next_handle
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |next| {
                next.checked_add(1)
            })
            .map_err(|_| FsError::NoSpace)?;
        let table = self.table();
        // drm_file_update_pid: the process using the open now.
        table.client.touch();
        table.handles.lock().insert(handle, object);
        Ok(handle)
    }

    /// `drm_gem_prime_fd_to_handle` for a buffer another open of the same
    /// card exported: the handle this open already has for it, or a new
    /// one. A buffer of another card is refused (`InvalidData`), as is one
    /// not created on any card: Linux takes the native path only when
    /// `obj->dev == dev` (`amdgpu_gem_prime_import`; card indices are never
    /// reused, so the index is the device), and NARF has no attachment path
    /// for a foreign buffer.
    /// The DRM card this open belongs to.
    pub(crate) fn card(&self) -> Option<u32> {
        self.card
    }
    /// `drm_gem_handle_create`: a new handle in this open for `object`, even
    /// when the open already has one, so the caller may GEM_CLOSE it without
    /// touching its other handles (GETFB/GETFB2 hand these out).
    pub fn handle_create(
        &self,
        object: &narf_lib::tcb_arena::TcbArc<GemObject>,
    ) -> Result<u32, FsError> {
        if object.card.is_none() || object.card != self.card {
            return Err(FsError::InvalidData);
        }
        self.insert_shared(object.clone())
    }
    pub fn import(&self, object: &narf_lib::tcb_arena::TcbArc<GemObject>) -> Result<u32, FsError> {
        if object.card.is_none() || object.card != self.card {
            return Err(FsError::InvalidData);
        }
        let existing = self
            .table()
            .lock()
            .iter()
            .find(|(_, o)| narf_lib::tcb_arena::TcbArc::ptr_eq(o, object))
            .map(|(h, _)| *h);
        match existing {
            Some(handle) => Ok(handle),
            None => self.insert_shared(object.clone()),
        }
    }

    /// `amdgpu_gem_prime_import` of a foreign dma-buf (another device's,
    /// attached as GTT): a GTT-only buffer over the exporter's RAM `frames`
    /// (one per page), sharing its reservation for implicit sync and kept
    /// alive by `lease`. Its placement never moves.
    pub(crate) fn import_foreign(
        &self,
        frames: narf_lib::tcb_arena::TcbVec<u64>,
        lease: ForeignLease,
        dma_buf: Arc<narf_filesystem::dma_buf::DmaBufObject>,
    ) -> Result<u32, FsError> {
        if self.card.is_none() || frames.is_empty() {
            return Err(FsError::InvalidData);
        }
        for &frame in &frames {
            if frame % PAGE_SIZE != 0 {
                return Err(FsError::InvalidData);
            }
            crate::amdgpu_vm::make_pte(frame, 0)?;
        }
        let byte_len = frames.len() as u64 * PAGE_SIZE;
        let first = frames[0];
        let gtt = u64::from(uapi::AMDGPU_GEM_DOMAIN_GTT);
        self.insert(GemObject {
            placement: IrqSafeSpinLock::new(narf_lib::tcb_arena::TcbArc::new(
                GemPlacement {
                    phys: first,
                    gpu: first,
                    system: true,
                    byte_len,
                    backing: Backing::Foreign {
                        frames,
                        _lease: lease,
                    },
                    dma: None,
                    gart: crate::amdgpu_gart::Entry::default(),
                    wipe: None,
                }
                .with_dma()?,
            )),
            byte_len,
            alignment: PAGE_SIZE,
            preferred_domains: AtomicU64::new(gtt),
            allowed_domains: AtomicU64::new(gtt),
            flags: 0,
            metadata: IrqSafeSpinLock::new(Metadata::default()),
            card: self.card,
            dma_buf,
            pin_count: AtomicU32::new(0),
            leases: AtomicU64::new(0),
            retired: IrqSafeSpinLock::new(narf_lib::tcb_arena::TcbVec::new()),
            retry_ns: AtomicU64::new(0),
            last_used_ns: AtomicU64::new(narf_time::monotonic_ns()),
            clear: None,
            stats: None,
        })
    }

    fn table(&self) -> narf_lib::tcb_arena::TcbArc<GemTable> {
        if let Some(table) = self.objects.lock().as_ref() {
            return table.clone();
        }
        let fresh = narf_lib::tcb_arena::TcbArc::new(GemTable {
            handles: IrqSafeSpinLock::new(narf_lib::tcb_map::TcbMap::new()),
            client: accounting::Client::new(),
        });
        let table = self
            .objects
            .lock()
            .get_or_insert_with(|| fresh.clone())
            .clone();
        // Listed by the caller whose table the open keeps. The list is as long
        // as programs open the card, so it grows with no lock held.
        if let Some(card) = self
            .card
            .filter(|_| narf_lib::tcb_arena::TcbArc::ptr_eq(&table, &fresh))
        {
            let mut tables =
                crate::tcb_map::lock_with_room(&GEM_TABLES, 1).expect("list of handle tables");
            tables.retain(|(_, t)| t.strong_count() != 0);
            tables.push((card, narf_lib::tcb_arena::TcbArc::downgrade(&table)));
        }
        table
    }
    fn get(&self, handle: u32) -> Option<narf_lib::tcb_arena::TcbArc<GemObject>> {
        self.table().lock().get(&handle).cloned()
    }
    fn validated(&self, handle: u32) -> Option<narf_lib::tcb_arena::TcbArc<GemObject>> {
        let object = self.get(handle)?;
        // A validation names the buffer for this submission: it is hot now,
        // so evictions take colder buffers first.
        object.record_use();
        // An async move's retired backing is freed once its jobs signal.
        object.prune_retired();
        let target_vram = object.preferred_domains() & u64::from(uapi::AMDGPU_GEM_DOMAIN_VRAM) != 0;
        if target_vram == object.system() && !object.move_deferred() {
            // Lookup's opportunistic promotion must not publish VRAM while
            // reset/suspend owns placement admission. An already-admitted
            // VM/CS caller keeps the current placement and coordinates its
            // own move instead of recursively acquiring this mutex.
            let gate = self
                .card
                .and_then(|card| try_placement_live(card).ok().flatten());
            if self.card.is_none() || gate.is_some() {
                let _ = object.relocate(target_vram);
            }
        }
        Some(object)
    }

    /// Drop this open's reference. The frames are freed when the last
    /// reference goes, which is not necessarily here — a buffer still mapped
    /// into a process stays alive until the mapping is torn down.
    pub(crate) fn remove(&self, handle: u32) -> bool {
        self.take(handle).is_some()
    }

    /// [`Self::remove`], handing the reference to the caller.
    pub(crate) fn take(&self, handle: u32) -> Option<narf_lib::tcb_arena::TcbArc<GemObject>> {
        self.table().lock().remove(&handle)
    }

    /// Whether this open has a handle for `object`.
    pub(crate) fn names(&self, object: &narf_lib::tcb_arena::TcbArc<GemObject>) -> bool {
        self.table()
            .lock()
            .values()
            .any(|o| narf_lib::tcb_arena::TcbArc::ptr_eq(o, object))
    }

    /// The open's GEM table entry for `handle`, by its public name.
    pub(crate) fn lookup(&self, handle: u32) -> Option<narf_lib::tcb_arena::TcbArc<GemObject>> {
        self.validated(handle)
    }

    /// The object named by `handle`, for the VM layer's range checks.
    pub fn object(&self, handle: u32) -> Option<narf_lib::tcb_arena::TcbArc<GemObject>> {
        self.validated(handle)
    }

    /// Own-open identity capture without lookup's opportunistic promotion.
    /// KMS decodes handles before validation; it must migrate only after
    /// admitting the complete request under its placement guard.
    pub(crate) fn object_unvalidated(
        &self,
        handle: u32,
    ) -> Option<narf_lib::tcb_arena::TcbArc<GemObject>> {
        self.get(handle)
    }

    /// Whether `handle` belongs to this open's table.
    pub fn owns(&self, handle: u32) -> bool {
        self.get(handle).is_some()
    }

    /// `amdgpu_mode_dumb_create` on a dGPU card with a VRAM heap: a buffer of
    /// [`dumb_layout`]'s pitch and size in [`DUMB_DOMAIN`] (VRAM), created
    /// with [`DUMB_CREATE_FLAGS`] as amdgpu_gem_object_create makes it
    /// (VRAM_WIPE_ON_RELEASE added, the CPU_ACCESS_REQUIRED hint dropped
    /// once placed). CPU_ACCESS_REQUIRED keeps it in the BAR-visible heap,
    /// and VRAM_CONTIGUOUS is one reservation, zeroed through the BAR. When
    /// visible VRAM is full, idle unmapped buffers are evicted first
    /// (`evict_visible_locked`; [`create_dumb_async`] also moves mapped ones);
    /// there is no GTT fallback, so it is then `NoSpace` (ENOMEM). Returns
    /// `(handle, pitch, size)`; the handle is in this open's table, as
    /// drm_gem_handle_create puts it in the file's.
    pub fn create_dumb(
        &self,
        width: u32,
        height: u32,
        bpp: u32,
    ) -> Result<(u32, u32, u64), FsError> {
        let card = self.card.ok_or(FsError::NoDevice)?;
        let gate = try_placement_live(card)?.ok_or(FsError::Busy)?;
        let result = self.create_dumb_locked(width, height, bpp, &gate);
        drop(gate);
        let bytes = dumb_layout(width, height, bpp).map_or(0, |layout| layout.1);
        note_dumb_failure(card, bytes, &result);
        result
    }

    fn create_dumb_locked(
        &self,
        width: u32,
        height: u32,
        bpp: u32,
        gate: &PlacementGuard,
    ) -> Result<(u32, u32, u64), FsError> {
        let (pitch, byte_len) = dumb_layout(width, height, bpp)?;
        let card = self.card.ok_or(FsError::NoDevice)?;
        if gate.card() != card {
            return Err(FsError::InvalidData);
        }
        let heap = vram_heap(card).ok_or(FsError::NoDevice)?;
        let reservation = heap
            .pool
            .reserve_aligned(byte_len, PAGE_SIZE)
            .or_else(|_| {
                evict_visible_locked(gate, || {
                    heap.pool.reserve_aligned(byte_len, PAGE_SIZE).is_ok()
                });
                heap.pool.reserve_aligned(byte_len, PAGE_SIZE)
            })
            .map_err(|_| FsError::NoSpace)?;
        let reservation = Arc::new(reservation);
        let gpu = reservation
            .address()
            .checked_sub(heap.fb_base)
            .and_then(|a| a.checked_add(heap.fb_offset))
            .ok_or(FsError::InvalidData)?;
        let map = reservation.mapping();
        // VRAM_CLEARED (always in DUMB_CREATE_FLAGS): zero before userspace
        // or the display sees it, through the card's SDMA fill when one is
        // registered, else through the BAR as before. The fill is queued
        // before the object exists (no handle yet, so nothing can read the
        // range); its fence is attached below, so no job reads the buffer
        // before the zeros land.
        let cleared = self.card.and_then(vram_clearer).and_then(|clearer| {
            clearer
                .clear(
                    reservation.address(),
                    reservation.size(),
                    reservation.clone(),
                )
                .ok()
        });
        if cleared.is_none() {
            // SAFETY: the reservation is this buffer's alone and its CPU mapping
            // covers `reservation.size()` bytes.
            unsafe { core::ptr::write_bytes(map.virt as *mut u8, 0, reservation.size() as usize) };
        }
        let flags = (DUMB_CREATE_FLAGS | u64::from(uapi::AMDGPU_GEM_CREATE_VRAM_WIPE_ON_RELEASE))
            & !u64::from(uapi::AMDGPU_GEM_CREATE_CPU_ACCESS_REQUIRED);
        let mut object = GemObject {
            placement: IrqSafeSpinLock::new(narf_lib::tcb_arena::TcbArc::new(GemPlacement {
                phys: map.phys.raw(),
                gpu,
                system: false,
                byte_len,
                backing: Backing::Vram { _held: reservation },
                dma: None,
                gart: crate::amdgpu_gart::Entry::default(),
                wipe: wipe_on_release(self.card, flags),
            })),
            byte_len,
            // bp.byte_align 0: GEM_OP reports a page alignment of 0.
            alignment: 0,
            preferred_domains: AtomicU64::new(DUMB_DOMAIN),
            allowed_domains: AtomicU64::new(initial_allowed_domains(DUMB_DOMAIN, flags)),
            flags,
            metadata: IrqSafeSpinLock::new(Metadata::default()),
            card: self.card,
            dma_buf: Arc::new(narf_filesystem::dma_buf::DmaBufObject::default()),
            pin_count: AtomicU32::new(0),
            leases: AtomicU64::new(0),
            retired: IrqSafeSpinLock::new(narf_lib::tcb_arena::TcbVec::new()),
            retry_ns: AtomicU64::new(0),
            last_used_ns: AtomicU64::new(narf_time::monotonic_ns()),
            clear: None,
            stats: None,
        };
        if let Some(fence) = cleared {
            object.cleared_by(fence);
        }
        let handle = self.insert(object)?;
        Ok((handle, pitch, byte_len))
    }

    /// Owned diagnostic storage, using ordinary GTT accounting and this open's
    /// handle table. The borrowed card gate spans allocation and publication.
    pub(crate) fn create_kernel_system(
        &self,
        bytes: u64,
        gate: &PlacementGuard,
    ) -> Result<(u32, narf_lib::tcb_arena::TcbArc<GemObject>), FsError> {
        if self.card != Some(gate.card()) {
            return Err(FsError::InvalidData);
        }
        let object = GemObject {
            placement: IrqSafeSpinLock::new(narf_lib::tcb_arena::TcbArc::new(
                GemPlacement::new_system(bytes)?,
            )),
            byte_len: bytes,
            alignment: PAGE_SIZE,
            preferred_domains: AtomicU64::new(u64::from(uapi::AMDGPU_GEM_DOMAIN_GTT)),
            allowed_domains: AtomicU64::new(u64::from(uapi::AMDGPU_GEM_DOMAIN_GTT)),
            flags: 0,
            metadata: IrqSafeSpinLock::new(Metadata::default()),
            card: self.card,
            dma_buf: Arc::new(narf_filesystem::dma_buf::DmaBufObject::default()),
            pin_count: AtomicU32::new(0),
            leases: AtomicU64::new(0),
            retired: IrqSafeSpinLock::new(narf_lib::tcb_arena::TcbVec::new()),
            retry_ns: AtomicU64::new(0),
            last_used_ns: AtomicU64::new(narf_time::monotonic_ns()),
            clear: None,
            stats: None,
        };
        let handle = self.insert(object)?;
        Ok((
            handle,
            self.object_unvalidated(handle).ok_or(FsError::NotFound)?,
        ))
    }

    /// `amdgpu_mode_dumb_mmap` (MAP_DUMB) for a handle of this table: the
    /// same offset `GEM_MMAP` hands out, EPERM for a userptr or a
    /// NO_CPU_ACCESS buffer. None for a handle this table does not hold.
    pub fn map_dumb(&self, handle: u32) -> Option<Result<u64, FsError>> {
        if !self.owns(handle) {
            return None;
        }
        let object = self.get(handle)?;
        if object.is_userptr()
            || object.flags & u64::from(uapi::AMDGPU_GEM_CREATE_NO_CPU_ACCESS) != 0
        {
            return Some(Err(FsError::OperationNotPermitted));
        }
        Some(Ok(mmap_offset(handle)))
    }

    /// `drm_mode_destroy_dumb`'s drm_gem_handle_delete for a handle of this
    /// table: false when it holds no such handle.
    pub fn destroy_dumb(&self, handle: u32) -> bool {
        self.remove(handle)
    }

    /// The object an `mmap` of `len` bytes at `offset` maps, which the
    /// mapping holds until it is torn down (`FileOps::mmap_lifetime`), as
    /// Linux's VMA holds its GEM object. None for a buffer the CPU never
    /// maps: a userptr or a NO_CPU_ACCESS one.
    pub fn mapping_object(
        &self,
        offset: u64,
        len: usize,
    ) -> Option<narf_lib::tcb_arena::TcbArc<GemMapping>> {
        let handle = mmap_handle(offset)?;
        let object = self.get(handle)?;
        if object.is_userptr()
            || object.flags & u64::from(uapi::AMDGPU_GEM_CREATE_NO_CPU_ACCESS) != 0
        {
            return None;
        }
        self.validated(handle)
            .filter(|o| len as u64 <= o.byte_len)
            .map(|o| GemObject::mapping(&o))
    }

    /// Resolve an `mmap` offset to the object's physical frames.
    ///
    /// Decode the mmap routing tag and resolve only this open's object table.
    /// MAP_DUMB and GEM_MMAP return the same offset for a native buffer.
    pub fn mmap_frames(&self, offset: u64, len: usize) -> Result<Vec<u64>, FsError> {
        let handle = mmap_handle(offset).ok_or(FsError::InvalidData)?;
        let object = self.get(handle).ok_or(FsError::InvalidData)?;
        if object.flags & u64::from(uapi::AMDGPU_GEM_CREATE_NO_CPU_ACCESS) != 0 {
            return Err(FsError::OperationNotPermitted);
        }
        if len as u64 > object.byte_len {
            return Err(FsError::InvalidData);
        }
        if !object.cpu_visible() {
            return Err(FsError::OperationNotPermitted);
        }
        let rounded = (len as u64).div_ceil(PAGE_SIZE) * PAGE_SIZE;
        object.frames(0, rounded as usize)
    }
}

/// Bytes of system memory GEM buffers hold.
static GTT_USED: AtomicU64 = AtomicU64::new(0);
/// Bytes of system memory GEM buffers and page tables hold, against
/// [`gtt_limit`].
static SYSTEM_USED: AtomicU64 = AtomicU64::new(0);

/// How much system memory GEM buffers and page tables may hold in all: half of
/// RAM, TTM's default page limit (ttm_tt_pages_limit), which amdgpu also
/// reports as its GTT size.
pub fn gtt_limit() -> u64 {
    (narf_memory::frame::stats().total as u64 * PAGE_SIZE) / 2
}

/// Bytes of system memory GEM buffers hold now.
pub fn gtt_used() -> u64 {
    GTT_USED.load(Ordering::Relaxed)
}

/// Count `bytes` against [`gtt_limit`]; `NoSpace` beyond it.
fn charge_system(bytes: u64) -> Result<(), FsError> {
    let limit = gtt_limit();
    SYSTEM_USED
        .fetch_update(Ordering::AcqRel, Ordering::Acquire, |used| {
            used.checked_add(bytes).filter(|&total| total <= limit)
        })
        .map(|_| ())
        .map_err(|_| FsError::NoSpace)
}

/// Count a page table of `bytes`. Linux's are buffers (`amdgpu_vm_pt_create`),
/// so TTM's page limit bounds them together with the clients' own. ENOMEM
/// beyond it.
pub(crate) fn charge_table(bytes: u64) -> Result<(), FsError> {
    charge_system(bytes).map_err(|_| FsError::OutOfMemory)
}

/// A page table that [`charge_table`] counted is freed.
pub(crate) fn uncharge_table(bytes: u64) {
    SYSTEM_USED.fetch_sub(bytes, Ordering::Relaxed);
}

/// Return buddy blocks to the allocator.
fn free_chunks(chunks: &[(u64, u8)]) {
    for &(phys, order) in chunks {
        let frame = narf_memory::PhysFrame::containing(narf_memory::PhysAddr::new(phys));
        narf_memory::frame::free_pages(frame, order);
    }
}

/// The buddy blocks `(address, order)` backing `pages` pages, in buffer
/// order, as ttm_pool_alloc walks the orders: start at the largest order
/// that fits what is left (`ttm_pool_alloc_find_order`), and once `alloc`
/// has refused an order never ask for it again — the rest of the buffer
/// comes from the orders below. A buffer therefore costs at most one
/// refused attempt per order (each of which runs the page allocator's
/// reclaim and compaction), however fragmented memory is. `free` returns a
/// block when the walk fails part-way (no order-0 page left: ENOMEM).
fn alloc_blocks(
    pages: u64,
    max_order: u8,
    mut alloc: impl FnMut(u8) -> Option<u64>,
    mut free: impl FnMut(u64, u8),
) -> Result<Vec<(u64, u8)>, FsError> {
    let mut chunks: Vec<(u64, u8)> = Vec::new();
    let mut remaining = pages;
    let mut order = max_order;
    // Some(block): a block taken but not recorded when the walk failed.
    let mut failed = None;
    while remaining != 0 {
        order = order.min(remaining.ilog2() as u8);
        match alloc(order) {
            Some(phys) => {
                if chunks.try_reserve(1).is_err() {
                    failed = Some(Some((phys, order)));
                    break;
                }
                chunks.push((phys, order));
                remaining -= 1 << order;
            }
            None if order > 0 => order -= 1,
            None => {
                failed = Some(None);
                break;
            }
        }
    }
    if let Some(unrecorded) = failed {
        for (phys, order) in chunks.into_iter().chain(unrecorded) {
            free(phys, order);
        }
        return Err(FsError::NoSpace);
    }
    Ok(chunks)
}

/// `pages` of zeroed system memory as buddy blocks in buffer order
/// ([`alloc_blocks`]), within the GTT limit.
fn alloc_system(pages: u64) -> Result<Vec<(u64, u8)>, FsError> {
    let bytes = pages * PAGE_SIZE;
    charge_system(bytes)?;
    let chunks = alloc_blocks(
        pages,
        narf_memory::buddy::MAX_ORDER,
        |order| {
            narf_memory::frame::alloc_pages_above_min(order)
                .ok()
                .map(|frame| frame.start_address().raw())
        },
        |phys, order| free_chunks(&[(phys, order)]),
    )
    .inspect_err(|_| {
        SYSTEM_USED.fetch_sub(bytes, Ordering::Relaxed);
    })?;
    GTT_USED.fetch_add(bytes, Ordering::Relaxed);
    // Zero before userspace or the GPU can see it. This is not optional:
    // the pages come from the kernel's own allocator and may hold anything.
    for &(phys, order) in &chunks {
        // SAFETY: the block covers `1 << order` pages at `phys`, which the
        // kernel maps at a fixed offset, and is this buffer's alone.
        unsafe {
            core::ptr::write_bytes(
                narf_memory::PhysAddr::new(phys).kernel_mut_ptr::<u8>(),
                0,
                (PAGE_SIZE << order) as usize,
            );
        }
    }
    Ok(chunks)
}

/// `amdgpu_gem_create_ioctl`.
fn create(state: &GemState, arg: usize) -> Result<u64, FsError> {
    let gate = match state.card {
        Some(card) => Some(try_placement_live(card)?.ok_or(FsError::Busy)?),
        None => None,
    };
    let handle = create_locked(state, arg, gate.as_ref());
    drop(gate);
    let result = handle.and_then(|handle| report_create(arg, handle));
    note_create_failure(state, arg, &result);
    result
}

/// `drm_amdgpu_gem_create_in` after amdgpu_gem_create_ioctl's checks.
struct CreateRequest {
    /// Rounded up to a page.
    byte_len: u64,
    /// As requested, which GEM_OP reports back.
    alignment: u64,
    /// The VRAM alignment: a power of two of at least a page.
    align: u64,
    domains: u64,
    flags: u64,
}

impl CreateRequest {
    /// The buffer over `placement`.
    fn object(&self, card: Option<u32>, placement: GemPlacement) -> GemObject {
        GemObject {
            placement: IrqSafeSpinLock::new(narf_lib::tcb_arena::TcbArc::new(placement)),
            byte_len: self.byte_len,
            alignment: self.alignment,
            preferred_domains: AtomicU64::new(self.domains),
            allowed_domains: AtomicU64::new(initial_allowed_domains(self.domains, self.flags)),
            flags: self.flags,
            metadata: IrqSafeSpinLock::new(Metadata::default()),
            card,
            dma_buf: Arc::new(narf_filesystem::dma_buf::DmaBufObject::default()),
            pin_count: AtomicU32::new(0),
            leases: AtomicU64::new(0),
            retired: IrqSafeSpinLock::new(narf_lib::tcb_arena::TcbVec::new()),
            retry_ns: AtomicU64::new(0),
            last_used_ns: AtomicU64::new(narf_time::monotonic_ns()),
            clear: None,
            stats: None,
        }
    }
}

/// Copy in and validate a GEM_CREATE request.
fn parse_create(arg: usize) -> Result<CreateRequest, FsError> {
    let size = core::mem::size_of::<uapi::DrmAmdgpuGemCreateIn>();
    // SAFETY: `arg` is the ioctl pointer the trap layer validated (or kernel-
    // owned on the test path); `copy_in` bounds-checks and SMAP-brackets.
    let bytes = unsafe { copy_in(arg, size)? };
    let bo_size = u64::from_le_bytes(bytes[0..8].try_into().unwrap());
    let alignment = u64::from_le_bytes(bytes[8..16].try_into().unwrap());
    let domains = u64::from_le_bytes(bytes[16..24].try_into().unwrap());
    let flags = u64::from_le_bytes(bytes[24..32].try_into().unwrap());

    // The three validations `amdgpu_gem_create_ioctl` runs before allocating.
    if flags & !SETTABLE_FLAGS != 0 {
        return Err(FsError::InvalidData);
    }
    if domains & !DOMAIN_MASK != 0 || !domains_valid(domains) {
        return Err(FsError::InvalidData);
    }
    // There is no TMZ engine, so encryption cannot be honoured. Linux refuses
    // the flag on a part without TMZ rather than ignoring it, and a client
    // that asked for an encrypted buffer must not be handed a plain one.
    if flags & uapi::AMDGPU_GEM_CREATE_ENCRYPTED as u64 != 0 {
        return Err(FsError::InvalidData);
    }
    // The special domains are register-file apertures, not memory: GDS, GWS
    // and OA live in the shader core and DOORBELL in the ring aperture.
    // Backing them with system pages would be meaningless.
    if domains & !NORMAL_DOMAINS != 0 {
        return Err(FsError::Unsupported);
    }
    if bo_size == 0 {
        return Err(FsError::InvalidData);
    }
    Ok(CreateRequest {
        byte_len: bo_size
            .checked_next_multiple_of(PAGE_SIZE)
            .ok_or(FsError::InvalidData)?,
        alignment,
        align: alignment
            .max(PAGE_SIZE)
            .checked_next_power_of_two()
            .ok_or(FsError::InvalidData)?,
        domains,
        // amdgpu_gem_create_ioctl: "always clear VRAM".
        flags: flags | u64::from(uapi::AMDGPU_GEM_CREATE_VRAM_CLEARED),
    })
}

/// VRAM first where the buffer may live there and the card has a heap —
/// past the BAR for a buffer the CPU never touches, where there is room —
/// then GTT if it is also allowed (Linux's placement order). A full
/// visible heap first loses its idle unmapped buffers
/// (`evict_visible_locked`). `NoSpace` for a VRAM-only DISCARDABLE buffer
/// that still does not fit: amdgpu_bo_create gives ordinary VRAM-preferred
/// buffers the GTT fallback, those not.
///
/// `Some` is a buffer in VRAM, zeroed (or its clear queued). `None` means system
/// memory: no VRAM was asked for, the card has no heap, or the heap is full and
/// the buffer may fall back to GTT.
fn place_vram(
    state: &GemState,
    req: &CreateRequest,
    gate: Option<&PlacementGuard>,
) -> Result<Option<GemObject>, FsError> {
    let heap = (req.domains & uapi::AMDGPU_GEM_DOMAIN_VRAM as u64 != 0)
        .then(|| state.card.and_then(vram_heap))
        .flatten();
    let Some(heap) = heap else {
        return Ok(None);
    };
    let framebuffer_address = |address: u64| {
        address
            .checked_sub(heap.fb_base)
            .and_then(|a| a.checked_add(heap.fb_offset))
            .ok_or(FsError::InvalidData)
    };
    let hidden = heap
        .unmapped
        .as_ref()
        .filter(|_| req.flags & uapi::AMDGPU_GEM_CREATE_NO_CPU_ACCESS as u64 != 0)
        .and_then(|unmapped| {
            let reservation = reserve_hidden(
                &heap,
                unmapped,
                state.card,
                req.flags,
                req.byte_len,
                req.align,
            )
            .ok()?;
            Some((unmapped, reservation))
        });
    if let Some((unmapped, reservation)) = hidden {
        let reservation = Arc::new(reservation);
        let gpu = framebuffer_address(reservation.address())?;
        let address = reservation.address();
        let size = reservation.size();
        let mut object = req.object(
            state.card,
            GemPlacement {
                phys: 0,
                gpu,
                system: false,
                byte_len: req.byte_len,
                backing: Backing::Unmapped {
                    _held: reservation.clone(),
                },
                dma: None,
                gart: crate::amdgpu_gart::Entry::default(),
                wipe: wipe_on_release(state.card, req.flags),
            },
        );
        // Always cleared (AMDGPU_GEM_CREATE_VRAM_CLEARED, which parse_create
        // sets for every buffer), as an async SDMA fill: only the engine
        // reaches this range.
        object.cleared_by(unmapped.clear.clear(address, size, reservation)?);
        return Ok(Some(object));
    }
    let reserve = || reserve_visible(&heap, state.card, req.flags, req.byte_len, req.align);
    let reservation = reserve().or_else(|error| {
        if let Some(gate) = gate {
            evict_visible_locked(gate, || reserve().is_ok());
        }
        reserve().map_err(|_| error)
    });
    let Ok(reservation) = reservation else {
        return if req.domains == u64::from(uapi::AMDGPU_GEM_DOMAIN_VRAM)
            && req.flags & u64::from(uapi::AMDGPU_GEM_CREATE_DISCARDABLE) != 0
        {
            Err(FsError::NoSpace)
        } else {
            Ok(None)
        };
    };
    let reservation = Arc::new(reservation);
    let map = reservation.mapping();
    let address = reservation.address();
    let size = reservation.size();
    let gpu = framebuffer_address(address)?;
    let mut object = req.object(
        state.card,
        GemPlacement {
            phys: map.phys.raw(),
            gpu,
            system: false,
            byte_len: req.byte_len,
            backing: Backing::Vram {
                _held: reservation.clone(),
            },
            dma: None,
            gart: crate::amdgpu_gart::Entry::default(),
            wipe: wipe_on_release(state.card, req.flags),
        },
    );
    // Always cleared (AMDGPU_GEM_CREATE_VRAM_CLEARED, which parse_create
    // sets for every buffer), as an async SDMA fill. The fill's fence
    // becomes the buffer's KERNEL fence, so no job and no CPU mapping
    // reads the range before the zeros land. Without a registered clearer,
    // or when the fill refuses to queue, fall back to the CPU zero before
    // the buffer is handed out.
    let cleared = state
        .card
        .and_then(vram_clearer)
        .and_then(|clearer| clearer.clear(address, size, reservation).ok());
    match cleared {
        Some(fence) => object.cleared_by(fence),
        None => {
            // SAFETY: the reservation is this buffer's alone and its
            // CPU mapping covers `reservation.size()` bytes.
            unsafe { core::ptr::write_bytes(map.virt as *mut u8, 0, size as usize) };
        }
    }
    Ok(Some(object))
}

/// GEM_CREATE with everything under the caller's admission (the
/// synchronous path of in-kernel callers; [`create_async`] is a user
/// open's). Admission spans heap lookup, reservation and CARD_OBJECTS
/// publication. A card-less software object has no device placement to
/// exclude. The caller reports the new handle ([`report_create`]).
fn create_locked(
    state: &GemState,
    arg: usize,
    gate: Option<&PlacementGuard>,
) -> Result<u32, FsError> {
    if state.card != gate.map(PlacementGuard::card) {
        return Err(FsError::InvalidData);
    }
    let req = parse_create(arg)?;
    let object = match place_vram(state, &req, gate)? {
        Some(object) => object,
        None => req.object(state.card, GemPlacement::new_system(req.byte_len)?),
    };
    state.insert(object)
}

/// `amdgpu_gem_userptr_ioctl` on `drm_amdgpu_gem_userptr { addr, size,
/// flags, handle }`: page-aligned range, known flags, writable mappings
/// only with REGISTER (EACCES), ANONONLY refusing file/shared mappings
/// (EPERM). Every page is faulted in (resolving COW) and pinned now, VALIDATE
/// or not; the GTT-only buffer cannot be CPU mapped, exported or migrated.
fn userptr(state: &GemState, arg: usize) -> Result<u64, FsError> {
    use uapi::{
        AMDGPU_GEM_USERPTR_ANONONLY as ANONONLY, AMDGPU_GEM_USERPTR_READONLY as READONLY,
        AMDGPU_GEM_USERPTR_REGISTER as REGISTER, AMDGPU_GEM_USERPTR_VALIDATE as VALIDATE,
    };
    // SAFETY: `arg` is the ioctl pointer the trap layer validated; copy_in
    // bounds the read and SMAP-brackets it.
    let bytes = unsafe { copy_in(arg, 24)? };
    let addr = u64::from_le_bytes(bytes[0..8].try_into().unwrap());
    let size = u64::from_le_bytes(bytes[8..16].try_into().unwrap());
    let flags = u32::from_le_bytes(bytes[16..20].try_into().unwrap());
    if (addr | size) % PAGE_SIZE != 0
        || size == 0
        || flags & !(READONLY | ANONONLY | VALIDATE | REGISTER) != 0
        || addr.checked_add(size).is_none()
    {
        return Err(FsError::InvalidData);
    }
    if flags & READONLY == 0 && flags & REGISTER == 0 {
        return Err(FsError::PermissionDenied);
    }
    if size > gtt_limit() {
        return Err(FsError::NoSpace);
    }
    let space = narf_scheduler::current_address_space().ok_or(FsError::BadAddress)?;
    let pages = size / PAGE_SIZE;
    let mut pins = Vec::new();
    pins.try_reserve_exact(pages as usize)
        .map_err(|_| FsError::OutOfMemory)?;
    for page in 0..pages {
        let va = addr + page * PAGE_SIZE;
        let at = narf_memory::VirtAddr::new(va);
        if flags & ANONONLY != 0 {
            use narf_memory::address_space::RegionPerms as P;
            let region = space.lookup(at).ok_or(FsError::BadAddress)?;
            if region.perms.contains(P::FILE_DEMAND)
                || region.perms.contains(P::SHARED)
                || region.perms.contains(P::SYSV_SHM)
            {
                return Err(FsError::OperationNotPermitted);
            }
        }
        // Fault the page in through a guarded user access first.
        // SAFETY: copy_in range-checks and guards the one-byte read.
        unsafe { copy_in(va as usize, 1)? };
        let pin = if flags & READONLY == 0 {
            // SAFETY: the kernel identity map and COW tables are live; the
            // address space belongs to the calling task.
            unsafe { space.pin_user_page_for_write(at) }
        } else {
            space.pin_user_page(at)
        }
        .ok_or(FsError::BadAddress)?;
        crate::amdgpu_vm::make_pte(pin.phys().raw(), 0)?;
        pins.push(pin);
    }
    let first = pins[0].phys().raw();
    let gtt = u64::from(uapi::AMDGPU_GEM_DOMAIN_GTT);
    let object = GemObject {
        placement: IrqSafeSpinLock::new(narf_lib::tcb_arena::TcbArc::new(
            GemPlacement {
                phys: first,
                gpu: first,
                system: true,
                byte_len: size,
                backing: Backing::User(pins.into_iter().collect()),
                dma: None,
                gart: crate::amdgpu_gart::Entry::default(),
                wipe: None,
            }
            .with_dma()?,
        )),
        byte_len: size,
        alignment: PAGE_SIZE,
        preferred_domains: AtomicU64::new(gtt),
        allowed_domains: AtomicU64::new(gtt),
        flags: if flags & READONLY != 0 {
            BO_GPU_READONLY
        } else {
            0
        },
        metadata: IrqSafeSpinLock::new(Metadata::default()),
        card: state.card,
        dma_buf: Arc::new(narf_filesystem::dma_buf::DmaBufObject::default()),
        pin_count: AtomicU32::new(0),
        leases: AtomicU64::new(0),
        retired: IrqSafeSpinLock::new(narf_lib::tcb_arena::TcbVec::new()),
        retry_ns: AtomicU64::new(0),
        last_used_ns: AtomicU64::new(narf_time::monotonic_ns()),
        clear: None,
        stats: None,
    };
    let handle = state.insert(object)?;
    // SAFETY: as above; `handle` is the struct's last field.
    unsafe { copy_out(arg + 20, &handle.to_le_bytes())? };
    Ok(0)
}

/// Report the handle of a new buffer. Never under the placement gate.
fn report_create(arg: usize, handle: u32) -> Result<u64, FsError> {
    // `drm_amdgpu_gem_create_out`: handle, _pad.
    let mut out = [0u8; 8];
    out[0..4].copy_from_slice(&handle.to_le_bytes());
    // SAFETY: `arg` as above; the union's out arm is the same 8 bytes the in
    // arm occupied, which is how every amdgpu in/out union works.
    unsafe { copy_out(arg, &out)? };
    Ok(0)
}

/// `amdgpu_gem_mmap_ioctl` — hand back the offset, nothing is mapped yet.
fn mmap(state: &GemState, arg: usize) -> Result<u64, FsError> {
    // `union drm_amdgpu_gem_mmap` is 8 bytes: in { handle, _pad } and
    // out { addr_ptr } both start at offset 0.
    // SAFETY: as above.
    let bytes = unsafe { copy_in(arg, 8)? };
    let handle = u32::from_le_bytes(bytes[0..4].try_into().unwrap());
    let object = state.get(handle).ok_or(FsError::InvalidData)?;
    // Linux refuses a userptr or NO_CPU_ACCESS buffer outright.
    if object.is_userptr() || object.flags & uapi::AMDGPU_GEM_CREATE_NO_CPU_ACCESS as u64 != 0 {
        return Err(FsError::OperationNotPermitted);
    }
    let mut out = [0u8; 8];
    out[0..8].copy_from_slice(&mmap_offset(handle).to_le_bytes());
    // SAFETY: as above.
    unsafe { copy_out(arg, &out)? };
    Ok(0)
}

/// `amdgpu_gem_wait_idle_ioctl`.
fn wait_idle(state: &GemState, arg: usize) -> Result<u64, FsError> {
    // SAFETY: as above.
    let bytes = unsafe { copy_in(arg, 16)? };
    let handle = u32::from_le_bytes(bytes[0..4].try_into().unwrap());
    let object = state.get(handle).ok_or(FsError::InvalidData)?;
    // `drm_amdgpu_gem_wait_idle_out { status, domain }`: status 0 means idle
    // (1: timed out), domain the buffer's preferred domains. On a card that
    // runs jobs the `/dev/dri` route answers it from the engine
    // (`amdgpu_cs::dispatch_async`); here nothing can be busy.
    let mut out = [0u8; 8];
    out[4..8].copy_from_slice(&(object.preferred_domains() as u32).to_le_bytes());
    // SAFETY: as above.
    unsafe { copy_out(arg, &out)? };
    Ok(0)
}

/// Whether the `padding` of a `drm_amdgpu_gem_op` is 0. Programs built before
/// Linux 6.17 pass 16 bytes, without the last two fields, which then count as 0
/// (`drm_ioctl`).
fn op_padding_is_zero(cmd: u32, arg: usize) -> Result<bool, FsError> {
    if drm_uapi::ioc_size(cmd) < 24 {
        return Ok(true);
    }
    // SAFETY: as above.
    let padding = unsafe { copy_in(arg.wrapping_add(20), 4)? };
    Ok(padding.iter().all(|byte| *byte == 0))
}

/// `amdgpu_gem_op_ioctl`, by the 16 bytes that every caller passes.
fn op(state: &GemState, arg: usize) -> Result<u64, FsError> {
    // SAFETY: as above.
    let bytes = unsafe { copy_in(arg, 16)? };
    let handle = u32::from_le_bytes(bytes[0..4].try_into().unwrap());
    let which = u32::from_le_bytes(bytes[4..8].try_into().unwrap());
    let value = u64::from_le_bytes(bytes[8..16].try_into().unwrap());
    // amdgpu_gem_op_ioctl: drm_gem_object_lookup failing is -ENOENT.
    let object = state.get(handle).ok_or(FsError::NotFound)?;

    match which {
        // Report the creation parameters back, into the user pointer `value`
        // — note this writes to `value`, NOT to `arg`.
        uapi::AMDGPU_GEM_OP_GET_GEM_CREATE_INFO => {
            if value == 0 {
                return Err(FsError::BadAddress);
            }
            let mut info = [0u8; 32];
            info[0..8].copy_from_slice(&object.byte_len.to_le_bytes());
            info[8..16].copy_from_slice(&object.alignment.to_le_bytes());
            info[16..24].copy_from_slice(&object.preferred_domains().to_le_bytes());
            info[24..32].copy_from_slice(&(object.flags & !BO_GPU_READONLY).to_le_bytes());
            // SAFETY: `value` is the user out-pointer the caller supplied and
            // is non-zero here; exactly 32 bytes are written, which is
            // `sizeof(struct drm_amdgpu_gem_create_in)`.
            unsafe { copy_out(value as usize, &info)? };
            Ok(0)
        }
        // Linux records a preference here; validation applies it later.
        // Pinned objects retain their existing placement until unpinned.
        uapi::AMDGPU_GEM_OP_SET_PLACEMENT => {
            if object.is_foreign() && value & u64::from(uapi::AMDGPU_GEM_DOMAIN_VRAM) != 0 {
                return Err(FsError::InvalidData);
            }
            if object.is_userptr() {
                return Err(FsError::OperationNotPermitted);
            }
            // Serialize policy changes with the allowed-domain check and
            // backing commit; logical sharing no longer pins a move.
            let _placement = object.placement.lock();
            object.allowed_domains.store(
                initial_allowed_domains(value & NORMAL_DOMAINS, 0),
                Ordering::Release,
            );
            object
                .preferred_domains
                .store(value & NORMAL_DOMAINS, Ordering::Release);
            Ok(0)
        }
        _ => Err(FsError::InvalidData),
    }
}

/// `drm_gem_close_ioctl` for a handle this table owns.
fn close(state: &GemState, arg: usize) -> Result<u64, FsError> {
    // SAFETY: as above.
    let bytes = unsafe { copy_in(arg, 8)? };
    let handle = u32::from_le_bytes(bytes[0..4].try_into().unwrap());
    if !state.remove(handle) {
        return Err(FsError::InvalidData);
    }
    Ok(0)
}

/// `DRM_IOCTL_AMDGPU_GEM_*` and `DRM_IOCTL_GEM_CLOSE` for one open.
///
/// Returns `Unsupported` for anything else so the caller falls through to the
/// generic DRM path, as the virtio-gpu private dispatcher does.
pub fn dispatch(cmd: u32, arg: usize, state: &GemState) -> Result<u64, FsError> {
    let nr = drm_uapi::ioc_nr(cmd);
    // GEM_CLOSE is generic DRM, not amdgpu-private, and the card's dumb-buffer
    // table also answers it. Claim it only for a handle in THIS table; a dumb
    // handle falls through untouched, which the disjoint handle spaces make
    // decidable without a second lookup.
    if nr == DRM_GEM_CLOSE_NR {
        // SAFETY: as above.
        let bytes = unsafe { copy_in(arg, 8)? };
        let handle = u32::from_le_bytes(bytes[0..4].try_into().unwrap());
        if !state.owns(handle) {
            return Err(FsError::Unsupported);
        }
        return close(state, arg);
    }
    let base = drm_uapi::DRM_COMMAND_BASE;
    match nr.wrapping_sub(base) {
        uapi::DRM_AMDGPU_GEM_CREATE => create(state, arg),
        uapi::DRM_AMDGPU_GEM_MMAP => mmap(state, arg),
        uapi::DRM_AMDGPU_GEM_WAIT_IDLE => wait_idle(state, arg),
        uapi::DRM_AMDGPU_GEM_OP => {
            if !op_padding_is_zero(cmd, arg)? {
                return Err(FsError::InvalidData);
            }
            op(state, arg)
        }
        uapi::DRM_AMDGPU_GEM_METADATA => metadata(state, arg),
        uapi::DRM_AMDGPU_GEM_USERPTR => userptr(state, arg),
        _ => Err(FsError::Unsupported),
    }
}

/// `amdgpu_gem_metadata_ioctl` on `drm_amdgpu_gem_metadata` { handle, op,
/// data { flags, tiling_info, data_size_bytes, data[64] } } (288 bytes).
/// SET stores the tiling flags and up to 256 bytes of metadata (none
/// clears it); GET returns them, leaving the rest of `data` as passed. An
/// unknown op does nothing and succeeds, as in Linux.
fn metadata(state: &GemState, arg: usize) -> Result<u64, FsError> {
    const SIZE: usize = 288;
    // SAFETY: `arg` is the ioctl pointer the trap layer validated; copy_in
    // bounds the read and SMAP-brackets it.
    let mut bytes = unsafe { copy_in(arg, SIZE)? };
    let field = |at: usize| u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap());
    let (handle, op) = (field(0), field(4));
    let object = state.lookup(handle).ok_or(FsError::NotFound)?;
    match op {
        uapi::AMDGPU_GEM_METADATA_OP_SET_METADATA => {
            let size = field(24) as usize;
            if size > 256 {
                return Err(FsError::InvalidData);
            }
            let mut m = object.metadata.lock();
            m.tiling = u64::from_le_bytes(bytes[16..24].try_into().unwrap());
            // amdgpu_bo_set_metadata: an empty blob clears the blob but
            // keeps the old flags.
            if size == 0 {
                m.data.clear();
            } else {
                m.flags = u64::from_le_bytes(bytes[8..16].try_into().unwrap());
                m.data = bytes[28..28 + size].iter().copied().collect();
            }
            Ok(0)
        }
        uapi::AMDGPU_GEM_METADATA_OP_GET_METADATA => {
            {
                let m = object.metadata.lock();
                bytes[8..16].copy_from_slice(&m.flags.to_le_bytes());
                bytes[16..24].copy_from_slice(&m.tiling.to_le_bytes());
                bytes[24..28].copy_from_slice(&(m.data.len() as u32).to_le_bytes());
                bytes[28..28 + m.data.len()].copy_from_slice(&m.data);
            }
            // SAFETY: as above.
            unsafe { copy_out(arg, &bytes)? };
            Ok(0)
        }
        _ => Ok(0),
    }
}

#[cfg(feature = "kernel-test")]
#[path = "amdgpu_render_abi_tests.rs"]
mod render_abi_tests;

#[cfg(feature = "kernel-test")]
#[path = "amdgpu_dcc_vram_tests.rs"]
mod dcc_vram_tests;

#[cfg(feature = "kernel-test")]
#[path = "amdgpu_vram_move_tests.rs"]
mod vram_move_tests;

#[cfg(feature = "kernel-test")]
#[path = "amdgpu_gem_eviction_tests.rs"]
mod eviction_tests;

#[cfg(feature = "kernel-test")]
#[path = "amdgpu_placement_liveness_tests.rs"]
mod placement_liveness_tests;

/// Test probe run where a synchronous relocation copies a buffer's bytes.
#[cfg(feature = "kernel-test")]
pub(crate) static RELOCATE_COPY_HOOK: IrqSafeSpinLock<Option<Arc<dyn Fn() + Send + Sync>>> =
    IrqSafeSpinLock::new(None);
#[cfg(feature = "kernel-test")]
fn relocate_copy_hook() {
    let hook = RELOCATE_COPY_HOOK.lock().clone();
    if let Some(hook) = hook {
        hook();
    }
}

#[cfg(feature = "kernel-test")]
#[path = "amdgpu_gem_pressure_tests.rs"]
mod pressure_tests;
