// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Per-task TLS staging — initial-exec model on x86_64 SysV-AMD64.
//!
//! When a binary carries a `PT_TLS` segment we have to set up a
//! per-thread block before the first user-mode entry; otherwise
//! the (parsed-but-unused) `image.tls` template is wasted and any
//! `mov rax, fs:[N]` that the binary emits dereferences whatever
//! the previous CPU left in `IA32_FS_BASE`.
//!
//! ## SysV-AMD64 TLS layout (initial-exec)
//!
//! The thread pointer is `fs:[0]`; relibc and any TLS-using ELF
//! built against the SysV-AMD64 ABI assume:
//!
//! ```text
//!   low                                                      high
//!   ┌────────────────────────────┬──────────────────────────────┐
//!   │  TLS template image bytes  │  TCB (TCB[0] = self-pointer) │
//!   └────────────────────────────┴──────────────────────────────┘
//!   ↑                            ↑
//!   tls_image_base               fs_base  ← thread pointer
//! ```
//!
//! - `*(fs:0)` reads the TCB self-pointer (== `fs_base`); a
//!   handful of relibc startup paths verify this round-trip before
//!   they trust their own TCB.
//! - TLS variables live at *negative* offsets from `fs_base`:
//!   `mov rax, fs:[-8]` reads the last 8 bytes of the template,
//!   `mov rax, fs:[-(template.mem_size)]` reads the first.
//! - `fs_base` is therefore `tls_image_base + mem_size_aligned`.
//!
//! ## Why this lives outside `loader.rs`
//!
//! The TLS block is allocated *after* the program's PT_LOAD pages
//! are mapped + materialised — it lives in a dedicated user vaddr
//! region that the program itself never names. Coupling the TLS
//! plumbing to the ELF loader would force `LoadError` to grow a
//! TLS-specific variant; keeping the staging here lets
//! `process.rs` integrate the result independently and keeps
//! the loader pure-ELF.

use narf_memory::{
    AddressSpace, AddressSpaceError, FrameAllocError, PhysAddr, RegionPerms, VirtAddr,
};

use crate::new_frames::NewFrames;
use crate::ExecImage;

/// User vaddr at which per-task TLS blocks are staged. Disjoint from
/// `MMAP_CURSOR` (starts at `0x0000_4080_0000_0000`) and from the
/// interpreter bias (`0x0000_4000_0000_0000`) and the program load
/// region (low half) by design — picking a fresh /49-bit/ slot keeps
/// the kernel's "what's mapped where" mental model uncluttered.
///
/// SMP + multi-thread bring-up will swap this for a per-task allocator
/// (each thread needs its own non-aliasing TLS block); single-task
/// today is fine with a fixed slot.
pub const TLS_REGION_BASE: u64 = 0x0000_4090_0000_0000;

/// Slack appended past `mem_size` for the TCB self-pointer + a
/// little tail padding. The TCB only structurally needs one qword
/// (the self-pointer at `*(fs:0)`), but rounding up to 16 keeps
/// downstream relibc fields (`stack_canary`, the `errno` slot) on
/// natural alignment without us having to import their layout.
const TCB_RESERVE: u64 = 16;

/// Largest mapping, TCB and alignment included, that [`stage_tls`] makes. Linux
/// leaves PT_TLS to the program's own startup code, and has no limit here;
/// what the kernel lays out ahead of that serves programs with a few small
/// variables.
const MAX_STAGED_BYTES: u64 = 1024 * 1024;

/// Errors `stage_tls` can surface. None of these are recoverable
/// from the caller's perspective — a process can't run if its TLS
/// staging fails. Kept granular so the test harness can assert on
/// specific failure modes.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum TlsError {
    /// Frame allocator returned `Err` for a TLS-block page.
    Frames(FrameAllocError),
    /// `address_space.map_region` rejected the TLS region (overlap,
    /// alignment, …).
    Map(AddressSpaceError),
    /// `address_space.materialize` failed after the TLS region was
    /// pushed — the page tables couldn't pick up the new mapping.
    Materialize(AddressSpaceError),
    /// `paging::translate` couldn't resolve the TLS vaddr to its
    /// just-installed phys (a structural bug — the region was just
    /// mapped + materialised — but surfaced as an error rather
    /// than a panic so the test harness can assert).
    Translate,
    /// `template.mem_size` was so large that rounding up to the
    /// alignment overflowed `u64`. Defensive — a sane ELF would
    /// never hit this.
    AlignOverflow,
    /// The block is larger than `stage_tls` lays out (`is_staged`).
    TooLarge,
    /// `template.file_off + template.file_size` exceeded the input
    /// `bytes` length. The ELF parser already rejects this, but
    /// re-check here to keep `stage_tls` self-contained.
    ImageOutOfBounds,
}

impl From<FrameAllocError> for TlsError {
    fn from(e: FrameAllocError) -> Self {
        TlsError::Frames(e)
    }
}

/// Round `n` up to the next multiple of `align`. `align` must be a
/// power of two — `TlsTemplate::align` is normalised to that by the
/// ELF parser. Returns `None` on overflow.
#[inline]
fn align_up(n: u64, align: u64) -> Option<u64> {
    debug_assert!(align.is_power_of_two());
    let mask = align - 1;
    n.checked_add(mask).map(|x| x & !mask)
}

/// Resolve a user vaddr in the freshly-staged TLS region to its physical
/// address. Arch-neutral wrapper: the two page-table walkers have the same
/// signature and return convention (a 4 KiB page returns the frame base).
#[inline]
fn phys_of(root: PhysAddr, vaddr: u64) -> Option<u64> {
    let page = vaddr & !0xFFFu64;
    let off = vaddr & 0xFFFu64;
    #[cfg(target_arch = "x86_64")]
    // SAFETY: `root` is the AS's live top-level table, reachable through the
    // kernel direct map; the walk only reads table entries.
    let p = unsafe { narf_memory::x86_64::paging::translate(root, VirtAddr::new(page)) }?;
    #[cfg(target_arch = "aarch64")]
    // SAFETY: as above, against the aarch64 walker.
    let p = unsafe { narf_memory::aarch64::paging::translate(root, VirtAddr::new(page)) }?;
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    let p = {
        let _ = root;
        return None;
    };
    Some(p.as_u64() + off)
}

/// Signed displacement from the thread pointer to the FIRST byte of the
/// static TLS block, for this arch's TLS variant.
///
/// This is the one place that encodes where the block sits relative to the
/// thread pointer, because two things have to agree exactly: [`stage_tls`],
/// which places the image, and the loader's TLS relocation arm, which tells
/// the binary where to find it. A variable at template offset `s` with addend
/// `A` is reached at `tp + displacement + s`, so the relocation value is
/// `displacement + s + A` on both variants — the arch difference lives here
/// and nowhere else.
///
/// * **Variant II** (x86_64): the block is BELOW the thread pointer, which
///   points at the TCB, so the displacement is `-mem_size_aligned` and
///   accesses are `mov fs:[negative]`.
/// * **Variant I** (aarch64): the thread pointer points at the TCB and the
///   block sits ABOVE it, past [`TCB_RESERVE`] reserved words, rounded up to
///   the template's alignment. The displacement is positive.
///
/// Returns `None` only on alignment overflow.
pub fn block_displacement_from_tp(template: &crate::TlsTemplate) -> Option<i64> {
    #[cfg(target_arch = "x86_64")]
    {
        let mem_size_aligned = align_up(template.mem_size, template.align)?;
        i64::try_from(mem_size_aligned).ok().map(|v| -v)
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        i64::try_from(align_up(TCB_RESERVE, template.align)?).ok()
    }
}

/// Bytes of the page-rounded mapping that holds the block of `template` and its
/// TCB, or `None` if that overflows.
fn mapping_bytes(template: &crate::TlsTemplate) -> Option<u64> {
    // Both variants need image + TCB; which one comes first is the variant
    // (see `block_displacement_from_tp`). Variant I rounds the TCB reserve up
    // to the template's alignment so the block itself lands aligned, so it can
    // need a few more bytes than variant II's plain `TCB_RESERVE` tail.
    let block_disp = block_displacement_from_tp(template)?;
    let tcb_to_block = if block_disp > 0 { block_disp as u64 } else { 0 };
    let total_bytes = align_up(template.mem_size, template.align)?
        .checked_add(core::cmp::max(TCB_RESERVE, tcb_to_block))?;
    // Page-round the mapping; sub-page TLS blocks are common (ours
    // is typically <128 bytes) but we map at page granularity.
    align_up(total_bytes, 4096)
}

/// Whether [`stage_tls`] lays out a block for `template`. A program with a
/// larger one sets up its TLS itself, as every program does on Linux.
pub(crate) fn is_staged(template: &crate::TlsTemplate) -> bool {
    mapping_bytes(template).is_some_and(|bytes| bytes <= MAX_STAGED_BYTES)
}

/// Allocate + populate a per-task TLS block in `address_space` from
/// `image.tls`, copying the initial template image out of `bytes`,
/// and return the **fs_base user vaddr** the caller will plant into
/// `IA32_FS_BASE` on the next user-mode entry.
///
/// `image.tls` is expected to be `Some` on entry — callers that
/// want to skip TLS staging when a binary has no `PT_TLS` should do
/// the `image.tls.is_some()` gate at the integration site rather
/// than make `stage_tls` lie about success.
///
/// # Safety
/// - The low-4-GiB identity map must be live (we write the TLS
///   block via the kernel's direct-map view of each phys page).
/// - The frame allocator must be initialised.
/// - `address_space` must have been constructed via `new_for_user`
///   so its `materialize` is meaningful.
pub unsafe fn stage_tls<S: crate::elf::ExecBytes + ?Sized>(
    image: &ExecImage,
    src: &S,
    address_space: &AddressSpace,
) -> Result<u64, TlsError> {
    let template = image.tls.as_ref().expect("stage_tls called without PT_TLS");

    // Self-consistency check: file_off + file_size must lie within
    // the input ELF bytes. The parser already enforces this; we
    // re-check so a stage_tls call that's handed a mismatched
    // (image, bytes) pair still surfaces an error rather than
    // memcpying out of bounds.
    let file_end = template
        .file_off
        .checked_add(template.file_size)
        .ok_or(TlsError::ImageOutOfBounds)?;
    if file_end > src.size() {
        return Err(TlsError::ImageOutOfBounds);
    }

    // Round mem_size up to the template's required alignment so the
    // TCB sits at an aligned vaddr — relibc and gcc-emitted TLS
    // accessors assume `fs_base` is `template.align`-aligned.
    let mem_size_aligned =
        align_up(template.mem_size, template.align).ok_or(TlsError::AlignOverflow)?;
    let block_disp = block_displacement_from_tp(template).ok_or(TlsError::AlignOverflow)?;
    let mapped_bytes = mapping_bytes(template).ok_or(TlsError::AlignOverflow)?;
    if mapped_bytes > MAX_STAGED_BYTES {
        return Err(TlsError::TooLarge);
    }

    // The pages come zeroed, which also handles the `mem_size - file_size`
    // BSS-style tail of the TLS image.
    let region_base = TLS_REGION_BASE;
    let pages = (mapped_bytes >> 12) as usize;
    let mut frames = NewFrames::default();
    for index in 0..pages {
        frames.add(index)?;
    }
    // TLS block is read+write; the dynamic-TLS code in relibc /
    // glibc patches the TCB at runtime, so we don't get away
    // with read-only here even if the initial image were const.
    let perms = RegionPerms::READ | RegionPerms::WRITE;
    frames
        .map(address_space, region_base, pages, perms)
        .map_err(TlsError::Map)?;

    // SAFETY: AS came from `new_for_user`; map_region succeeded so
    // the regions list now includes our TLS span.
    // SAFETY: Valid memory or trusted environment
    unsafe { address_space.materialize() }.map_err(TlsError::Materialize)?;

    // Layout, low → high, per TLS variant:
    //
    //   variant II (x86_64): `[ template image (mem_size_aligned) ][ TCB ]`
    //                         ^region_base                        ^tp
    //   variant I (aarch64):  `[ TCB + align pad ][ template image ]`
    //                          ^tp == region_base  ^tp + block_disp
    //
    // In both cases `tls_image_base == tp + block_displacement_from_tp(..)`,
    // which is exactly what the loader's TLS relocation arm adds to a
    // symbol's template offset — so staging and relocation cannot disagree
    // about where the block lives.
    let (tp, tls_image_base) = if block_disp < 0 {
        // Block below the thread pointer: image first, tp at the TCB.
        (region_base + mem_size_aligned, region_base)
    } else {
        // Block above the thread pointer: tp at the TCB, image past it.
        (region_base, region_base + block_disp as u64)
    };
    let fs_base = tp;

    // Copy `file_size` bytes from the ELF into the TLS image area.
    // The remaining `mem_size - file_size` bytes (BSS-style tail)
    // are zero, as the pages came.
    let root = address_space.root;
    // Read the template through the image source in bounded chunks rather than
    // indexing a whole-file buffer. A TLS template is typically well under a
    // page (ours is ~128 bytes), so one stack buffer covers the common case in
    // a single read and nothing is allocated either way.
    let mut buf = [0u8; 256];
    let mut done: u64 = 0;
    while done < template.file_size {
        let chunk = core::cmp::min(buf.len() as u64, template.file_size - done) as usize;
        src.read_exact_at(template.file_off + done, &mut buf[..chunk])
            .map_err(|_| TlsError::ImageOutOfBounds)?;
        for (i, &b) in buf[..chunk].iter().enumerate() {
            let vaddr = tls_image_base + done + i as u64;
            // SAFETY: we just mapped + materialised the TLS region;
            // every vaddr in `[region_base, region_base + mapped_bytes)`
            // resolves to a phys reached through the kernel direct map
            // GiB of the kernel's view.
            let phys = phys_of(root, vaddr).ok_or(TlsError::Translate)?;
            // SAFETY: direct-mapped phys; exclusive ownership through
            // the duration of staging (no other CPU is in this AS yet).
            unsafe {
                *narf_memory::PhysAddr::new(phys).kernel_mut_ptr::<u8>() = b;
            }
        }
        done += chunk as u64;
    }

    // Variant II only: write the TCB self-pointer at `*(tp) == tp`. relibc
    // reads `*(fs:0)` to validate / canonicalise its TCB on entry, and
    // `narf_user_runtime::thread_pointer()` reads the same slot on x86_64 to
    // discover the TCB without needing `rdfsbase`; an uninitialised slot would
    // either trip relibc's sanity check or — worse — silently land on the
    // previous task's TCB.
    //
    // Deliberately NOT done on variant I. There the thread pointer's first two
    // words are the ABI-reserved TCB, whose first slot is the dtv pointer that
    // libc owns; planting `tp` there would hand libc a dtv that is really a
    // self-pointer. aarch64 needs no such slot anyway — `thread_pointer()`
    // reads `mrs tpidr_el0` directly — so the reserved words stay zero, which
    // is what the per-page zeroing above already left.
    #[cfg(target_arch = "x86_64")]
    {
        let off = fs_base & 0xFFFu64;
        let phys = phys_of(root, fs_base).ok_or(TlsError::Translate)?;
        // The TCB self-pointer is 8 bytes and `tp` is `align`-aligned. For any
        // `align >= 8` the qword store stays inside one page; a smaller align
        // can straddle, so fall back to bytes rather than assume alignment we
        // did not enforce.
        if off + 8 <= 4096 {
            // SAFETY: `phys` backs a mapped page of the region we just staged,
            // and the 8 bytes lie within it.
            unsafe {
                *narf_memory::PhysAddr::new(phys).kernel_mut_ptr::<u64>() = fs_base;
            }
        } else {
            for i in 0..8 {
                let ph = phys_of(root, fs_base + i).ok_or(TlsError::Translate)?;
                let byte = (fs_base >> (i * 8)) as u8;
                // SAFETY: both pages are mapped + materialised.
                unsafe {
                    *narf_memory::PhysAddr::new(ph).kernel_mut_ptr::<u8>() = byte;
                }
            }
        }
    }

    Ok(fs_base)
}
