// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! AMD VM hub MMIO programming — write `MC_VM_CONTEXT*_PAGE_TABLE_*`
//! registers for a given (hub, vmid) pair.
//!
//! ## Why this exists
//!
//! `VmidPool::bind` (see `amdgpu_vmid.rs`) tracks who owns which
//! VMID logically. Binding a PASID's page-table root to silicon
//! requires programming three pairs of 32-bit MMIO registers per
//! VMID per hub:
//!
//! ```text
//!   regGCVM_CONTEXT<n>_PAGE_TABLE_BASE_ADDR_LO32    PT root phys lo32
//!   regGCVM_CONTEXT<n>_PAGE_TABLE_BASE_ADDR_HI32    PT root phys hi32
//!   regGCVM_CONTEXT<n>_PAGE_TABLE_START_ADDR_LO32   GART start >> 12 lo
//!   regGCVM_CONTEXT<n>_PAGE_TABLE_START_ADDR_HI32   GART start >> 12 hi
//!   regGCVM_CONTEXT<n>_PAGE_TABLE_END_ADDR_LO32     GART end >> 12 lo
//!   regGCVM_CONTEXT<n>_PAGE_TABLE_END_ADDR_HI32     GART end >> 12 hi
//! ```
//!
//! `ctx_addr_distance` per Linux `gfxhub_v3_0.c::gfxhub_v3_0_init`
//! is `regGCVM_CONTEXT1_PAGE_TABLE_BASE_ADDR_LO32 -
//! regGCVM_CONTEXT0_PAGE_TABLE_BASE_ADDR_LO32` — for GFX11 that's
//! `0x16f5 - 0x16f3 = 2`. Each VMID's base+start+end registers are
//! at the per-VMID offset of `base[0] + vmid * ctx_addr_distance`.
//!
//! ## Per-family offset table
//!
//! Phoenix (GFX11 + MMHUB v3.0) and Renoir (GFX10.3 / GCN9-ish via
//! gfxhub_v2_0 + mmhub_v2_3) use different register windows for
//! the same logical VM register set. The `VmHubRegs` table below
//! captures the per-family (GFX11 vs GFX10.3) and per-hub (GFXHUB
//! vs MMHUB) base offsets.
//!
//! ## References
//!
//! - Linux `drivers/gpu/drm/amd/amdgpu/gfxhub_v3_0.c::gfxhub_v3_0_setup_vm_pt_regs`
//!   (lines 119-131) — VMID base addr write.
//! - Linux `drivers/gpu/drm/amd/amdgpu/gfxhub_v3_0.c::gfxhub_v3_0_init_gart_aperture_regs`
//!   (lines 133-148) — START/END addr write for VMID 0 (GART).
//! - Linux `drivers/gpu/drm/amd/amdgpu/mmhub_v3_0_1.c::mmhub_v3_0_1_setup_vm_pt_regs`
//!   (lines 135-148) — MMHUB v3.0.1 (Phoenix) equivalent. `gmc_v11_0.c:578`
//!   selects `mmhub_v3_0_1_funcs` for this version.
//! - Linux `drivers/gpu/drm/amd/include/asic_reg/gc/gc_11_0_0_offset.h`
//!   — Phoenix GC11 register offsets.
//! - Linux `drivers/gpu/drm/amd/include/asic_reg/gc/gc_10_3_0_offset.h`
//!   — Renoir GC10.3 register offsets.
//! - Linux `drivers/gpu/drm/amd/include/asic_reg/mmhub/mmhub_3_0_1_offset.h`
//!   — Phoenix MMHUB v3.0.1 register offsets. This, not `mmhub_3_0_0_offset.h`:
//!   the two agree on every offset below but not on the base index, and 3.0.1
//!   is what `mmhub_v3_0_1.c` includes.
//! - Linux `drivers/gpu/drm/amd/include/asic_reg/mmhub/mmhub_2_3_0_offset.h`
//!   — Renoir MMHUB v2.3 register offsets.
//!
//! GPL-2.0-or-later (matches NARF post 2026-05-20 relicense).

extern crate alloc;

use crate::amdgpu::Family;
use crate::amdgpu_vmid::VmHub;

// ── Per-family per-hub register offsets ────────────────────────────
//
// All offsets are u32 dword addresses, multiplied by 4 on MMIO write
// since the BAR5 register window is byte-addressed.

/// One hub's relevant register layout. Offsets are dword (4-byte)
/// indices — the MMIO trait below shifts left by 2 on write.
#[derive(Copy, Clone, Debug)]
pub struct VmHubRegs {
    /// Base of `*VM_CONTEXT0_PAGE_TABLE_BASE_ADDR_LO32` (per-VMID
    /// the offset is `base + vmid * ctx_addr_distance`).
    pub ctx0_pt_base_lo: u32,
    /// `+1` for HI32 always (paired registers).
    pub ctx0_pt_base_hi: u32,
    /// `*VM_CONTEXT0_PAGE_TABLE_START_ADDR_LO32`.
    pub ctx0_pt_start_lo: u32,
    pub ctx0_pt_start_hi: u32,
    /// `*VM_CONTEXT0_PAGE_TABLE_END_ADDR_LO32`.
    pub ctx0_pt_end_lo: u32,
    pub ctx0_pt_end_hi: u32,
    /// Distance between successive VMIDs' PT_BASE / START / END
    /// register sets — per `gfxhub_v3_0.c` line 487:
    /// `regGCVM_CONTEXT1_PAGE_TABLE_BASE_ADDR_LO32 -
    /// regGCVM_CONTEXT0_PAGE_TABLE_BASE_ADDR_LO32`.
    pub ctx_addr_distance: u32,
    /// `*VM_CONTEXT0_CNTL` — context-enable register.
    pub ctx0_cntl: u32,
    /// Distance between successive CONTEXT_CNTL registers
    /// (`regGCVM_CONTEXT1_CNTL - regGCVM_CONTEXT0_CNTL`).
    pub ctx_distance: u32,
    /// `*VM_INVALIDATE_ENG0_REQ` — start of the per-engine
    /// invalidate request register block.
    pub inv_eng0_req: u32,
    /// `*VM_INVALIDATE_ENG0_ACK` — paired ack register.
    pub inv_eng0_ack: u32,
    /// `*VM_INVALIDATE_ENG0_SEM` — the engine's semaphore.
    pub inv_eng0_sem: u32,
    /// `hub->eng_distance`: `*VM_INVALIDATE_ENG1_REQ - *VM_INVALIDATE_ENG0_REQ`,
    /// the stride between one engine's SEM/REQ/ACK and the next's.
    pub eng_distance: u32,
    /// `gmc_v*_0_use_invalidate_semaphore`: MMHUB invalidations hold the
    /// engine's semaphore so a power-gating cycle cannot lose the ACK.
    pub semaphore: bool,
    /// How far `*VM_CONTEXT*_CNTL`'s fields from `PAGE_TABLE_BLOCK_SIZE` up
    /// sit above GFX10/11's: 1 on GC 12 and MMHUB 4.1, whose block size is
    /// at 7:4 (bit 3 reserved), so retry and every fault enable move up too.
    pub cntl_shift: u32,
}

// ── GFX11 GFXHUB (Phoenix) ─────────────────────────────────────────
//
// regGCVM_CONTEXT0_PAGE_TABLE_BASE_ADDR_LO32                = 0x16f3
// regGCVM_CONTEXT0_PAGE_TABLE_BASE_ADDR_HI32                = 0x16f4
// regGCVM_CONTEXT1_PAGE_TABLE_BASE_ADDR_LO32                = 0x16f5  → distance = 2
// regGCVM_CONTEXT0_PAGE_TABLE_START_ADDR_LO32               = 0x1713
// regGCVM_CONTEXT0_PAGE_TABLE_END_ADDR_LO32                 = 0x1733
// regGCVM_CONTEXT0_CNTL                                     = 0x1688
// regGCVM_CONTEXT1_CNTL                                     = 0x1689  → distance = 1
// regGCVM_INVALIDATE_ENG0_REQ                               = 0x16ab
// regGCVM_INVALIDATE_ENG0_ACK                               = 0x16bd
//
// LINUX-GAP: the ACK offsets in this file were all derived from REQ by
// subtraction, with the note "computed as REQ-4". The ACK block is *above*
// the REQ block, and by different amounts per hub: GFXHUB v3.0, MMHUB v3.0
// and GFXHUB v2.3 all put it at REQ + 0x12, while MMHUB v2.3 puts it at
// REQ + 1. There are eighteen invalidation engines, so a block of REQs is
// followed by a block of ACKs — but only on the hubs that lay them out that
// way, and nothing about the register map lets the one be computed from the
// other. Every one of the four was wrong, so a TLB invalidate would have
// polled a register that never acknowledges and spun out its whole budget.

pub const GFXHUB_V3_0: VmHubRegs = VmHubRegs {
    ctx0_pt_base_lo: 0x16f3,
    ctx0_pt_base_hi: 0x16f4,
    ctx0_pt_start_lo: 0x1713,
    ctx0_pt_start_hi: 0x1714,
    ctx0_pt_end_lo: 0x1733,
    ctx0_pt_end_hi: 0x1734,
    ctx_addr_distance: 2,
    ctx0_cntl: 0x1688,
    ctx_distance: 1,
    inv_eng0_req: 0x16ab,
    inv_eng0_ack: 0x16bd,
    inv_eng0_sem: 0x1699,
    eng_distance: 1,
    semaphore: false,
    cntl_shift: 0,
};

// ── GFX11 GFXHUB v3.0.3 (Navi32, GC 11.0.3) ─────────────────────────
// gc_11_0_3_offset.h: the whole GCMC/GCVM block sits 0x10 above the
// 11.0.0 table (CONTEXT0_CNTL 0x1698 vs 0x1688, PT_BASE 0x1703 vs
// 0x16f3), while the invalidate block keeps the same +0x12 REQ→ACK
// layout (REQ 0x16bb, ACK 0x16cd, SEM 0x16a9). Navi33 (GC 11.0.2)
// uses the 11.0.0 table: `gmc_v11_0_set_gfxhub_funcs` selects the
// default `gfxhub_v3_0_funcs` for every GC version except 11.0.3.
pub const GFXHUB_V3_0_3: VmHubRegs = VmHubRegs {
    ctx0_pt_base_lo: 0x1703,
    ctx0_pt_base_hi: 0x1704,
    ctx0_pt_start_lo: 0x1723,
    ctx0_pt_start_hi: 0x1724,
    ctx0_pt_end_lo: 0x1743,
    ctx0_pt_end_hi: 0x1744,
    ctx_addr_distance: 2,
    ctx0_cntl: 0x1698,
    ctx_distance: 1,
    inv_eng0_req: 0x16bb,
    inv_eng0_ack: 0x16cd,
    inv_eng0_sem: 0x16a9,
    eng_distance: 1,
    semaphore: false,
    cntl_shift: 0,
};

// ── MMHUB v3.0 (Phoenix) ───────────────────────────────────────────
//
// regMMVM_CONTEXT0_PAGE_TABLE_BASE_ADDR_LO32 = 0x07ab
// regMMVM_CONTEXT1_PAGE_TABLE_BASE_ADDR_LO32 = 0x07ad  → distance = 2
// regMMVM_CONTEXT0_PAGE_TABLE_START_ADDR_LO32 = 0x07cb
// regMMVM_CONTEXT0_PAGE_TABLE_END_ADDR_LO32 = 0x07eb
// regMMVM_CONTEXT0_CNTL = 0x0740
// regMMVM_INVALIDATE_ENG0_REQ = 0x0763
// regMMVM_INVALIDATE_ENG0_ACK = 0x0775
//
// MMHUB is BASE_IDX 1 on this generation too, not just on v2.3 — per
// `mmhub_3_0_1_offset.h`, which is the header `mmhub_v3_0_1.c` includes for
// Phoenix. `mmhub_3_0_0_offset.h` repeats all of the offsets above but puts
// them on BASE_IDX 0, and `mmhub_3_0_2_offset.h` moves `regMMVM_CONTEXT0_CNTL`
// to 0x06c0, so neither window may be substituted for this one.

pub const MMHUB_V3_0: VmHubRegs = VmHubRegs {
    ctx0_pt_base_lo: 0x07ab,
    ctx0_pt_base_hi: 0x07ac,
    ctx0_pt_start_lo: 0x07cb,
    ctx0_pt_start_hi: 0x07cc,
    ctx0_pt_end_lo: 0x07eb,
    ctx0_pt_end_hi: 0x07ec,
    ctx_addr_distance: 2,
    ctx0_cntl: 0x0740,
    ctx_distance: 1,
    inv_eng0_req: 0x0763,
    inv_eng0_ack: 0x0775,
    inv_eng0_sem: 0x0751,
    eng_distance: 1,
    semaphore: true,
    cntl_shift: 0,
};

// ── GFX11 GFXHUB v11.5.0 (Strix Point, GC 11.5.0) ───────────────────
// gc_11_5_0_offset.h: every register 0x4 above the 11.0.0 table
// (CONTEXT0_CNTL 0x168c vs 0x1688, PT_BASE 0x16f7 vs 0x16f3), with the
// same +0x12 REQ→ACK layout (ENG0 REQ 0x16af, ACK 0x16c1, SEM 0x169d;
// ENG17 REQ 0x16c0, ACK 0x16d2, SEM 0x16ae).
pub const GFXHUB_V11_5_0: VmHubRegs = VmHubRegs {
    ctx0_pt_base_lo: 0x16f7,
    ctx0_pt_base_hi: 0x16f8,
    ctx0_pt_start_lo: 0x1717,
    ctx0_pt_start_hi: 0x1718,
    ctx0_pt_end_lo: 0x1737,
    ctx0_pt_end_hi: 0x1738,
    ctx_addr_distance: 2,
    ctx0_cntl: 0x168c,
    ctx_distance: 1,
    inv_eng0_req: 0x16af,
    inv_eng0_ack: 0x16c1,
    inv_eng0_sem: 0x169d,
    eng_distance: 1,
    semaphore: false,
    cntl_shift: 0,
};

// ── MMHUB v3.0.2 ───────────────────────────────────────────────────
// mmhub_3_0_2_offset.h: the whole block 0x80 below the 3.0.0/3.0.1 table
// (CONTEXT0_CNTL 0x06c0 vs 0x0740, PT_BASE 0x072b vs 0x07ab), on BASE_IDX 0,
// with the same +0x12 REQ→ACK layout (ENG0 REQ 0x06e3, ACK 0x06f5,
// SEM 0x06d1; ENG17 REQ 0x06f4, ACK 0x0706, SEM 0x06e2).
pub const MMHUB_V3_0_2: VmHubRegs = VmHubRegs {
    ctx0_pt_base_lo: 0x072b,
    ctx0_pt_base_hi: 0x072c,
    ctx0_pt_start_lo: 0x074b,
    ctx0_pt_start_hi: 0x074c,
    ctx0_pt_end_lo: 0x076b,
    ctx0_pt_end_hi: 0x076c,
    ctx_addr_distance: 2,
    ctx0_cntl: 0x06c0,
    ctx_distance: 1,
    inv_eng0_req: 0x06e3,
    inv_eng0_ack: 0x06f5,
    inv_eng0_sem: 0x06d1,
    eng_distance: 1,
    semaphore: true,
    cntl_shift: 0,
};

// ── GFX10.3 GFXHUB (Renoir) ───────────────────────────────────────
//
// mmGCVM_CONTEXT0_PAGE_TABLE_BASE_ADDR_LO32 = 0x1667
// mmGCVM_CONTEXT1_PAGE_TABLE_BASE_ADDR_LO32 = 0x1669  → distance = 2
// mmGCVM_CONTEXT0_PAGE_TABLE_START_ADDR_LO32 = 0x1687
// mmGCVM_CONTEXT0_PAGE_TABLE_END_ADDR_LO32 = 0x16a7
// mmGCVM_CONTEXT0_CNTL = 0x15fc
// mmGCVM_INVALIDATE_ENG0_REQ = 0x161f
// mmGCVM_INVALIDATE_ENG0_ACK = 0x1631

pub const GFXHUB_V2_3: VmHubRegs = VmHubRegs {
    ctx0_pt_base_lo: 0x1667,
    ctx0_pt_base_hi: 0x1668,
    ctx0_pt_start_lo: 0x1687,
    ctx0_pt_start_hi: 0x1688,
    ctx0_pt_end_lo: 0x16a7,
    ctx0_pt_end_hi: 0x16a8,
    ctx_addr_distance: 2,
    ctx0_cntl: 0x15fc,
    ctx_distance: 1,
    inv_eng0_req: 0x161f,
    inv_eng0_ack: 0x1631,
    inv_eng0_sem: 0x160d,
    eng_distance: 1,
    semaphore: false,
    cntl_shift: 0,
};

// ── MMHUB v2.3 (Renoir) ───────────────────────────────────────────
//
// mmMMVM_CONTEXT0_PAGE_TABLE_BASE_ADDR_LO32 = 0x0940
// mmMMVM_CONTEXT0_PAGE_TABLE_START_ADDR_LO32 = 0x0942
// mmMMVM_CONTEXT0_PAGE_TABLE_END_ADDR_LO32 = 0x0944
// mmMMVM_CONTEXT1_PAGE_TABLE_BASE_ADDR_LO32 = 0x0948  → distance = 8
// mmMMVM_CONTEXT0_CNTL = 0x0740
// mmMMVM_INVALIDATE_ENG0_REQ = 0x0a01
// mmMMVM_INVALIDATE_ENG0_ACK = 0x0a02
//
// LINUX-GAP: `ctx_addr_distance` was 2 here. This hub **interleaves** its
// per-context address registers — base, start, end for CONTEXT0 at
// 0x0940..0x0945, then CONTEXT1's at 0x0948 — where the other three group all
// sixteen bases together, then all starts, then all ends, two dwords apart. A
// distance of 2 therefore wrote VMID 1's page-table base into VMID 0's
// START_ADDR register, and so on up the hub: one context's root address
// becoming another context's address range.
//
// Note: MMHUB v2.3 has BASE_IDX = 1 (different segment) — the
// per-BAR-offset register window expects an additional segment
// base which the driver glue applies via `apply_base_idx_segment`
// before issuing the MMIO write. For the offset table we keep
// raw dword indices; the glue layer handles segment translation.

pub const MMHUB_V2_3: VmHubRegs = VmHubRegs {
    ctx0_pt_base_lo: 0x0940,
    ctx0_pt_base_hi: 0x0941,
    ctx0_pt_start_lo: 0x0942,
    ctx0_pt_start_hi: 0x0943,
    ctx0_pt_end_lo: 0x0944,
    ctx0_pt_end_hi: 0x0945,
    ctx_addr_distance: 8,
    ctx0_cntl: 0x0740,
    ctx_distance: 1,
    inv_eng0_req: 0x0a01,
    inv_eng0_ack: 0x0a02,
    inv_eng0_sem: 0x0a00,
    eng_distance: 8,
    semaphore: true,
    cntl_shift: 0,
};

// ── GC 12.0 GFXHUB and MMHUB 4.1 (Navi4x) ──────────────────────────
//
// gc_12_0_0_offset.h / mmhub_4_1_0_offset.h (BASE_IDX 0), as
// gfxhub_v12_0.c and mmhub_v4_1_0.c program them:
// regGCVM_CONTEXT0_PAGE_TABLE_BASE_ADDR_LO32  = 0x168f  (CONTEXT1 0x1691)
// regGCVM_CONTEXT0_PAGE_TABLE_START_ADDR_LO32 = 0x16af
// regGCVM_CONTEXT0_PAGE_TABLE_END_ADDR_LO32   = 0x16cf
// regGCVM_CONTEXT0_CNTL                       = 0x1624  (CONTEXT1 0x1625)
// regGCVM_INVALIDATE_ENG0_SEM/REQ/ACK         = 0x1635 / 0x1647 / 0x1659
// regMMVM_CONTEXT0_PAGE_TABLE_BASE_ADDR_LO32  = 0x05cf  (CONTEXT1 0x05d1)
// regMMVM_CONTEXT0_PAGE_TABLE_START_ADDR_LO32 = 0x05ef
// regMMVM_CONTEXT0_PAGE_TABLE_END_ADDR_LO32   = 0x060f
// regMMVM_CONTEXT0_CNTL                       = 0x0564  (CONTEXT1 0x0565)
// regMMVM_INVALIDATE_ENG0_SEM/REQ/ACK         = 0x0575 / 0x0587 / 0x0599

pub const GFXHUB_V12_0: VmHubRegs = VmHubRegs {
    ctx0_pt_base_lo: 0x168f,
    ctx0_pt_base_hi: 0x1690,
    ctx0_pt_start_lo: 0x16af,
    ctx0_pt_start_hi: 0x16b0,
    ctx0_pt_end_lo: 0x16cf,
    ctx0_pt_end_hi: 0x16d0,
    ctx_addr_distance: 2,
    ctx0_cntl: 0x1624,
    ctx_distance: 1,
    inv_eng0_req: 0x1647,
    inv_eng0_ack: 0x1659,
    inv_eng0_sem: 0x1635,
    eng_distance: 1,
    semaphore: false,
    cntl_shift: 1,
};

pub const MMHUB_V4_1: VmHubRegs = VmHubRegs {
    ctx0_pt_base_lo: 0x05cf,
    ctx0_pt_base_hi: 0x05d0,
    ctx0_pt_start_lo: 0x05ef,
    ctx0_pt_start_hi: 0x05f0,
    ctx0_pt_end_lo: 0x060f,
    ctx0_pt_end_hi: 0x0610,
    ctx_addr_distance: 2,
    ctx0_cntl: 0x0564,
    ctx_distance: 1,
    inv_eng0_req: 0x0587,
    inv_eng0_ack: 0x0599,
    inv_eng0_sem: 0x0575,
    eng_distance: 1,
    semaphore: true,
    cntl_shift: 1,
};

/// Look up the per-hub register layout for `family` + `hub`.
/// Returns `None` for families whose offsets we haven't yet
/// transcribed (Vega, Navi1, Navi2 — bring-up targets are Renoir
/// and Phoenix per the project's hardware roster).
pub fn regs_for(family: Family, hub: VmHub) -> Option<VmHubRegs> {
    match (family, hub) {
        (Family::Phoenix, VmHub::Gfx) => Some(GFXHUB_V3_0),
        (Family::Phoenix, VmHub::Mm) => Some(MMHUB_V3_0),
        (Family::Renoir, VmHub::Gfx) => Some(GFXHUB_V2_3),
        (Family::Renoir, VmHub::Mm) => Some(MMHUB_V2_3),
        (Family::Navi4, VmHub::Gfx) => Some(GFXHUB_V12_0),
        (Family::Navi4, VmHub::Mm) => Some(MMHUB_V4_1),
        _ => None,
    }
}

// ── Mmio trait ─────────────────────────────────────────────────────

/// Caller's view of MMIO read/write. Same pattern as the PSP
/// mailbox in `amdgpu_psp.rs::PspMmio` — keeps the protocol
/// testable against a mock without real silicon.
///
/// Offsets are passed in *byte* address space (the trait
/// implementation already multiplied the dword index by 4).
pub trait VmHubMmio {
    fn read(&mut self, byte_off: u32) -> u32;
    fn write(&mut self, byte_off: u32, value: u32);
}

// ── Page-table register programming ────────────────────────────────

/// Bind a VMID's page-table root in one hub. Programs:
///   * `PAGE_TABLE_BASE_ADDR_LO/HI32` at `base[vmid]`.
///
/// Adapted from `gfxhub_v3_0.c::gfxhub_v3_0_setup_vm_pt_regs`
/// (Linux line 119). `regs.ctx_addr_distance * vmid` is the
/// per-VMID stride in dword address space.
pub fn write_vmid_pt_base<M: VmHubMmio>(
    mmio: &mut M,
    regs: &VmHubRegs,
    vmid: u8,
    pt_root_phys: u64,
) {
    let stride = regs.ctx_addr_distance * (vmid as u32);
    let lo_dword = regs.ctx0_pt_base_lo + stride;
    let hi_dword = regs.ctx0_pt_base_hi + stride;
    mmio.write(lo_dword << 2, pt_root_phys as u32);
    mmio.write(hi_dword << 2, (pt_root_phys >> 32) as u32);
}

/// Set the VM aperture range (in 4 KiB pages) for VMID 0.
/// VMID 0 = kernel / GART; user VMIDs get a different
/// (typically larger) range and are configured by the OS layer.
///
/// Adapted from `gfxhub_v3_0.c::gfxhub_v3_0_init_gart_aperture_regs`
/// (Linux line 133-148). `start` + `end` are 4 KiB page numbers
/// (PFN).
pub fn write_vmid0_aperture<M: VmHubMmio>(
    mmio: &mut M,
    regs: &VmHubRegs,
    start_pfn: u64,
    end_pfn: u64,
) {
    mmio.write(regs.ctx0_pt_start_lo << 2, start_pfn as u32);
    mmio.write(regs.ctx0_pt_start_hi << 2, (start_pfn >> 32) as u32);
    mmio.write(regs.ctx0_pt_end_lo << 2, end_pfn as u32);
    mmio.write(regs.ctx0_pt_end_hi << 2, (end_pfn >> 32) as u32);
}

/// Per-VMID `PAGE_TABLE_START_ADDR` / `_END_ADDR`, as
/// `gfxhub_v3_0_setup_vmid_config` writes them: start 0, end `max_pfn - 1`.
///
/// `write_vmid0_aperture` writes only context 0's pair. Every user VMID needs
/// its own, or the hardware bounds the address space it walks for that context
/// by whatever the registers happened to hold — zero, on a cold boot, which
/// makes every address out of range.
pub fn write_vmid_aperture<M: VmHubMmio>(
    mmio: &mut M,
    regs: &VmHubRegs,
    vmid: u8,
    start_pfn: u64,
    end_pfn: u64,
) {
    let stride = regs.ctx_addr_distance * (vmid as u32);
    mmio.write((regs.ctx0_pt_start_lo + stride) << 2, start_pfn as u32);
    mmio.write(
        (regs.ctx0_pt_start_hi + stride) << 2,
        (start_pfn >> 32) as u32,
    );
    mmio.write((regs.ctx0_pt_end_lo + stride) << 2, end_pfn as u32);
    mmio.write((regs.ctx0_pt_end_hi + stride) << 2, (end_pfn >> 32) as u32);
}

// ── Context-enable bits (per Linux mmhub_v3_0.c line 285-290) ──────

// Field positions are from `gc_11_0_0_sh_mask.h` /
// `mmhub_3_0_0_sh_mask.h`, which agree on this register:
//
// | bits  | field                                      |
// |-------|--------------------------------------------|
// | 0     | ENABLE_CONTEXT                             |
// | 2:1   | PAGE_TABLE_DEPTH                           |
// | 6:3   | PAGE_TABLE_BLOCK_SIZE                      |
// | 7     | RETRY_PERMISSION_OR_INVALID_PAGE_FAULT     |
// | 10    | RANGE_PROTECTION_FAULT_ENABLE_DEFAULT      |
// | 12    | DUMMY_PAGE_PROTECTION_FAULT_ENABLE_DEFAULT |
// | 14    | PDE0_PROTECTION_FAULT_ENABLE_DEFAULT       |
// | 16    | VALID_PROTECTION_FAULT_ENABLE_DEFAULT      |
// | 18    | READ_PROTECTION_FAULT_ENABLE_DEFAULT       |
// | 20    | WRITE_PROTECTION_FAULT_ENABLE_DEFAULT      |
// | 22    | EXECUTE_PROTECTION_FAULT_ENABLE_DEFAULT    |

/// `ENABLE_CONTEXT` (bit 0).
pub const CTX_CNTL_ENABLE_CONTEXT: u32 = 1 << 0;
/// `PAGE_TABLE_DEPTH`, 2 bits at bit 1.
pub const CTX_CNTL_PT_DEPTH_SHIFT: u32 = 1;
pub const CTX_CNTL_PT_DEPTH_MASK: u32 = 0x3;
/// `PAGE_TABLE_BLOCK_SIZE`, 4 bits at bit 3.
pub const CTX_CNTL_PT_BLOCK_SIZE_SHIFT: u32 = 3;
pub const CTX_CNTL_PT_BLOCK_SIZE_MASK: u32 = 0xF;
/// `RETRY_PERMISSION_OR_INVALID_PAGE_FAULT`, bit **7**.
///
/// This was declared at bit 3 — which is `PAGE_TABLE_BLOCK_SIZE`'s low bit —
/// so asking for retry instead told the hardware the leaf page table was twice
/// its real size. The old test only asserted `ENABLE_CONTEXT`, so it never
/// exercised the retry argument and the collision survived.
pub const CTX_CNTL_RETRY_FAULT_SHIFT: u32 = 7;

/// The seven `*_PROTECTION_FAULT_ENABLE_DEFAULT` bits
/// `gfxhub_v3_0_setup_vmid_config` sets, every one of them.
///
/// Without these the MMU does not report a fault it detects, so an access
/// outside a mapping, through an invalid PDE0, or against the permissions in a
/// PTE lands somewhere instead of raising. They are what makes the page tables
/// an enforcement rather than a suggestion.
pub const CTX_CNTL_FAULT_ENABLE_DEFAULTS: u32 = (1 << 10)  // RANGE
    | (1 << 12) // DUMMY_PAGE
    | (1 << 14) // PDE0
    | (1 << 16) // VALID
    | (1 << 18) // READ
    | (1 << 20) // WRITE
    | (1 << 22); // EXECUTE

/// Enable a VMID context, as `gfxhub_v3_0_setup_vmid_config` does.
///
/// `depth` is `vm_manager.num_level` — 3 on GMC 11, the number of directory
/// levels ABOVE the leaf, not the total. `block_size` is
/// `vm_manager.block_size`; the field holds `block_size - 9`, which is 0 for
/// GMC 11, so a driver that omitted the field would be accidentally right here
/// and wrong on any part that sized its leaf tables differently.
///
/// `fault_on_invalid` false sets RETRY, which makes the GPU retry a faulting
/// access rather than raise a VM_FAULT interrupt — what a compute client wants
/// so a prefetch past the end of a buffer is not fatal.
pub fn write_vmid_cntl<M: VmHubMmio>(
    mmio: &mut M,
    regs: &VmHubRegs,
    vmid: u8,
    depth: u8,
    block_size: u8,
    fault_on_invalid: bool,
) {
    let dword = regs.ctx0_cntl + regs.ctx_distance * (vmid as u32);
    mmio.write(
        dword << 2,
        vmid_cntl_value(regs, depth, block_size, fault_on_invalid),
    );
}

/// The CONTEXT_CNTL word [`write_vmid_cntl`] writes, for readback checks.
pub fn vmid_cntl_value(regs: &VmHubRegs, depth: u8, block_size: u8, fault_on_invalid: bool) -> u32 {
    let mut val = CTX_CNTL_ENABLE_CONTEXT;
    val |= ((depth as u32) & CTX_CNTL_PT_DEPTH_MASK) << CTX_CNTL_PT_DEPTH_SHIFT;
    // `block_size - 9`, saturating: a block size below 9 is not a layout this
    // register can describe, and wrapping would set every bit of the field.
    let encoded = u32::from(block_size.saturating_sub(9));
    // Everything from the block size up sits `cntl_shift` higher on GC 12.
    let up = regs.cntl_shift;
    val |= (encoded & CTX_CNTL_PT_BLOCK_SIZE_MASK) << (CTX_CNTL_PT_BLOCK_SIZE_SHIFT + up);
    if !fault_on_invalid {
        val |= 1 << (CTX_CNTL_RETRY_FAULT_SHIFT + up);
    }
    val | CTX_CNTL_FAULT_ENABLE_DEFAULTS << up
}

/// The invalidation engine the kernel driver owns: `gmc_v*_0_flush_vm_hub`'s
/// `const unsigned int eng = 17` ("Use register 17 for GART"). Linux hands
/// engines 0..16 out to rings (`amdgpu_gmc_allocate_vm_inv_eng`), so a CPU
/// invalidate on engine 0 would race whatever ring holds it.
pub const KERNEL_INVALIDATE_ENGINE: u32 = 17;

/// `gfxhub_v3_0_get_invalidate_req` (the same fields on every GFX10..12 hub,
/// `GCVM_INVALIDATE_ENG0_REQ` in `gc_1*_sh_mask.h`):
///
/// | bits  | field                              | value      |
/// |-------|------------------------------------|------------|
/// | 15:0  | PER_VMID_INVALIDATE_REQ            | 1 << vmid  |
/// | 18:16 | FLUSH_TYPE                         | flush_type |
/// | 19    | INVALIDATE_L2_PTES                 | 1          |
/// | 20    | INVALIDATE_L2_PDE0                 | 1          |
/// | 21    | INVALIDATE_L2_PDE1                 | 1          |
/// | 22    | INVALIDATE_L2_PDE2                 | 1          |
/// | 23    | INVALIDATE_L1_PTES                 | 1          |
/// | 24    | CLEAR_PROTECTION_FAULT_STATUS_ADDR | 0          |
pub fn invalidate_req(vmid: u8, flush_type: u8) -> u32 {
    (1u32 << vmid) | (u32::from(flush_type) & 7) << 16 | 0x1f << 19
}

/// `gmc_v*_0_flush_vm_hub` for `vmid` on one hub, through the kernel's
/// engine: on a hub that uses it, acquire the engine's semaphore (a read
/// of 1); write the request; poll the ACK for the VMID's bit; release the
/// semaphore (write 0). Linux releases it even when the ACK never comes,
/// and so does this, before reporting the timeout.
///
/// LINUX-GAP: once KIQ or MES runs, Linux issues this through the firmware
/// (`amdgpu_gmc_fw_reg_write_reg_wait`), which GFXOFF needs on bare metal.
/// This is the register path Linux uses before then.
pub fn write_invalidate_tlb<M: VmHubMmio>(
    mmio: &mut M,
    regs: &VmHubRegs,
    vmid: u8,
    flush_type: u8,
) -> Result<(), TlbInvalidateError> {
    if vmid >= 16 {
        return Err(TlbInvalidateError::BadVmid);
    }
    let eng = regs.eng_distance * KERNEL_INVALIDATE_ENGINE;
    let sem = (regs.inv_eng0_sem + eng) << 2;
    if regs.semaphore {
        let mut i = 0u32;
        while mmio.read(sem) & 1 == 0 {
            i += 1;
            if i >= TLB_POLL_BUDGET {
                return Err(TlbInvalidateError::Semaphore);
            }
        }
    }
    mmio.write(
        (regs.inv_eng0_req + eng) << 2,
        invalidate_req(vmid, flush_type),
    );
    let vmid_bit = 1u32 << vmid;
    let mut i = 0u32;
    let acked = loop {
        if mmio.read((regs.inv_eng0_ack + eng) << 2) & vmid_bit != 0 {
            break true;
        }
        i += 1;
        if i >= TLB_POLL_BUDGET {
            break false;
        }
    };
    if regs.semaphore {
        mmio.write(sem, 0);
    }
    if !acked {
        return Err(TlbInvalidateError::Timeout);
    }
    Ok(())
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum TlbInvalidateError {
    BadVmid,
    /// The engine's semaphore was never granted; nothing was requested.
    Semaphore,
    Timeout,
}

/// Poll cap — generous to allow stalls on real hardware (TLB
/// invalidate is fast at idle but can stall while engines drain).
pub const TLB_POLL_BUDGET: u32 = 1_000_000;

// ── Cross-hub broadcast ────────────────────────────────────────────

/// Issue a TLB invalidate for `vmid` across **all** hubs the family
/// has. On Renoir + Phoenix that's GFXHUB + MMHUB. Per
/// `gmc_v11_0.c::gmc_v11_0_flush_gpu_tlb`, the driver has to walk
/// every hub on a PT-change so the GPU doesn't accidentally serve
/// a stale mapping from another engine.
///
/// `mmio_gfx` and `mmio_mm` are the per-hub mmio impls; they're
/// distinct because the per-hub BAR offsets resolve to different
/// dword-shifted byte addresses inside the BAR5 window.
pub fn broadcast_invalidate_tlb<MG: VmHubMmio, MM: VmHubMmio>(
    mmio_gfx: &mut MG,
    regs_gfx: &VmHubRegs,
    mmio_mm: &mut MM,
    regs_mm: &VmHubRegs,
    vmid: u8,
    flush_type: u8,
) -> Result<(), TlbInvalidateError> {
    write_invalidate_tlb(mmio_gfx, regs_gfx, vmid, flush_type)?;
    write_invalidate_tlb(mmio_mm, regs_mm, vmid, flush_type)?;
    Ok(())
}

/// Issue a TLB invalidate on every engine of every hub. Used after
/// changing a VMID's page-table root — all in-flight translations
/// for that VMID need to drop.
///
/// Both hubs go through the kernel's engine 17
/// ([`KERNEL_INVALIDATE_ENGINE`]), as `gmc_v*_0_flush_gpu_tlb` does.
pub fn invalidate_vmid_full<MG: VmHubMmio, MM: VmHubMmio>(
    mmio_gfx: &mut MG,
    regs_gfx: &VmHubRegs,
    mmio_mm: &mut MM,
    regs_mm: &VmHubRegs,
    vmid: u8,
) -> Result<(), TlbInvalidateError> {
    // flush_type 0 = range invalidate (clears the VMID's PT entries
    // from the TLB). flush_type 2 = ALL2 — heavier-weight, used for
    // full bring-up. Linux's gmc_v11_0_flush_gpu_tlb defaults to
    // type 0 for runtime invalidates.
    broadcast_invalidate_tlb(mmio_gfx, regs_gfx, mmio_mm, regs_mm, vmid, 0)
}

// ── Test support ───────────────────────────────────────────────────

pub mod test_support {
    use super::*;
    use alloc::collections::VecDeque;
    use alloc::vec::Vec;

    /// Mock MMIO. Tracks all writes + stages reads-per-offset.
    #[derive(Debug, Default)]
    pub struct MockVmHubMmio {
        pub writes: Vec<(u32, u32)>,
        pub reads: VecDeque<(u32, u32)>,
        /// `Some` => after `n` polls, ack bit appears (for TLB tests).
        pub auto_ack_after: Option<(u32, u32)>,
        pub poll_count: u32,
    }

    impl MockVmHubMmio {
        pub fn new() -> Self {
            Self::default()
        }
    }

    impl VmHubMmio for MockVmHubMmio {
        fn read(&mut self, byte_off: u32) -> u32 {
            if let Some(staged) = self.reads.pop_front() {
                if staged.0 == byte_off {
                    return staged.1;
                }
                // Mismatched stage; put it back + fall through.
                self.reads.push_front(staged);
            }
            if let Some((ack_off, ack_val)) = self.auto_ack_after {
                if byte_off == ack_off {
                    self.poll_count += 1;
                    if self.poll_count > 2 {
                        return ack_val;
                    }
                }
            }
            0
        }
        fn write(&mut self, byte_off: u32, value: u32) {
            self.writes.push((byte_off, value));
        }
    }
}

// ── Smoke tests ────────────────────────────────────────────────────

#[cfg(target_arch = "x86_64")]
mod smoke_tests {
    use super::test_support::MockVmHubMmio;
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    fn smoke_phoenix_gfxhub_offsets_stride() -> TestResult {
        // ctx_addr_distance = 2 means VMID 1's base reg = 0x16f3 + 2 = 0x16f5.
        // That matches regGCVM_CONTEXT1_PAGE_TABLE_BASE_ADDR_LO32 verbatim.
        let r = GFXHUB_V3_0;
        if r.ctx0_pt_base_lo + r.ctx_addr_distance != 0x16f5 {
            return TestResult::Fail("VMID1 base lo stride mismatch");
        }
        if r.ctx0_cntl + r.ctx_distance != 0x1689 {
            return TestResult::Fail("VMID1 cntl stride mismatch");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/gpu", smoke_phoenix_gfxhub_offsets_stride);

    /// Dword ids spelled out from the `asic_reg` headers for all four hubs.
    fn smoke_vmhub_offsets_against_headers() -> TestResult {
        // The invalidation ACK is **above** the REQ, by 0x12 on three hubs and
        // by 1 on the fourth. None of this is derivable from REQ, which is
        // what the old "computed as REQ-4" note tried to do — and all four
        // values it produced were wrong, so a TLB invalidate polled a register
        // that never acknowledges.
        for (name, req, ack) in [
            (
                "GFXHUB v3.0",
                GFXHUB_V3_0.inv_eng0_req,
                GFXHUB_V3_0.inv_eng0_ack,
            ),
            (
                "MMHUB v3.0",
                MMHUB_V3_0.inv_eng0_req,
                MMHUB_V3_0.inv_eng0_ack,
            ),
            (
                "GFXHUB v2.3",
                GFXHUB_V2_3.inv_eng0_req,
                GFXHUB_V2_3.inv_eng0_ack,
            ),
            (
                "MMHUB v2.3",
                MMHUB_V2_3.inv_eng0_req,
                MMHUB_V2_3.inv_eng0_ack,
            ),
        ] {
            let _ = name;
            if ack <= req {
                return TestResult::Fail("the ACK block sits above the REQ block");
            }
        }
        if GFXHUB_V3_0.inv_eng0_req != 0x16ab || GFXHUB_V3_0.inv_eng0_ack != 0x16bd {
            return TestResult::Fail("regGCVM_INVALIDATE_ENG0_REQ/ACK are 0x16ab/0x16bd");
        }
        if MMHUB_V3_0.inv_eng0_req != 0x0763 || MMHUB_V3_0.inv_eng0_ack != 0x0775 {
            return TestResult::Fail("regMMVM_INVALIDATE_ENG0_REQ/ACK are 0x0763/0x0775");
        }
        if GFXHUB_V2_3.inv_eng0_req != 0x161f || GFXHUB_V2_3.inv_eng0_ack != 0x1631 {
            return TestResult::Fail("mmGCVM_INVALIDATE_ENG0_REQ/ACK are 0x161f/0x1631");
        }
        // The one hub where the gap is 1, not 0x12.
        if MMHUB_V2_3.inv_eng0_req != 0x0a01 || MMHUB_V2_3.inv_eng0_ack != 0x0a02 {
            return TestResult::Fail("mmMMVM_INVALIDATE_ENG0_REQ/ACK are 0x0a01/0x0a02");
        }

        // Three hubs group all sixteen contexts' bases together, two dwords
        // apart. MMHUB v2.3 interleaves base/start/end per context instead,
        // so its stride is eight.
        if GFXHUB_V3_0.ctx0_pt_base_lo + GFXHUB_V3_0.ctx_addr_distance != 0x16f5 {
            return TestResult::Fail("regGCVM_CONTEXT1_PAGE_TABLE_BASE_ADDR_LO32 is 0x16f5");
        }
        if MMHUB_V3_0.ctx0_pt_base_lo + MMHUB_V3_0.ctx_addr_distance != 0x07ad {
            return TestResult::Fail("regMMVM_CONTEXT1_PAGE_TABLE_BASE_ADDR_LO32 is 0x07ad");
        }
        if GFXHUB_V2_3.ctx0_pt_base_lo + GFXHUB_V2_3.ctx_addr_distance != 0x1669 {
            return TestResult::Fail("mmGCVM_CONTEXT1_PAGE_TABLE_BASE_ADDR_LO32 is 0x1669");
        }
        if MMHUB_V2_3.ctx_addr_distance != 8
            || MMHUB_V2_3.ctx0_pt_base_lo + MMHUB_V2_3.ctx_addr_distance != 0x0948
        {
            return TestResult::Fail("mmMMVM_CONTEXT1_PAGE_TABLE_BASE_ADDR_LO32 is 0x0948");
        }
        // With a stride of 2, VMID 1's base would land on VMID 0's START.
        if MMHUB_V2_3.ctx0_pt_base_lo + 2 != MMHUB_V2_3.ctx0_pt_start_lo {
            return TestResult::Fail("MMHUB v2.3's start follows its base by two");
        }

        // Each engine's semaphore block sits 0x12 below its REQ block; the
        // engines are one register apart but on MMHUB v2.3, eight.
        if GFXHUB_V3_0.inv_eng0_sem != 0x1699
            || MMHUB_V3_0.inv_eng0_sem != 0x0751
            || GFXHUB_V2_3.inv_eng0_sem != 0x160d
            || MMHUB_V2_3.inv_eng0_sem != 0x0a00
            || [GFXHUB_V3_0, MMHUB_V3_0, GFXHUB_V2_3]
                .iter()
                .any(|r| r.eng_distance != 1)
            || MMHUB_V2_3.eng_distance != 8
            || GFXHUB_V3_0.semaphore
            || GFXHUB_V2_3.semaphore
            || !MMHUB_V3_0.semaphore
            || !MMHUB_V2_3.semaphore
        {
            return TestResult::Fail("invalidation semaphores and engine strides");
        }

        // The CNTL block is one dword per context on every hub.
        if GFXHUB_V3_0.ctx0_cntl + GFXHUB_V3_0.ctx_distance != 0x1689
            || MMHUB_V3_0.ctx0_cntl + MMHUB_V3_0.ctx_distance != 0x0741
            || GFXHUB_V2_3.ctx0_cntl + GFXHUB_V2_3.ctx_distance != 0x15fd
            || MMHUB_V2_3.ctx0_cntl + MMHUB_V2_3.ctx_distance != 0x0741
        {
            return TestResult::Fail("CONTEXT1_CNTL");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/gpu", smoke_vmhub_offsets_against_headers);

    fn smoke_regs_for_family_hub_mapping() -> TestResult {
        if regs_for(Family::Phoenix, VmHub::Gfx).is_none() {
            return TestResult::Fail("Phoenix Gfx missing");
        }
        if regs_for(Family::Phoenix, VmHub::Mm).is_none() {
            return TestResult::Fail("Phoenix Mm missing");
        }
        if regs_for(Family::Renoir, VmHub::Gfx).is_none() {
            return TestResult::Fail("Renoir Gfx missing");
        }
        if regs_for(Family::Renoir, VmHub::Mm).is_none() {
            return TestResult::Fail("Renoir Mm missing");
        }
        if regs_for(Family::Vega, VmHub::Gfx).is_some() {
            return TestResult::Fail("Vega should be unmapped");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/gpu", smoke_regs_for_family_hub_mapping);

    fn smoke_write_vmid_pt_base_writes_lo_hi_pair() -> TestResult {
        let mut m = MockVmHubMmio::new();
        // VMID 3, pt root = 0xCAFE_BABE_DEAD_0000.
        write_vmid_pt_base(&mut m, &GFXHUB_V3_0, 3, 0xCAFE_BABE_DEAD_0000);
        if m.writes.len() != 2 {
            return TestResult::Fail("expected 2 writes for base addr");
        }
        // VMID 3 stride = 3 * 2 = 6.
        // base lo offset = (0x16f3 + 6) << 2.
        let want_lo = (0x16f3u32 + 6) << 2;
        if m.writes[0].0 != want_lo {
            return TestResult::Fail("lo offset wrong");
        }
        if m.writes[0].1 != 0xDEAD_0000 {
            return TestResult::Fail("lo value wrong");
        }
        // hi offset = (0x16f4 + 6) << 2.
        let want_hi = (0x16f4u32 + 6) << 2;
        if m.writes[1].0 != want_hi {
            return TestResult::Fail("hi offset wrong");
        }
        if m.writes[1].1 != 0xCAFE_BABE {
            return TestResult::Fail("hi value wrong");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/gpu", smoke_write_vmid_pt_base_writes_lo_hi_pair);

    fn smoke_write_vmid0_aperture_writes_4_dwords() -> TestResult {
        let mut m = MockVmHubMmio::new();
        write_vmid0_aperture(&mut m, &GFXHUB_V3_0, 0, 0x000F_FFFF);
        if m.writes.len() != 4 {
            return TestResult::Fail("expected 4 writes (start lo/hi end lo/hi)");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/gpu", smoke_write_vmid0_aperture_writes_4_dwords);

    /// Every field of the context-control register, at its own position.
    ///
    /// The previous version of this test asserted only `ENABLE_CONTEXT`, which
    /// is why `RETRY_PERMISSION_OR_INVALID_PAGE_FAULT` sat at bit 3 — inside
    /// `PAGE_TABLE_BLOCK_SIZE` — for as long as it did: nothing ever passed
    /// `fault_on_invalid = false`, so the collision was never written.
    fn smoke_write_vmid_cntl_enables_context() -> TestResult {
        // GMC 11: depth 3 (directory levels above the leaf), block size 9.
        let mut m = MockVmHubMmio::new();
        write_vmid_cntl(&mut m, &GFXHUB_V3_0, 0, 3, 9, true);
        if m.writes.len() != 1 {
            return TestResult::Fail("expected 1 write");
        }
        let (_, val) = m.writes[0];
        if val & CTX_CNTL_ENABLE_CONTEXT == 0 {
            return TestResult::Fail("enable bit not set");
        }
        if (val >> CTX_CNTL_PT_DEPTH_SHIFT) & CTX_CNTL_PT_DEPTH_MASK != 3 {
            return TestResult::Fail("page-table depth did not land in bits 2:1");
        }
        // `block_size - 9` == 0 for GMC 11.
        if (val >> CTX_CNTL_PT_BLOCK_SIZE_SHIFT) & CTX_CNTL_PT_BLOCK_SIZE_MASK != 0 {
            return TestResult::Fail("block size should encode as zero for GMC 11");
        }
        if val & (1 << CTX_CNTL_RETRY_FAULT_SHIFT) != 0 {
            return TestResult::Fail("fault_on_invalid should leave RETRY clear");
        }
        // All seven protection-fault reports must be on, or the MMU detects a
        // fault and says nothing.
        if val & CTX_CNTL_FAULT_ENABLE_DEFAULTS != CTX_CNTL_FAULT_ENABLE_DEFAULTS {
            return TestResult::Fail("a protection-fault enable bit is missing");
        }

        // RETRY goes to bit 7 and must NOT disturb the block-size field.
        let mut m = MockVmHubMmio::new();
        write_vmid_cntl(&mut m, &GFXHUB_V3_0, 0, 3, 9, false);
        let (_, val) = m.writes[0];
        if val & (1 << 7) == 0 {
            return TestResult::Fail("RETRY belongs at bit 7");
        }
        if (val >> CTX_CNTL_PT_BLOCK_SIZE_SHIFT) & CTX_CNTL_PT_BLOCK_SIZE_MASK != 0 {
            return TestResult::Fail("RETRY leaked into PAGE_TABLE_BLOCK_SIZE");
        }

        // A larger leaf table encodes as block_size - 9.
        let mut m = MockVmHubMmio::new();
        write_vmid_cntl(&mut m, &GFXHUB_V3_0, 0, 2, 12, true);
        let (_, val) = m.writes[0];
        if (val >> CTX_CNTL_PT_BLOCK_SIZE_SHIFT) & CTX_CNTL_PT_BLOCK_SIZE_MASK != 3 {
            return TestResult::Fail("block size 12 should encode as 3");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/gpu", smoke_write_vmid_cntl_enables_context);

    /// GC 12 / MMHUB 4.1 against `gc_12_0_0_offset.h` and
    /// `mmhub_4_1_0_offset.h`, and their CONTEXT_CNTL word as
    /// `gfxhub_v12_0_setup_vmid_config` builds it from the GC 12 field
    /// shifts: depth at 2:1, block size at 7:4, retry at 8, the seven fault
    /// defaults at 11, 13, 15, 17, 19, 21 and 23.
    fn smoke_navi4_hubs_and_gc12_context_cntl() -> TestResult {
        let g = GFXHUB_V12_0;
        let m = MMHUB_V4_1;
        if g.ctx0_pt_base_lo + g.ctx_addr_distance != 0x1691
            || g.ctx0_pt_start_lo + g.ctx_addr_distance != 0x16b1
            || g.ctx0_pt_end_lo + g.ctx_addr_distance != 0x16d1
            || g.ctx0_cntl + g.ctx_distance != 0x1625
            || (g.inv_eng0_sem, g.inv_eng0_req, g.inv_eng0_ack) != (0x1635, 0x1647, 0x1659)
            || m.ctx0_pt_base_lo + m.ctx_addr_distance != 0x05d1
            || m.ctx0_pt_start_lo + m.ctx_addr_distance != 0x05f1
            || m.ctx0_pt_end_lo + m.ctx_addr_distance != 0x0611
            || m.ctx0_cntl + m.ctx_distance != 0x0565
            || (m.inv_eng0_sem, m.inv_eng0_req, m.inv_eng0_ack) != (0x0575, 0x0587, 0x0599)
            || g.semaphore
            || !m.semaphore
            || (g.cntl_shift, m.cntl_shift) != (1, 1)
        {
            return TestResult::Fail("GC 12 / MMHUB 4.1 offsets");
        }
        if regs_for(Family::Navi4, VmHub::Gfx).map(|r| r.ctx0_cntl) != Some(0x1624)
            || regs_for(Family::Navi4, VmHub::Mm).map(|r| r.ctx0_cntl) != Some(0x0564)
        {
            return TestResult::Fail("Navi4 hub mapping");
        }
        let defaults = [11, 13, 15, 17, 19, 21, 23]
            .iter()
            .fold(0u32, |v, b| v | 1 << b);
        for (hub, regs) in [("gfx", g), ("mm", m)] {
            let _ = hub;
            let mut io = MockVmHubMmio::new();
            write_vmid_cntl(&mut io, &regs, 2, 3, 9, true);
            let mut retry = MockVmHubMmio::new();
            write_vmid_cntl(&mut retry, &regs, 2, 3, 10, false);
            if io.writes != [((regs.ctx0_cntl + 2) << 2, 1 | 3 << 1 | defaults)]
                || retry.writes
                    != [(
                        (regs.ctx0_cntl + 2) << 2,
                        1 | 3 << 1 | 1 << 4 | 1 << 8 | defaults,
                    )]
            {
                return TestResult::Fail("GC 12 CONTEXT_CNTL word");
            }
        }
        // GFX11's word is unchanged.
        let mut io = MockVmHubMmio::new();
        write_vmid_cntl(&mut io, &GFXHUB_V3_0, 2, 3, 9, true);
        if io.writes[0].1 != 1 | 3 << 1 | CTX_CNTL_FAULT_ENABLE_DEFAULTS {
            return TestResult::Fail("GFX11 CONTEXT_CNTL word moved");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/gpu", smoke_navi4_hubs_and_gc12_context_cntl);

    /// The kernel engine's REQ/ACK/SEM, as byte offsets.
    fn eng17(r: &VmHubRegs) -> (u32, u32, u32) {
        let e = r.eng_distance * KERNEL_INVALIDATE_ENGINE;
        (
            (r.inv_eng0_req + e) << 2,
            (r.inv_eng0_ack + e) << 2,
            (r.inv_eng0_sem + e) << 2,
        )
    }

    /// `gfxhub_v3_0_get_invalidate_req`: the VMID mask in 15:0, FLUSH_TYPE
    /// in 18:16, the four L2 and the L1 invalidates in 23:19, no fault
    /// status clear.
    fn smoke_invalidate_req_matches_linux_fields() -> TestResult {
        if invalidate_req(0, 0) != 0x00f8_0001
            || invalidate_req(5, 0) != 0x00f8_0020
            || invalidate_req(15, 2) != 0x00fa_8000
            || invalidate_req(3, 7) & 0x0007_0000 != 0x0007_0000
            || invalidate_req(3, 0) & 1 << 24 != 0
        {
            return TestResult::Fail("invalidate request word");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/gpu", smoke_invalidate_req_matches_linux_fields);

    /// A GFX hub invalidates on engine 17 with no semaphore: one request
    /// write, then ACK polls for the VMID's bit.
    fn smoke_invalidate_tlb_polls_ack() -> TestResult {
        let mut m = MockVmHubMmio::new();
        let (req, ack, _) = eng17(&GFXHUB_V3_0);
        m.auto_ack_after = Some((ack, 1 << 2));
        if write_invalidate_tlb(&mut m, &GFXHUB_V3_0, 2, 0).is_err() {
            return TestResult::Fail("tlb invalidate failed");
        }
        if m.writes != [(req, invalidate_req(2, 0))] || req != (0x16ab + 17) << 2 {
            return TestResult::Fail("one engine-17 request, no semaphore");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/gpu", smoke_invalidate_tlb_polls_ack);

    fn smoke_invalidate_tlb_bad_vmid_rejected() -> TestResult {
        let mut m = MockVmHubMmio::new();
        if write_invalidate_tlb(&mut m, &GFXHUB_V3_0, 17, 0) != Err(TlbInvalidateError::BadVmid)
            || !m.writes.is_empty()
        {
            return TestResult::Fail("VMID 17 should be rejected");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/gpu", smoke_invalidate_tlb_bad_vmid_rejected);

    /// An MMHUB invalidation holds engine 17's semaphore around the request
    /// (acquire by reading 1, release by writing 0), including on MMHUB
    /// v2.3, whose engines sit eight registers apart.
    fn smoke_mmhub_invalidate_holds_the_semaphore() -> TestResult {
        for r in [MMHUB_V3_0, MMHUB_V2_3] {
            let (req, ack, sem) = eng17(&r);
            let mut m = MockVmHubMmio::new();
            m.reads.push_back((sem, 0));
            m.reads.push_back((sem, 1));
            m.auto_ack_after = Some((ack, 1 << 4));
            if write_invalidate_tlb(&mut m, &r, 4, 0).is_err()
                || m.writes != [(req, invalidate_req(4, 0)), (sem, 0)]
            {
                return TestResult::Fail("semaphore, request, release");
            }
        }
        if eng17(&MMHUB_V2_3).0 != (0x0a01 + 8 * 17) << 2 {
            return TestResult::Fail("MMHUB v2.3 engine stride");
        }
        // A semaphore never granted requests nothing.
        let mut m = MockVmHubMmio::new();
        if write_invalidate_tlb(&mut m, &MMHUB_V3_0, 4, 0) != Err(TlbInvalidateError::Semaphore)
            || !m.writes.is_empty()
        {
            return TestResult::Fail("ungranted semaphore");
        }
        // An ACK that never comes still releases the semaphore.
        let (req, _, sem) = eng17(&MMHUB_V3_0);
        let mut m = MockVmHubMmio::new();
        m.reads.push_back((sem, 1));
        if write_invalidate_tlb(&mut m, &MMHUB_V3_0, 4, 0) != Err(TlbInvalidateError::Timeout)
            || m.writes != [(req, invalidate_req(4, 0)), (sem, 0)]
        {
            return TestResult::Fail("timed-out ACK keeps the semaphore");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/gpu", smoke_mmhub_invalidate_holds_the_semaphore);

    fn smoke_broadcast_invalidate_writes_both_hubs() -> TestResult {
        let mut g = MockVmHubMmio::new();
        let mut m = MockVmHubMmio::new();
        let (greq, gack, _) = eng17(&GFXHUB_V3_0);
        let (mreq, mack, msem) = eng17(&MMHUB_V3_0);
        g.auto_ack_after = Some((gack, 1 << 5));
        m.auto_ack_after = Some((mack, 1 << 5));
        m.reads.push_back((msem, 1));
        if broadcast_invalidate_tlb(&mut g, &GFXHUB_V3_0, &mut m, &MMHUB_V3_0, 5, 0).is_err()
            || g.writes != [(greq, invalidate_req(5, 0))]
            || m.writes != [(mreq, invalidate_req(5, 0)), (msem, 0)]
        {
            return TestResult::Fail("both hubs");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/gpu", smoke_broadcast_invalidate_writes_both_hubs);

    fn smoke_invalidate_vmid_full_uses_range_flush_type() -> TestResult {
        let mut g = MockVmHubMmio::new();
        let mut m = MockVmHubMmio::new();
        let (greq, gack, _) = eng17(&GFXHUB_V3_0);
        let (_, mack, msem) = eng17(&MMHUB_V3_0);
        g.auto_ack_after = Some((gack, 1 << 3));
        m.auto_ack_after = Some((mack, 1 << 3));
        m.reads.push_back((msem, 1));
        if invalidate_vmid_full(&mut g, &GFXHUB_V3_0, &mut m, &MMHUB_V3_0, 3).is_err() {
            return TestResult::Fail("full");
        }
        // FLUSH_TYPE (18:16) is 0: a legacy, range invalidate.
        let req = g.writes.iter().find(|(off, _)| *off == greq).unwrap();
        if req.1 >> 16 & 7 != 0 {
            return TestResult::Fail("flush_type not 0 (range)");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/gpu",
        smoke_invalidate_vmid_full_uses_range_flush_type
    );
}
