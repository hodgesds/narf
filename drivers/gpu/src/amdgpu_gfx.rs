// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md#linux-kernel-credits.
// Modified 2026-12-26: requester-scoped DMA and CPU/device address separation.

//! AMD GFX (CP — Command Processor) ring bring-up.
//!
//! After PSP loads the GFX firmware and SMU powers up the GFX
//! block (`PPSMC_MSG_PowerUpGfx`), the host driver still has to
//! program the CP's ring registers so the GPU knows where to
//! fetch PM4 packets from. This module emits the canonical
//! GFX9 (Vega / Renoir / Cezanne) CP ring init register-write
//! sequence as a list of `(offset, value)` pairs; the driver
//! core walks the sequence and executes it against BAR5.
//!
//! Same pattern as [`crate::amdgpu_dcn::build_modeset`]: we
//! build the sequence pure, the driver writes it. Lets the
//! sequence be smoke-tested without real silicon.
//!
//! ## Sequence (GFX9)
//!
//! Per `drivers/gpu/drm/amd/amdgpu/gfx_v9_0.c::gfx_v9_0_cp_gfx_resume()`:
//!
//!   1. **Halt the CP**. `CP_ME_CNTL |= CE_HALT | PFP_HALT | ME_HALT`.
//!      The three engines stop fetching from their rings so
//!      programming the base / size registers is safe.
//!   2. **Reset wptr**. `CP_RB0_WPTR = 0; CP_RB0_WPTR_HI = 0`.
//!   3. **Program rptr writeback**. The GPU writes its read
//!      pointer back to a host buffer so the host knows how much
//!      of the ring has been consumed. `CP_RB0_RPTR_ADDR = lo;
//!      CP_RB0_RPTR_ADDR_HI = hi | 0x3` — the low two bits gate
//!      cache coherence for the writeback DMA.
//!   4. **Program ring base**. `CP_RB0_BASE = lo; CP_RB0_BASE_HI = hi`.
//!   5. **Program ring size**. `CP_RB0_CNTL` packs the log2 of
//!      the ring size in dwords (minus 1) into bits[5:0] and the
//!      block-size hint into bits[13:8].
//!   6. **Program doorbell window**. `CP_RB_DOORBELL_CONTROL`
//!      enables the doorbell + names the BAR2 offset to use;
//!      `CP_RB_DOORBELL_RANGE_LOWER` / `_UPPER` clamp the active
//!      queue range so stray doorbell writes outside the window
//!      are ignored.
//!   7. **Unhalt the CP**. `CP_ME_CNTL = 0` — fetch resumes.
//!
//! Linux references (GPL-2.0-or-later post-relicense; cite-okay):
//! - `drivers/gpu/drm/amd/amdgpu/gfx_v9_0.c::gfx_v9_0_cp_gfx_resume`
//! - `drivers/gpu/drm/amd/amdgpu/gfx_v11_0.c::gfx_v11_0_cp_gfx_resume`
//!   (GFX11 = Phoenix; same shape, different MMIO offsets).
//! - `gc/gc_9_0_offset.h` / `gc/gc_11_0_0_offset.h` — register defs.

extern crate alloc;

use alloc::vec::Vec;
use core::sync::atomic::{compiler_fence, Ordering};

use crate::amdgpu_kernel_memory::{Allocator, Memory};

use crate::amdgpu_mqd::MqdProp;
use crate::amdgpu_pm4::{Pm4Builder, Pm4Error};
use crate::amdgpu_ring::{Ring, RingError};

// ── CP register offsets (GFX9, relative to GC block base 0) ────────
//
// Every value here is the dword register id from `gc/gc_9_0_offset.h`, times
// four for the byte offset. They were ALL wrong — not off by a base, but
// naming other real registers: `CP_ME_CNTL` was 0x103D, which is
// `mmCPC_UTCL1_CNTL`, and `CP_RB0_BASE` was 0x107E, which is
// `mmGB_EDC_MODE`. The old header comment claimed they came from
// `gc_9_0_offset.h`; they match no AMD header of any generation (GFX9 has
// CP_RB0_BASE at 0x1040, GFX10 and GFX11 at 0x1de0). So `build_gfx9_ring_init`
// was writing ring configuration into the memory-error-detection and UTCL1
// cache-control registers.
//
// ## Base windows
//
// A SOC15-era register is addressed as `reg_offset[GC][0][BASE_IDX] + id`,
// and `BASE_IDX` is per register. Everything in this block is BASE_IDX 0, so
// one `gc_base` addresses them all; the two constants below that are
// BASE_IDX 1 say so, because adding them to the wrong window lands on an
// unrelated register.

/// `mmCP_ME_CNTL` (0x01b6, BASE_IDX 0) — halt / unhalt the three CP engines.
pub const CP_ME_CNTL_REL: u32 = 0x01B6 * 4;
/// `mmCP_RB0_BASE` (0x1040, BASE_IDX 0) — ring address, shifted right by 8.
pub const CP_RB0_BASE_REL: u32 = 0x1040 * 4;
/// `mmCP_RB0_BASE_HI` (0x10b1, BASE_IDX 0).
pub const CP_RB0_BASE_HI_REL: u32 = 0x10B1 * 4;
/// `mmCP_RB0_CNTL` (0x1041, BASE_IDX 0) — ring size + block size.
pub const CP_RB0_CNTL_REL: u32 = 0x1041 * 4;
/// `mmCP_RB0_RPTR_ADDR` (0x1043, BASE_IDX 0) — rptr writeback, low.
pub const CP_RB0_RPTR_ADDR_REL: u32 = 0x1043 * 4;
/// `mmCP_RB0_RPTR_ADDR_HI` (0x1044, BASE_IDX 0) — rptr writeback, high 16.
pub const CP_RB0_RPTR_ADDR_HI_REL: u32 = 0x1044 * 4;
/// `mmCP_RB0_WPTR` (0x1054, BASE_IDX 0).
pub const CP_RB0_WPTR_REL: u32 = 0x1054 * 4;
/// `mmCP_RB0_WPTR_HI` (0x1055, BASE_IDX 0).
pub const CP_RB0_WPTR_HI_REL: u32 = 0x1055 * 4;
/// `mmCP_RB_DOORBELL_CONTROL` (0x1059, BASE_IDX 0).
pub const CP_RB_DOORBELL_CONTROL_REL: u32 = 0x1059 * 4;
/// `mmCP_RB_DOORBELL_RANGE_LOWER` (0x105a, BASE_IDX 0).
pub const CP_RB_DOORBELL_RANGE_LOWER_REL: u32 = 0x105A * 4;
/// `mmCP_RB_DOORBELL_RANGE_UPPER` (0x105b, BASE_IDX 0).
pub const CP_RB_DOORBELL_RANGE_UPPER_REL: u32 = 0x105B * 4;

// ── Field encodings ────────────────────────────────────────────────

/// `CP_ME_CNTL` — halt the PFP engine.
pub const CP_ME_CNTL_PFP_HALT: u32 = 1 << 26;
/// `CP_ME_CNTL` — halt the CE engine.
pub const CP_ME_CNTL_CE_HALT: u32 = 1 << 24;
/// `CP_ME_CNTL` — halt the ME engine.
pub const CP_ME_CNTL_ME_HALT: u32 = 1 << 28;
/// Combined: halt all three CP engines.
pub const CP_ME_CNTL_HALT_ALL: u32 = CP_ME_CNTL_PFP_HALT | CP_ME_CNTL_CE_HALT | CP_ME_CNTL_ME_HALT;

/// `CP_RB_RPTR_ADDR_HI__RB_RPTR_ADDR_HI_MASK` — the writeback address's
/// high half, 16 bits of a 48-bit address.
///
/// This constant was `RPTR_WRITEBACK_COHERENT = 0x3`, documented as "gate the
/// writeback DMA through the L2 cache (bit 0) and snoop coherent (bit 1),
/// Linux ORs both". Linux does not: `gfx_v9_0_cp_gfx_resume` and
/// `gfx_v11_0_cp_gfx_resume` both MASK this register with
/// `CP_RB_RPTR_ADDR_HI__RB_RPTR_ADDR_HI_MASK`, and the register has exactly
/// one field — bits 15:0, the address. There are no cache bits to set, so
/// ORing 0x3 set address bits 32 and 33 and pointed the writeback DMA at the
/// wrong page.
pub const RPTR_ADDR_HI_MASK: u32 = 0x0000_FFFF;

/// `CP_RB_DOORBELL_CONTROL` — enable the per-queue doorbell.
pub const CP_RB_DOORBELL_EN: u32 = 1 << 30;
/// `CP_RB_DOORBELL_CONTROL` — doorbell offset shift.
pub const CP_RB_DOORBELL_OFFSET_SHIFT: u32 = 2;

// ── GRBM (Graphics Register Bus Manager) — chip-identity surface ───
//
// GRBM is the per-shader-engine register-broadcast manager. Three
// registers form the Foundations-wave read surface:
//
// - `mmGRBM_STATUS`     — busy bits for every CP/RLC/SE subengine.
//                         Read-only. Ring/scheduler bring-up reads
//                         it to confirm engines are idle before
//                         programming CP_RB0_BASE et al.
// - `mmGRBM_GFX_INDEX`  — per-SE / per-SH / per-CU broadcast mask.
//                         RW. Subsequent waves write this to select
//                         which shader-engine instance subsequent
//                         indexed register accesses apply to.
// - `mmCP_VERSION`      — CP firmware microcode version (the colloquial
//                         "GFX_VERSION"). Read-only. Foundations
//                         wave reads it as a chip presence-test
//                         corroborator (non-FF, non-0).
//
// Per-family register dword indices from gc_9_0_offset.h /
// gc_11_0_0_offset.h. Multiplied by 4 for byte offsets so the
// constants directly compose with `mm_read(gc_base + REL)`.
//
//   GFX9  mmGRBM_STATUS    dword 0x0DA0   byte 0x3680
//   GFX9  mmGRBM_GFX_INDEX dword 0x2A00   byte 0xA800
//   GFX9  mmCP_VERSION     dword 0x0867   byte 0x219C
//   GFX11 mmGRBM_STATUS    dword 0x1A40   byte 0x6900
//   GFX11 mmGRBM_GFX_INDEX dword 0x2A00   byte 0xA800
//   GFX11 mmCP_VERSION     dword 0x0C8C   byte 0x3230
//
// All offsets are relative to the GC IP block window
// (`HW_ID_GC` instance 0 from discovery).

/// GFX9 `mmGRBM_STATUS` (0x0004, BASE_IDX 0) — busy bitfield over CP/RLC/SE.
///
/// Was 0x0DA0, which is not `GRBM_STATUS` on GFX9 — 0x0da4 is its GFX11
/// offset, so this looks like the GFX11 value transcribed four short and then
/// applied to the wrong generation.
pub const GRBM_STATUS_REL_GFX9: u32 = 0x0004 * 4;
/// GFX11 `regGRBM_STATUS` (0x0da4, BASE_IDX 0).
///
/// Was 0x1A40, which is `regSPI_SHADER_USER_DATA_GS_20` — a shader
/// user-data register. The chip-liveness probe that reads this was therefore
/// reading shader state and calling it a GRBM status word.
pub const GRBM_STATUS_REL_GFX11: u32 = 0x0DA4 * 4;
/// `GRBM_GFX_INDEX` (0x2200) — SE/SH/CU broadcast mask. Same id on GFX9 and
/// GFX11, as the old comment claimed; the VALUE was 0x2A00, which on GFX11 is
/// `regCP_GFX_CNTL`.
///
/// **BASE_IDX 1.** Adding this to the GC window used for every other constant
/// in this file lands somewhere else entirely; see [`GC_BASE_IDX_1`].
pub const GRBM_GFX_INDEX_REL: u32 = 0x2200 * 4;

/// Marker for the registers above that live in GC base window **1** rather
/// than 0, and so cannot be reached from the same `gc_base`.
///
/// A SOC15 register is addressed as `reg_offset[GC][0][BASE_IDX] + id`, and
/// **BASE_IDX is a property of the register, not of the block** — so these
/// three cannot be reached from the `gc_base` the rest of the file uses.
///
/// Window 1 is resolved now: `AmdGpu::gc_base_1`,
/// [`build_gfx11_ring_init`]'s `gc_base_1` parameter,
/// [`GfxGeneration::grbm_gfx_index_rel`]'s base-index return, and
/// `cp_enable`'s two bases. The list stays because it is the inventory a
/// reviewer checks a new register against before deciding which base to pass,
/// and because passing the wrong one addresses whatever sits at that offset in
/// the other window — which is a silent write, not a fault.
pub const GC_BASE_IDX_1: &[&str] = &["GRBM_GFX_INDEX", "CP_GFX_CNTL", "GRBM_GFX_CNTL"];

// ── GRBM_STATUS bit decode ─────────────────────────────────────────
//
// Bits chosen by the rule "if Linux uses the same #define name
// across both gen headers AND the bit position matches, it's stable
// across GFX9 + GFX11".

/// `GRBM_STATUS.GUI_ACTIVE` — any GFX engine busy.
pub const GRBM_STATUS_GUI_ACTIVE: u32 = 1 << 31;
/// `GRBM_STATUS.CP_BUSY` — CP front-end busy fetching/decoding.
pub const GRBM_STATUS_CP_BUSY: u32 = 1 << 29;
/// `GRBM_STATUS.CP_COHERENCY_BUSY` — CP cache-coherency unit busy.
pub const GRBM_STATUS_CP_COHERENCY_BUSY: u32 = 1 << 28;
/// `GRBM_STATUS.ANY_ACTIVE` (0x08000000).
pub const GRBM_STATUS_ANY_ACTIVE: u32 = 1 << 27;
/// `GRBM_STATUS.DB_BUSY` (0x04000000) — the depth block.
///
/// LINUX-GAP: this bit was named `GRBM_STATUS_RLC_BUSY` and read back by
/// `GrbmStatus::rlc_busy`. `GRBM_STATUS` has no `RLC_BUSY` field on either
/// generation — neither `gc_9_0_sh_mask.h` nor `gc_11_0_0_sh_mask.h` defines
/// one — and bit 26 of it is `DB_BUSY`. The RLC's busy bit lives in
/// `GRBM_STATUS2`, and even there it moves between generations; see
/// [`GfxGeneration::grbm_status2_rlc_busy`]. So the idle check that gated
/// touching `CP_RB0_BASE` was waiting on the depth block, and `rlc_busy()`
/// answered about the wrong unit entirely.
pub const GRBM_STATUS_DB_BUSY: u32 = 1 << 26;
/// `GRBM_STATUS.GDS_BUSY` — Global Data Share busy.
pub const GRBM_STATUS_GDS_BUSY: u32 = 1 << 15;

/// Which GFX generation a register window or bit position belongs to. The two
/// this driver carries tables for do not agree on either, so the ones that
/// move are selected here rather than being `_GFX9`/`_GFX11` constants a caller
/// might pick the wrong one of.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum GfxGeneration {
    /// GFX9 — Vega, Renoir, Cezanne. `gc_9_0_offset.h`.
    Gfx9,
    /// GFX11 — Phoenix, Navi3x. `gc_11_0_0_offset.h`.
    Gfx11,
}

impl GfxGeneration {
    /// `GRBM_STATUS` — 0x0004 on GFX9, 0x0da4 on GFX11, BASE_IDX 0 on both.
    ///
    /// Returns the byte offset and the GC window, the same shape as
    /// [`GfxGeneration::cp_me_cntl_rel`]. The window is part of a register's
    /// address, not a property of the block, so it travels with the offset
    /// rather than being decided at the call site — which is how
    /// `GRBM_GFX_INDEX` came to be addressed from window 0.
    pub const fn grbm_status_rel(self) -> (u32, usize) {
        match self {
            GfxGeneration::Gfx9 => (0x0004 * 4, 0),
            GfxGeneration::Gfx11 => (0x0DA4 * 4, 0),
        }
    }

    /// `GRBM_GFX_INDEX` — 0x2200 on both generations, and **BASE_IDX 1** on
    /// both. See [`GC_BASE_IDX_1`].
    pub const fn grbm_gfx_index_rel(self) -> (u32, usize) {
        (GRBM_GFX_INDEX_REL, 1)
    }

    /// `GRBM_STATUS2` — 0x0002 on GFX9, 0x0da2 on GFX11, BASE_IDX 0 on both.
    /// This is where the RLC's busy bit actually is.
    pub const fn grbm_status2_rel(self) -> u32 {
        match self {
            GfxGeneration::Gfx9 => 0x0002 * 4,
            GfxGeneration::Gfx11 => 0x0DA2 * 4,
        }
    }

    /// `GRBM_STATUS2__RLC_BUSY` — 0x04000000 on GFX9 but 0x01000000 on GFX11.
    /// The field keeps its name across the two headers and changes position,
    /// which is exactly the case a shared constant cannot express.
    pub const fn grbm_status2_rlc_busy(self) -> u32 {
        match self {
            GfxGeneration::Gfx9 => 1 << 26,
            GfxGeneration::Gfx11 => 1 << 24,
        }
    }

    /// `CP_STAT` — 0x01a0 on GFX9, 0x0f40 on GFX11, BASE_IDX 0 on both.
    /// `gfx_v11_0_cp_gfx_enable` polls it to zero after un-halting the CP.
    pub const fn cp_stat_rel(self) -> u32 {
        match self {
            GfxGeneration::Gfx9 => 0x01A0 * 4,
            GfxGeneration::Gfx11 => 0x0F40 * 4,
        }
    }

    /// `CP_ME_CNTL` — 0x01b6 on BASE_IDX 0 for GFX9, 0x0803 on **BASE_IDX 1**
    /// for GFX11. Returns the offset and the base index it belongs to, because
    /// the window changes with the generation; see [`GC_BASE_IDX_1`].
    pub const fn cp_me_cntl_rel(self) -> (u32, usize) {
        match self {
            GfxGeneration::Gfx9 => (0x01B6 * 4, 0),
            GfxGeneration::Gfx11 => (0x0803 * 4, 1),
        }
    }

    /// The `CP_ME_CNTL` halt bits this generation's CP has.
    ///
    /// `gfx_v9_0_cp_gfx_enable` drives ME, PFP and CE; `gfx_v11_0_cp_gfx_enable`
    /// drives only ME and PFP — GFX10 dropped the constant engine, so setting
    /// `CE_HALT` on GFX11 halts a unit that is not there.
    pub const fn cp_me_cntl_halt_all(self) -> u32 {
        match self {
            GfxGeneration::Gfx9 => CP_ME_CNTL_ME_HALT | CP_ME_CNTL_PFP_HALT | CP_ME_CNTL_CE_HALT,
            GfxGeneration::Gfx11 => CP_ME_CNTL_ME_HALT | CP_ME_CNTL_PFP_HALT,
        }
    }
}

/// `GRBM_STATUS2`, whose only field this driver reads is the RLC's.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct GrbmStatus2 {
    pub raw: u32,
}

impl GrbmStatus2 {
    /// RLC microcontroller busy, per this generation's bit position.
    pub fn rlc_busy(&self, generation: GfxGeneration) -> bool {
        self.raw & generation.grbm_status2_rlc_busy() != 0
    }
}

/// Decoded view of `mmGRBM_STATUS`. Foundations wave uses this as
/// a presence-test corroborator; later waves drive scheduler /
/// ring bring-up off the same struct.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct GrbmStatus {
    pub raw: u32,
}

impl GrbmStatus {
    /// Any GFX engine reports busy.
    pub fn any_busy(&self) -> bool {
        self.raw & GRBM_STATUS_GUI_ACTIVE != 0
    }
    /// CP front-end busy.
    pub fn cp_busy(&self) -> bool {
        self.raw & GRBM_STATUS_CP_BUSY != 0
    }
    /// Every documented busy bit in THIS register clear. Invariant the
    /// ring/scheduler bring-up waits on before touching `CP_RB0_BASE`.
    ///
    /// The RLC is not among them: its busy bit is in `GRBM_STATUS2`, so a
    /// caller that needs it reads [`GrbmStatus2`] as well.
    pub fn idle(&self) -> bool {
        self.raw
            & (GRBM_STATUS_GUI_ACTIVE
                | GRBM_STATUS_ANY_ACTIVE
                | GRBM_STATUS_CP_BUSY
                | GRBM_STATUS_CP_COHERENCY_BUSY
                | GRBM_STATUS_DB_BUSY
                | GRBM_STATUS_GDS_BUSY)
            == 0
    }
    /// Register window read 0xFFFF_FFFF. Live silicon never reports
    /// every bit set simultaneously; treat as device-gone.
    pub fn is_sentinel(&self) -> bool {
        self.raw == 0xFFFF_FFFF
    }
}

// ── GRBM_GFX_INDEX field encoding ──────────────────────────────────
//
// Per gc_9_0_offset.h / gc_11_0_0_offset.h:
//   [7:0]   INSTANCE_INDEX
//   [15:8]  SH_INDEX
//   [23:16] SE_INDEX
//   [29]    SH_BROADCAST_WRITES         1 = broadcast to all SHs
//   [30]    INSTANCE_BROADCAST_WRITES   1 = broadcast to all instances
//   [31]    SE_BROADCAST_WRITES         1 = broadcast to all SEs

/// `GRBM_GFX_INDEX` value broadcasting to every SE/SH/instance.
/// Standard "no narrowing" mask the bring-up writes for CP/RLC
/// registers that aren't shader-engine-private.
pub const fn grbm_gfx_index_broadcast() -> u32 {
    (1u32 << 31) | (1u32 << 30) | (1u32 << 29)
}

/// `GRBM_GFX_INDEX` value targeting one specific `(se, sh, instance)`
/// triple. Caller keeps indices within the chip's SE/SH/CU counts
/// (Renoir = 1 SE x 1 SH x 7 CU active; Phoenix = 1 SE x 2 SH x 6
/// CU active per AMD public docs).
pub const fn grbm_gfx_index_for(se: u8, sh: u8, instance: u8) -> u32 {
    ((se as u32) << 16) | ((sh as u32) << 8) | (instance as u32)
}

// ── CP register offsets (GFX11 — Phoenix HawkPoint1 / Strix) ───────
//
// Values from `gc/gc_11_0_0_offset.h`.
//
// The comment here used to say "most ring registers keep the same dword IDs
// as GFX9". They do not: `CP_RB0_BASE` is 0x1040 on GFX9 and 0x1de0 on GFX11,
// and `CP_ME_CNTL` moves from 0x01b6 to 0x0803. The GFX11 sequence therefore
// carries its own offset block (see `GFX11_*` further down) rather than
// reusing the GFX9 `*_REL` constants.

/// `regCP_GFX_CNTL` (0x2a00, **BASE_IDX 1**).
///
/// Was 0x103E in base window 0, which is neither this register nor that
/// window. See [`GC_BASE_IDX_1`]: reaching it needs the second GC window,
/// which nothing here resolves yet.
///
/// LINUX-GAP: this was documented as "the GFX11 CP halt register" and carried
/// `CP_GFX_CNTL_FE_HALT` 1<<0, `CP_GFX_CNTL_PFP_HALT_GFX11` 1<<4 and
/// `CP_GFX_CNTL_ME_HALT_GFX11` 1<<8. `gc_11_0_0_sh_mask.h` gives this register
/// exactly two fields — `ENGINE_SEL` bit 0 and `CONFIG` bits[2:1] — and no
/// halt bit at all. GFX11 halts the CP through `CP_ME_CNTL` with the same
/// `ME_HALT`/`PFP_HALT` bits as GFX9 (`gfx_v11_0_cp_gfx_enable` at
/// `gfx_v11_0.c:3189`), only at a different offset and base index; see
/// [`GfxGeneration::cp_me_cntl_rel`]. Linux's only use of `regCP_GFX_CNTL` is
/// setting `ENGINE_SEL` (`gfx_v11_0.c:4793`), so the fabricated `FE_HALT` bit
/// would have selected an engine rather than halting one.
pub const CP_GFX_CNTL_REL: u32 = 0x2A00 * 4;

/// `CP_GFX_CNTL__ENGINE_SEL` (0x00000001).
pub const CP_GFX_CNTL_ENGINE_SEL: u32 = 1 << 0;
/// `CP_GFX_CNTL__CONFIG` (0x00000006).
pub const CP_GFX_CNTL_CONFIG_MASK: u32 = 0x6;

// ── Sequence shape ─────────────────────────────────────────────────

/// Errors building the ring-init sequence.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum GfxError {
    /// `ring_size_dw` isn't a power of two between 8 (3 dwords)
    /// and `1 << 20`. `CP_RB0_CNTL` encodes the size as `log2(size_dw)`,
    /// so non-powers-of-two can't be expressed.
    BadRingSize,
    /// `ring_phys` isn't 256-byte aligned. `CP_RB0_BASE` requires
    /// at least 256-byte alignment per the CP IP docs.
    UnalignedRingPhys,
    /// `rptr_writeback_phys` isn't 8-byte aligned. The writeback
    /// DMA targets a 64-bit value.
    UnalignedRptrWriteback,
}

/// One MMIO write in a ring-init sequence.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct GfxWrite {
    /// Register-bus address (gc_base + register offset, in BAR5
    /// byte address space).
    pub addr: u32,
    /// Value to write.
    pub value: u32,
}

/// Ordered list of GFX CP register writes to perform a single
/// GFX-ring bring-up.
#[derive(Default, Debug)]
pub struct GfxRingInitSequence {
    pub writes: Vec<GfxWrite>,
}

impl GfxRingInitSequence {
    /// Convenience: number of writes.
    pub fn len(&self) -> usize {
        self.writes.len()
    }
    /// Convenience: empty sequence (defensive guard).
    pub fn is_empty(&self) -> bool {
        self.writes.is_empty()
    }
    /// Iterator over (addr, value).
    pub fn iter(&self) -> core::slice::Iter<'_, GfxWrite> {
        self.writes.iter()
    }

    fn push(&mut self, addr: u32, value: u32) {
        self.writes.push(GfxWrite { addr, value });
    }
}

/// Validate the ring config + emit the CP ring-init sequence
/// for a GFX9 (Vega / Renoir / Cezanne) device. The caller has
/// already allocated the ring + the rptr-writeback buffer; we
/// just stitch the registers together.
pub fn build_gfx9_ring_init(
    gc_base: u32,
    ring_phys: u64,
    ring_size_dw: u32,
    doorbell_idx: u32,
    rptr_writeback_phys: u64,
) -> Result<GfxRingInitSequence, GfxError> {
    // Validate inputs.
    if !ring_size_dw.is_power_of_two() || !(8..=(1 << 20)).contains(&ring_size_dw) {
        return Err(GfxError::BadRingSize);
    }
    if ring_phys & 0xFF != 0 {
        return Err(GfxError::UnalignedRingPhys);
    }
    if rptr_writeback_phys & 0x7 != 0 {
        return Err(GfxError::UnalignedRptrWriteback);
    }

    let mut seq = GfxRingInitSequence::default();

    // Step 1: halt the CP engines.
    seq.push(gc_base + CP_ME_CNTL_REL, CP_ME_CNTL_HALT_ALL);

    // Step 2: reset wptr.
    seq.push(gc_base + CP_RB0_WPTR_REL, 0);
    seq.push(gc_base + CP_RB0_WPTR_HI_REL, 0);

    // Step 3: rptr writeback address. The high half is MASKED to 16 bits —
    // `upper_32_bits(rptr_addr) & CP_RB_RPTR_ADDR_HI__RB_RPTR_ADDR_HI_MASK`.
    // It used to have 0x3 OR'd into it; see `RPTR_ADDR_HI_MASK`.
    seq.push(gc_base + CP_RB0_RPTR_ADDR_REL, rptr_writeback_phys as u32);
    seq.push(
        gc_base + CP_RB0_RPTR_ADDR_HI_REL,
        ((rptr_writeback_phys >> 32) as u32) & RPTR_ADDR_HI_MASK,
    );

    // Step 4: ring base, SHIFTED RIGHT BY 8 — `rb_addr = ring->gpu_addr >> 8`
    // in both `gfx_v9_0_cp_gfx_resume` and `gfx_v11_0_cp_gfx_resume`. The
    // register holds a 256-byte granule, which is exactly why the 256-byte
    // alignment check above exists; the check was here and the shift was not,
    // so the CP was pointed 256x too high.
    let rb_addr = ring_phys >> 8;
    seq.push(gc_base + CP_RB0_BASE_REL, rb_addr as u32);
    seq.push(gc_base + CP_RB0_BASE_HI_REL, (rb_addr >> 32) as u32);

    // Step 5: ring size. log2(size_dw) in bits[5:0]; BLKSZ in [13:8].
    // 256-byte (= 64-dword) block size — Linux default.
    let log2_size = ring_size_dw.trailing_zeros();
    let blksz: u32 = 6;
    seq.push(gc_base + CP_RB0_CNTL_REL, log2_size | (blksz << 8));

    // Step 6: doorbell window.
    seq.push(
        gc_base + CP_RB_DOORBELL_CONTROL_REL,
        CP_RB_DOORBELL_EN | (doorbell_idx << CP_RB_DOORBELL_OFFSET_SHIFT),
    );
    seq.push(gc_base + CP_RB_DOORBELL_RANGE_LOWER_REL, doorbell_idx);
    seq.push(gc_base + CP_RB_DOORBELL_RANGE_UPPER_REL, doorbell_idx + 1);

    // Step 7: unhalt — fetch resumes.
    seq.push(gc_base + CP_ME_CNTL_REL, 0);

    Ok(seq)
}

// ── Indirect-buffer submission helper ──────────────────────────────
//
// Combines the three primitives (PM4 builder, Ring buffer, fence
// buffer) into a single "submit this IB and tell me when it's
// done" API that the rest of the driver uses to push GPU work.
// The actual end-to-end completion needs the GPU to write back to
// the fence buffer; on real silicon that fires within microseconds
// of the IB retiring. In the test harness, fence completion is
// staged via `set_fence_for_test`.

/// One submission to GFX. Caller passes back into
/// [`GfxContext::fence_completed`] to poll.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Fence {
    /// Monotonic sequence number from the issuing context.
    pub seq: u64,
}

/// Errors that can happen during IB submission.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum SubmitError {
    /// Ring rejected the packet pair (out of contiguous tail room).
    Ring(RingError),
    /// PM4 packet construction failed (out of staging room).
    Pm4(Pm4Error),
}

impl From<RingError> for SubmitError {
    fn from(e: RingError) -> Self {
        SubmitError::Ring(e)
    }
}
impl From<Pm4Error> for SubmitError {
    fn from(e: Pm4Error) -> Self {
        SubmitError::Pm4(e)
    }
}

/// Size of one host-memory writeback slot.
///
/// Linux keeps a single writeback page per device and hands slots out of it;
/// `amdgpu_wb_get` returns `offset << 3` as a DWORD offset, so consecutive
/// allocations are 32 bytes apart. That is why an 8-byte `atomic64` wptr fits
/// in what the code calls one "slot" — see `amdgpu_wb.c:95-110`.
pub const WB_SLOT_BYTES: u64 = 32;
/// Byte offset of the `rptr` slot. The CP writes a 32-bit value here on GFX11
/// (`gfx_v11_0_ring_get_rptr_gfx`: "gfx11 is 32bit rptr").
pub const WB_RPTR_OFFSET: u64 = 0;
/// Byte offset of the `wptr` shadow. The HOST writes this one, as a 64-bit
/// store, and the CP polls it (`CP_RB_WPTR_POLL_ADDR_LO`/`_HI`).
pub const WB_WPTR_OFFSET: u64 = WB_SLOT_BYTES;
/// Byte offset of the fence slot the `WRITE_DATA` packet targets.
pub const WB_FENCE_OFFSET: u64 = 2 * WB_SLOT_BYTES;
/// Three slots: rptr, wptr, fence.
pub const WB_BYTES: usize = 3 * WB_SLOT_BYTES as usize;

/// The queue descriptor's size: `struct v11_gfx_mqd` is 512 dwords.
pub const MQD_BYTES: usize = crate::amdgpu_mqd::MQD_DWORDS * 4;

/// Why [`GfxContext::write_mqd`] refused.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum MqdError {
    /// `gfx_mqd_init` rejected the derived properties. Reachable only if the
    /// ring size stops being a power of two or the ring base stops being
    /// 256-byte aligned, both of which `Ring::new` guarantees today — so this
    /// is the arm that catches a change to either.
    BadProp,
    Revoked,
}

/// Per-queue GFX submission context. Owns its ring and a host-memory
/// writeback page. Caller is responsible for binding the ring's
/// `phys_addr()`, `rptr_phys()` and `wptr_phys()` into the CP via
/// [`build_gfx9_ring_init`] or [`build_gfx11_ring_init`] before the first
/// submission lands.
#[derive(Debug)]
pub struct GfxContext {
    ring: Ring,
    /// The writeback page: rptr (CP writes), wptr shadow (host writes, CP
    /// polls) and the fence dword the `WRITE_DATA` packet targets, at
    /// [`WB_RPTR_OFFSET`], [`WB_WPTR_OFFSET`] and [`WB_FENCE_OFFSET`].
    ///
    /// This used to be an 8-byte buffer serving as both the fence target and
    /// the rptr writeback address — "the CP uses the same buffer for RPTR
    /// writeback in this minimal scaffold; production splits them". They
    /// cannot share: the CP overwrites rptr continuously while the fence has
    /// to survive until the host reads it.
    wb: Memory,
    /// The memory queue descriptor the CP firmware reads: 512 dwords, one per
    /// `struct v11_gfx_mqd` field. Separate from the ring and from the
    /// writeback page because the firmware owns it between a map and an unmap
    /// and keeps queue state in it across a preemption.
    mqd: Memory,
    /// Next sequence number to publish.
    next_seq: u64,
}

/// Linux reads a 32-bit writeback for GC11; that load width alone does
/// not establish an unbounded counter. Normalize the ring index so both a
/// wrapped index and a cumulative writeback have the same interpretation.
/// Callers MUST keep one slot unused, so equal indices mean empty, never
/// full. The modulo window then has exactly one cumulative consumer at or
/// before the retained producer. This grants ring space, not job retirement.
pub(crate) fn gc11_read_pointer(producer: u64, consumer: u32, capacity_dw: usize) -> Option<u64> {
    if capacity_dw < 2 || !capacity_dw.is_power_of_two() || capacity_dw as u64 > 1 << 32 {
        return None;
    }
    let used = producer.wrapping_sub(u64::from(consumer)) & (capacity_dw as u64 - 1);
    producer.checked_sub(used)
}

/// One slot distinguishes empty from full for modulo read pointers. Include
/// the complete padded publication before making any ring store.
fn gc11_admit(
    producer: u64,
    consumer: u64,
    capacity: usize,
    dwords: usize,
) -> Result<(), RingError> {
    if dwords >= capacity {
        return Err(RingError::TooLarge);
    }
    let used = producer.checked_sub(consumer).ok_or(RingError::Full)?;
    if used
        .checked_add(dwords as u64)
        .is_none_or(|n| n >= capacity as u64)
    {
        return Err(RingError::Full);
    }
    Ok(())
}

/// Failure path only. Caller owns these allocations under current authority.
fn diagnose_queue(name: &str, ring: &Ring, wb: &Memory, mqd: &Memory, expected: u64) {
    use core::fmt::Write as _;
    // SAFETY: all reads are bounded, aligned, retained queue-owned storage.
    let (rptr, shadow, observed, descriptor) = unsafe {
        (
            core::ptr::read_volatile(wb.cpu_ptr_at::<u32>(WB_RPTR_OFFSET)),
            core::ptr::read_volatile(wb.cpu_ptr_at::<u64>(WB_WPTR_OFFSET)),
            core::ptr::read_volatile(wb.cpu_ptr_at::<u32>(WB_FENCE_OFFSET)),
            core::array::from_fn::<_, 40, _>(|i| {
                core::ptr::read_volatile(mqd.cpu_ptr_at::<u32>((128 + i) as u64 * 4))
            }),
        )
    };
    let _ = writeln!(narf_console::Writer,
        "amdgpu: {name} ring={:#x} mqd={:#x} wb={:#x} capacity={} doorbell={:#x} producer={} consumer={rptr} shadow={shadow} fence={observed}/{expected}",
        ring.phys_addr(), mqd.gpu_address(), wb.gpu_address(), ring.capacity_dw(), ring.doorbell_index_dw(), ring.wptr());
    let _ = writeln!(
        narf_console::Writer,
        "amdgpu: {name} MQD[128..168]={descriptor:x?}"
    );
}

impl GfxContext {
    /// Linux cp_gfx_start followed by ring_test_ring: initialize clear state
    /// and prove packet execution with SET_UCONFIG_REG, before IB fences.
    /// # Safety
    /// Current authority, exclusive powered queue and owned CSB/scratch/BAR2.
    pub(crate) unsafe fn start_gc11(
        &mut self,
        csb: &[u32],
        scratch_packet: &[u32; 3],
        bar2: &narf_driver_runtime::MmioRegion,
    ) -> Result<(), SubmitError> {
        // Preserve Linux's separate commits: cp_gfx_start publishes the
        // padded CSB; ring_test_ring then publishes its own padded probe.
        // SAFETY: forwarded owned queue, data and current authority.
        unsafe {
            self.emit_packets(csb, bar2)?;
            self.emit_packets(scratch_packet, bar2)?;
        }
        Ok(())
    }
    pub(crate) fn diagnose(&self) {
        diagnose_queue("gfx", &self.ring, &self.wb, &self.mqd, self.next_seq);
    }
    /// Boot proof through the production GC11 padded publication path.
    /// # Safety
    /// Exclusive initialized queue, owned IB and BAR2 under current authority.
    pub(crate) unsafe fn submit_gc11_probe(
        &mut self,
        ib: u64,
        dwords: u32,
        bar2: &narf_driver_runtime::MmioRegion,
    ) -> Result<Fence, SubmitError> {
        self.next_seq += 1;
        let seq = self.next_seq;
        let mut packet = [0; 4];
        let mut builder = Pm4Builder::new(&mut packet);
        builder.indirect_buffer(ib, dwords, 0)?;
        let mut words = packet.to_vec();
        words.extend(crate::amdgpu_gfx11_submit::release_mem_fence(
            self.fence_phys(),
            seq as u32,
        ));
        // SAFETY: forwarded queue, IB lifetime and authority contract.
        unsafe { self.emit_packets(&words, bar2) }?;
        Ok(Fence { seq })
    }
    pub(crate) fn uses_vram(&self) -> bool {
        self.ring.is_vram() && self.wb.is_vram() && self.mqd.is_vram()
    }
    /// Emit an already encoded kernel frame and publish its write pointer.
    /// # Safety
    /// Caller exclusively owns this verified queue, keeps GFX powered,
    /// invokes current device authority and supplies its permanent BAR2 map.
    pub(crate) unsafe fn emit_packets(
        &mut self,
        words: &[u32],
        bar2: &narf_driver_runtime::MmioRegion,
    ) -> Result<(), RingError> {
        // SAFETY: forwarded queue ownership; read pointer is this queue's
        // own coherent writeback. Full-ring refusal leaves its wptr intact.
        let pad = (256 - ((self.ring.wptr() + words.len() as u64) & 255)) & 255;
        // gfx_v11_ring_insert_nop; align_mask 0xff on both GC11 queues.
        // Only the NOP header is written: its count covers the padding
        // body, which the CP skips without decoding, so the body dwords
        // are never stored (and no frame Vec is allocated per job).
        let nop_header = (pad != 0).then(|| {
            if pad == 1 {
                crate::amdgpu_ring::NOP_DW
            } else {
                crate::amdgpu_pm4_defs::packet3(crate::amdgpu_pm4_defs::PACKET3_NOP, pad as u32 - 2)
            }
        });
        let total_dw = words.len() + pad as usize;
        // SAFETY: exclusive verified queue and current authority as above;
        // one space check covers payload and padding before any wptr advance.
        unsafe {
            // No partial advance if the consumer has not freed enough room.
            let consumer = gc11_read_pointer(
                self.ring.wptr(),
                self.ring_rptr() as u32,
                self.ring.capacity_dw(),
            )
            .ok_or(RingError::Full)?;
            gc11_admit(
                self.ring.wptr(),
                consumer,
                self.ring.capacity_dw(),
                total_dw,
            )?;
            self.ring
                .submit_padded(words, nop_header, total_dw, consumer)?;
            self.commit(bar2);
        }
        Ok(())
    }
    /// MES reset this queue, so the CP reads nothing before the write pointer
    /// any more. A stale read pointer would refuse the next packets.
    pub(crate) fn skip_unread(&mut self) {
        // SAFETY: this context's own writeback slot. The queue is idle.
        unsafe {
            core::ptr::write_volatile(
                self.wb.cpu_mut_ptr_at::<u32>(WB_RPTR_OFFSET),
                self.ring.wptr() as u32,
            );
        }
    }
    /// Tell the context how far the engine has consumed its ring.
    ///
    /// How far the CP has consumed this ring, read back from the writeback
    /// page it was given at queue setup.
    ///
    /// GFX11's rptr is 32 bits (`gfx_v11_0_ring_get_rptr_gfx`), so the slot
    /// holds a dword. Before the CP has run it reads0: padded publication
    /// refuses before unread storage could be overwritten. Modulo indexing
    /// is safe because GC11 admission always retains one unused slot.
    pub fn ring_rptr(&self) -> u64 {
        // SAFETY: identity-mapped DMA-coherent page owned by this context;
        // the slot is within it and the CP only ever writes this dword.
        let rptr: u32 =
            unsafe { core::ptr::read_volatile(self.wb.cpu_ptr_at::<u32>(WB_RPTR_OFFSET)) };
        u64::from(rptr)
    }

    /// Publish the host write pointer to the shadow the CP polls, then ring
    /// the doorbell.
    ///
    /// Linux does exactly this pair in `*_ring_set_wptr`:
    /// `atomic64_set(ring->wptr_cpu_addr, wptr)` and then `WDOORBELL64`. The
    /// shadow is what the CP reads when the doorbell is not in use, and what
    /// MES reads when it is scheduling the queue.
    ///
    /// # Safety
    /// `bar2` must map the doorbell window of this GPU, and the caller owns
    /// the doorbell range for this queue.
    pub unsafe fn commit(&self, bar2: &narf_driver_runtime::MmioRegion) {
        let payload = self.ring.doorbell_payload();
        // SAFETY: identity-mapped page this context owns; one aligned 64-bit
        // store, matching Linux's atomic64.
        unsafe {
            core::ptr::write_volatile(self.wb.cpu_mut_ptr_at::<u64>(WB_WPTR_OFFSET), payload);
        }
        // The shadow has to be visible before the doorbell announces it.
        compiler_fence(Ordering::SeqCst);
        // SAFETY: caller-asserted doorbell ownership.
        unsafe { self.ring.ring_doorbell(bar2) };
    }

    /// Allocate a fresh GFX context: ring + writeback page + queue descriptor.
    pub fn new(queue_idx: u16) -> Result<Self, RingError> {
        Self::new_with_allocator(queue_idx, &Allocator::Coherent)
    }
    pub(crate) fn new_with_allocator(
        queue_idx: u16,
        allocator: &Allocator,
    ) -> Result<Self, RingError> {
        Self::new_sized(queue_idx, allocator, crate::amdgpu_ring::RING_SIZE_DW)
    }
    pub(crate) fn new_gc11(queue_idx: u16, allocator: &Allocator) -> Result<Self, RingError> {
        Self::new_sized(queue_idx, allocator, crate::amdgpu_ring::GC11_RING_SIZE_DW)
    }
    fn new_sized(
        queue_idx: u16,
        allocator: &Allocator,
        capacity_dw: usize,
    ) -> Result<Self, RingError> {
        // A GFX ring: the doorbell carries the dword wptr as a quadword.
        let ring = Ring::new_sized(
            queue_idx,
            crate::amdgpu_ring::DoorbellKind::Gfx,
            allocator,
            capacity_dw,
        )?;
        let wb = allocator
            .allocate(WB_BYTES)
            .map_err(|_| RingError::NoMemory)?;
        // Zero all three slots: a read before the CP has written must give 0,
        // not whatever the page held.
        // SAFETY: identity-mapped, exclusive owner, bounded by WB_BYTES.
        unsafe {
            for offset in (0..WB_BYTES as u64).step_by(8) {
                core::ptr::write_volatile(wb.cpu_mut_ptr_at::<u64>(offset), 0);
            }
        }
        let mqd = allocator
            .allocate(MQD_BYTES)
            .map_err(|_| RingError::NoMemory)?;
        // Zero the descriptor. Every field `gfx_mqd_init` does not set is
        // meant to read zero, and what the page held before is not zero.
        // SAFETY: identity-mapped, exclusive owner, bounded by MQD_BYTES.
        unsafe {
            for offset in (0..MQD_BYTES as u64).step_by(8) {
                core::ptr::write_volatile(mqd.cpu_mut_ptr_at::<u64>(offset), 0);
            }
        }
        Ok(Self {
            ring,
            wb,
            mqd,
            next_seq: 0,
        })
    }

    /// Phys address of the queue descriptor.
    pub fn mqd_phys(&self) -> u64 {
        self.mqd.gpu_address()
    }

    /// One dword of the queue descriptor, by its `v11_gfx_mqd` index.
    ///
    /// Reads back what [`GfxContext::write_mqd`] put there, so a test can
    /// check the firmware's copy rather than the array it was built from.
    ///
    /// Ungated for the same reason [`GfxContext::ring_rptr`] is: the
    /// kernel-test modules compile in the plain build too.
    pub fn mqd_dword(&self, index: usize) -> u32 {
        if index >= crate::amdgpu_mqd::MQD_DWORDS {
            return 0;
        }
        // SAFETY: identity-mapped page this context owns, index bounded above.
        unsafe { core::ptr::read_volatile(self.mqd.cpu_ptr_at::<u32>((index * 4) as u64)) }
    }

    /// Build this queue's descriptor from this context's own addresses and
    /// write it into the page the firmware reads.
    ///
    /// The point of deriving it here rather than taking an [`MqdProp`] is that
    /// the ring base, the rptr writeback, the wptr shadow, the descriptor's
    /// own address and the doorbell index all have to agree between three
    /// consumers — the descriptor, the CP's registers
    /// ([`build_gfx11_ring_init`]) and the MES mapping packet
    /// ([`GfxContext::map_legacy_args`]). A caller assembling them by hand can
    /// hand two of the three a different answer, and the failure is a queue
    /// the firmware accepts and that never runs.
    pub fn write_mqd(&self) -> Result<(), MqdError> {
        let prop = MqdProp {
            mqd_gpu_addr: self.mqd_phys(),
            hqd_base_gpu_addr: self.ring_phys(),
            rptr_gpu_addr: self.rptr_phys(),
            wptr_gpu_addr: self.wptr_phys(),
            queue_size: self.ring.capacity_dw() as u64 * 4,
            doorbell_index: self.ring.doorbell_index_dw(),
            use_doorbell: true,
            // A kernel ring, so privileged packets are allowed. `kernel_queue`
            // is what clears `PRIV_STATE` in the MQD's `CP_GFX_HQD_CNTL`.
            kernel_queue: true,
            // `amdgpu_ring_to_mqd_prop` memsets the whole prop and then
            // assigns the fields above; everything below is a zero it leaves
            // alone for a kernel graphics ring, written out rather than
            // defaulted so each one is a decision on the page.
            //
            // Not a TMZ queue: there is no secure-memory path.
            tmz_queue: false,
            // Ring 0 is not a high-priority graphics queue
            // (`amdgpu_gfx_is_high_priority_graphics_queue` is false for it),
            // so both priority fields stay at their normal level.
            priority: crate::amdgpu_mqd::QueuePriority::Normal,
            // The GFX11 user-queue areas. A kernel ring has no shadow, no GDS
            // backup, no CSA and no separate fence page — its fence lives in
            // the writeback slot the `WRITE_DATA` packet targets, which is not
            // this field.
            shadow_addr: 0,
            gds_bkup_addr: 0,
            csa_addr: 0,
            fence_address: 0,
        };
        let mqd = crate::amdgpu_mqd::gfx_mqd_init(&prop).map_err(|_| MqdError::BadProp)?;
        // SAFETY: identity-mapped page this context owns; `mqd` is exactly
        // MQD_DWORDS dwords and the allocation is MQD_BYTES.
        unsafe {
            for (i, dw) in mqd.iter().enumerate() {
                core::ptr::write_volatile(self.mqd.cpu_mut_ptr_at::<u32>((i * 4) as u64), *dw);
            }
        }
        self.mqd.flush().map_err(|_| MqdError::Revoked)?;
        Ok(())
    }

    /// The MES legacy-queue mapping for this context, on `pipe`/`queue`.
    ///
    /// Built from the same three addresses [`GfxContext::write_mqd`] put in
    /// the descriptor, for the reason given there. `doorbell_offset` is
    /// `ring->doorbell_index` — the dword space, not the assignment slot.
    pub fn map_legacy_args(
        &self,
        pipe: u32,
        queue: u32,
    ) -> crate::amdgpu_mes::MesMapLegacyQueueArgs {
        crate::amdgpu_mes::MesMapLegacyQueueArgs {
            pipe_id: pipe,
            queue_id: queue,
            doorbell_offset: self.ring.doorbell_index_dw(),
            mqd_addr: self.mqd_phys(),
            wptr_addr: self.wptr_phys(),
            queue_type: crate::amdgpu_mes::MesQueueType::Gfx,
        }
    }

    /// Phys address of the ring's first dword — feed this into
    /// [`build_gfx9_ring_init`].
    pub fn ring_phys(&self) -> u64 {
        self.ring.phys_addr()
    }

    /// Phys address of the fence slot — the `WRITE_DATA` target.
    pub fn fence_phys(&self) -> u64 {
        self.wb.gpu_address() + WB_FENCE_OFFSET
    }

    /// Phys address of the rptr slot — feed this into the ring init as
    /// `rptr_writeback_phys`, so the CP has somewhere to report from.
    pub fn rptr_phys(&self) -> u64 {
        self.wb.gpu_address() + WB_RPTR_OFFSET
    }

    /// Phys address of the wptr shadow — feed this into
    /// [`build_gfx11_ring_init`] as `wptr_poll_phys`.
    pub fn wptr_phys(&self) -> u64 {
        self.wb.gpu_address() + WB_WPTR_OFFSET
    }

    /// Doorbell offset for the BAR2 doorbell write that kicks the
    /// CP after [`submit_ib`].
    pub fn doorbell_offset(&self) -> u64 {
        self.ring.doorbell_offset()
    }

    /// Submit a pre-built IB (sitting somewhere in GPU-visible
    /// memory at `ib_phys`, `ib_size_dw` dwords long) and request
    /// the CP publish a fence when it retires.
    ///
    /// Layout pushed to the ring:
    ///
    /// ```text
    ///   PM4 INDIRECT_BUFFER(ib_phys, ib_size_dw, vmid=0)    — 4 dw
    ///   PM4 WRITE_DATA(fence_phys, next_seq as u32)         — 5 dw
    /// ```
    ///
    /// Total: 9 dwords per submission.
    ///
    /// # Safety
    /// Caller owns the ring exclusively for this call. Subsequent
    /// submissions to the same queue must not overlap. The ring
    /// must have been bound to the CP (`build_gfx9_ring_init`) and
    /// the CP unhalted; otherwise the doorbell write below has no
    /// effect (the packets sit in DRAM until bring-up).
    pub unsafe fn submit_ib(
        &mut self,
        ib_phys: u64,
        ib_size_dw: u32,
    ) -> Result<Fence, SubmitError> {
        self.next_seq += 1;
        let seq = self.next_seq;

        // Build INDIRECT_BUFFER + WRITE_DATA fence-publish packets
        // into a staging slice. 9 dwords total.
        let mut staging = [0u32; 9];
        {
            let mut b = Pm4Builder::new(&mut staging);
            b.indirect_buffer(ib_phys, ib_size_dw, 0)?;
            b.write_data(self.fence_phys(), seq as u32)?;
        }

        // SAFETY: caller-promised ring exclusivity.
        unsafe {
            self.ring.submit(&staging, self.ring_rptr())?;
        }
        compiler_fence(Ordering::SeqCst);

        Ok(Fence { seq })
    }

    /// Has the CP retired through (or past) `fence`?
    ///
    /// Reads the host-coherent fence buffer; comparison is "≥" so
    /// a later submission's completion implicitly retires earlier
    /// fences on the same queue (per CP ordering).
    pub fn fence_completed(&self, fence: &Fence) -> bool {
        let observed: u32 =
            // SAFETY: identity-mapped DMA backing, exclusive owner.
            unsafe { core::ptr::read_volatile(self.wb.cpu_ptr_at::<u32>(WB_FENCE_OFFSET)) };
        (observed as u64) >= fence.seq
    }

    /// Most-recently-issued fence (for diagnostics).
    pub fn last_fence_seq(&self) -> u64 {
        self.next_seq
    }
}

impl GfxContext {
    /// Test scaffolding: simulate the CP retiring through `seq` by
    /// writing the fence dword directly. Used by smokes that verify
    /// the `fence_completed` poll without a real GPU; production
    /// callers never reach for this (the CP writes the fence dword).
    pub fn set_fence_for_test(&self, seq: u32) {
        // SAFETY: identity-mapped DMA backing, exclusive owner.
        unsafe {
            core::ptr::write_volatile(self.wb.cpu_mut_ptr_at::<u32>(WB_FENCE_OFFSET), seq);
        }
    }
}

// ── GFX11 CP ring bring-up ──────────────────────────────────────────

// Register offsets from `gc_11_0_0_offset.h`, in DWORD address space — the
// `GfxWrite.addr` convention elsewhere in this file is a byte address, so
// each is shifted when emitted.
/// `regGRBM_GFX_CNTL` — dword 0x0900 on GC BASE_IDX **1**. Public because
/// [`build_gfx11_ring_init`] takes its live value as an argument, so a caller
/// has to be able to read it, and reading it from the wrong window is the
/// mistake the parameter exists to prevent.
pub const GFX11_GRBM_GFX_CNTL: u32 = 0x0900;
const GFX11_CP_RB_WPTR_DELAY: u32 = 0x0f61;
const GFX11_CP_RB0_BASE: u32 = 0x1de0;
const GFX11_CP_RB0_CNTL: u32 = 0x1de1;
const GFX11_CP_RB0_RPTR_ADDR: u32 = 0x1de3;
const GFX11_CP_RB0_RPTR_ADDR_HI: u32 = 0x1de4;
const GFX11_CP_RB_VMID: u32 = 0x1df1;
const GFX11_CP_RB0_WPTR: u32 = 0x1df4;
const GFX11_CP_RB0_WPTR_HI: u32 = 0x1df5;
const GFX11_CP_RB_DOORBELL_RANGE_LOWER: u32 = 0x1dfa;
const GFX11_CP_RB_DOORBELL_RANGE_UPPER: u32 = 0x1dfb;
const GFX11_CP_RB0_BASE_HI: u32 = 0x1e51;
const GFX11_CP_RB_WPTR_POLL_ADDR_LO: u32 = 0x1e8b;
const GFX11_CP_RB_WPTR_POLL_ADDR_HI: u32 = 0x1e8c;
const GFX11_CP_RB_DOORBELL_CONTROL: u32 = 0x1e8d;
const GFX11_CP_RB_ACTIVE: u32 = 0x1f40;

/// `CP_RB_RPTR_ADDR_HI__RB_RPTR_ADDR_HI_MASK` — the writeback address is
/// 48-bit, so its high half keeps 16 bits.
const GFX11_RPTR_ADDR_HI_MASK: u32 = 0x0000_FFFF;
/// `CP_RB_DOORBELL_RANGE_UPPER__DOORBELL_RANGE_UPPER_MASK`. Linux writes the
/// whole mask, opening the range to its maximum rather than to one entry.
const GFX11_DOORBELL_RANGE_UPPER_MASK: u32 = 0x0000_0FFC;
const GFX11_DOORBELL_RANGE_LOWER_SHIFT: u32 = 2;
/// `CP_RB_DOORBELL_RANGE_LOWER__DOORBELL_RANGE_LOWER_MASK` — **ten** bits at
/// shift 2, so a doorbell index of 0x400 or more does not fit. Linux places
/// the field with `REG_SET_FIELD`, which masks; writing the shifted index raw
/// would spill into the register's reserved bits for any index that large.
const GFX11_DOORBELL_RANGE_LOWER_MASK: u32 = 0x0000_0FFC;
const GFX11_DOORBELL_OFFSET_SHIFT: u32 = 2;
/// `CP_RB_DOORBELL_CONTROL__DOORBELL_OFFSET_MASK` — 26 bits at shift 2. Wide
/// enough that no real index overflows it, and masked anyway because that is
/// what `REG_SET_FIELD` does and the next field up is `DOORBELL_EN`.
const GFX11_DOORBELL_OFFSET_MASK: u32 = 0x0FFF_FFFC;
const GFX11_DOORBELL_EN: u32 = 1 << 30;

/// One step of a bring-up sequence: a write, or a wait the hardware needs.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum GfxStep {
    /// Write `value` to the byte address `addr`.
    Write { addr: u32, value: u32 },
    /// Wait at least `us` microseconds before continuing.
    ///
    /// Modelled rather than performed, so a sequence is a value a test can
    /// inspect. `gfx_v11_0_cp_gfx_resume`'s `mdelay(1)` is here because
    /// dropping it is invisible in review and the second `CP_RB0_CNTL` write
    /// that follows exists only because of it.
    Delay { us: u32 },
}

/// Perform a sequence's writes and its waits, in order.
///
/// [`build_gfx11_ring_init`] and [`build_gfx9_ring_init`] return values rather
/// than touching hardware, so a whole bring-up is inspectable without a GPU.
/// This is the other half: the part that executes one. It is generic over
/// [`crate::amdgpu_cp_fw::CpFwMmio`] — the same trait the CP firmware load
/// uses — so a test drives it against a recording mock, and so the byte-offset
/// addresses the sequence carries are converted to MM_INDEX's dword addresses
/// in exactly one place, the adapter, rather than once per caller.
///
/// `delay` performs a [`GfxStep::Delay`]. It is a parameter because a wait is
/// the one step a mock cannot usefully perform and the one a test must be able
/// to observe.
///
/// `gfx_v11_0_cp_gfx_resume`'s `mdelay(1)` is load-bearing: the ring-size
/// field has to settle before the second `CP_RB0_CNTL` write, and that second
/// write exists only because of the wait. Dropping the wait while keeping the
/// write looks like a working sequence and is not one, which is why
/// [`GfxStep::Delay`] is a step at all rather than a comment.
pub fn apply_gfx11_sequence<M: crate::amdgpu_cp_fw::CpFwMmio>(
    mmio: &mut M,
    seq: &Gfx11Sequence,
    delay: &mut dyn FnMut(u32),
) {
    for step in &seq.steps {
        match *step {
            GfxStep::Write { addr, value } => mmio.write(addr, value),
            GfxStep::Delay { us } => delay(us),
        }
    }
}

/// An ordered GFX11 bring-up sequence.
#[derive(Default, Debug)]
pub struct Gfx11Sequence {
    pub steps: Vec<GfxStep>,
}

impl Gfx11Sequence {
    /// Append a write to `dword_reg` in the window based at `gc_base`.
    ///
    /// Public so other blocks' bring-up sequences can be built out of the same
    /// type and executed by the same [`apply_gfx11_sequence`]. The type is
    /// named for GFX because that is where it started; it carries nothing
    /// GFX-specific.
    pub fn write(&mut self, gc_base: u32, dword_reg: u32, value: u32) {
        self.steps.push(GfxStep::Write {
            addr: gc_base + (dword_reg << 2),
            value,
        });
    }
    /// Append a wait of at least `us` microseconds.
    pub fn delay(&mut self, us: u32) {
        self.steps.push(GfxStep::Delay { us });
    }
    pub fn len(&self) -> usize {
        self.steps.len()
    }
    pub fn is_empty(&self) -> bool {
        self.steps.is_empty()
    }
    /// The value written to `dword_reg`, counting from the start. `None` if
    /// the sequence never writes it.
    pub fn first_write_to(&self, gc_base: u32, dword_reg: u32) -> Option<u32> {
        let want = gc_base + (dword_reg << 2);
        self.steps.iter().find_map(|s| match s {
            GfxStep::Write { addr, value } if *addr == want => Some(*value),
            _ => None,
        })
    }
    /// Every value written to `dword_reg`, in order.
    pub fn writes_to(&self, gc_base: u32, dword_reg: u32) -> Vec<u32> {
        let want = gc_base + (dword_reg << 2);
        self.steps
            .iter()
            .filter_map(|s| match s {
                GfxStep::Write { addr, value } if *addr == want => Some(*value),
                _ => None,
            })
            .collect()
    }
    /// Index of the first write to `dword_reg`.
    pub fn index_of_write(&self, gc_base: u32, dword_reg: u32) -> Option<usize> {
        let want = gc_base + (dword_reg << 2);
        self.steps.iter().position(|s| match s {
            GfxStep::Write { addr, .. } => *addr == want,
            _ => false,
        })
    }
}

/// `regCP_MEC_DOORBELL_RANGE_LOWER` / `_UPPER` — GC BASE_IDX **0**, unlike
/// the `CP_MEC_RS64_CNTL` below it.
pub const GFX11_CP_MEC_DOORBELL_RANGE_LOWER: u32 = 0x1DFC;
pub const GFX11_CP_MEC_DOORBELL_RANGE_UPPER: u32 = 0x1DFD;

/// `regCP_MEC_RS64_CNTL` — GC BASE_IDX **1**, dword 0x2904.
///
/// Its field layout is **identical** to `CP_MES_CNTL`'s: icache-invalidate at
/// 4, the four resets at 16..19, the four actives at 26..29, halt at 30, step
/// at 31. Two different engines, two different offsets, one layout — so a
/// copy-paste that keeps the fields and the wrong offset is invisible, which is
/// why both offsets are spelled out with their windows next to them.
pub const GFX11_CP_MEC_RS64_CNTL: u32 = 0x2904;
/// `regCP_MEC_CNTL` — the pre-RS64 form, also BASE_IDX 1.
pub const GFX11_CP_MEC_CNTL: u32 = 0x0802;

/// `CP_MEC_RS64_CNTL` fields. Same positions as `amdgpu_mes_hw`'s
/// `CP_MES_CNTL` set; see [`GFX11_CP_MEC_RS64_CNTL`].
pub const MEC_RS64_INVALIDATE_ICACHE: u32 = 1 << 4;
pub const MEC_RS64_PIPE_RESET: [u32; 4] = [1 << 16, 1 << 17, 1 << 18, 1 << 19];
pub const MEC_RS64_PIPE_ACTIVE: [u32; 4] = [1 << 26, 1 << 27, 1 << 28, 1 << 29];
pub const MEC_RS64_HALT: u32 = 1 << 30;

/// `CP_MEC_CNTL__MEC_ME1_HALT` and `..._ME2_HALT`. **ME2 is the LOWER bit**
/// — 0x1c against ME1's 0x1e — so a reader numbering them in name order gets
/// them backwards.
pub const MEC_ME1_HALT: u32 = 1 << 30;
pub const MEC_ME2_HALT: u32 = 1 << 28;

/// `gfx_v11_0_cp_compute_enable` — take the MEC pipes out of reset, or halt
/// them.
///
/// Nothing in this driver reached `CP_MEC_RS64_CNTL` before this. `cp_enable`
/// clears the halt bits in `CP_ME_CNTL`, which is the **graphics** engine's
/// register (`gfx_v11_0_cp_gfx_enable`); the MEC is an entirely separate
/// register and was never written, so the compute pipes stayed halted.
///
/// On RS64 — which every GFX11 part with a 2.0 PFP header is, Phoenix
/// included — eleven fields move together, and the inversion is the thing to
/// get right: enabling **clears** icache-invalidate and the four resets and
/// sets the four actives, and halting does the reverse. A read-modify-write,
/// unlike `mes_v11_0_enable`'s second write, because `cp_compute_enable` keeps
/// the live value in `data` throughout.
///
/// `enable_kiq` is `adev->enable_mes_kiq`, and it is consulted **only** on the
/// non-RS64 path: there, ME2 is left halted when the MES owns the KIQ. The
/// RS64 path moves all four pipes regardless.
///
/// Returns the value to write; the `udelay(50)` that follows it in Linux is
/// the caller's, as [`MEC_ENABLE_DELAY_US`].
pub fn cp_compute_enable_value(live: u32, rs64: bool, enable: bool, enable_kiq: bool) -> u32 {
    if rs64 {
        let mut data = live;
        let reset_and_invalidate =
            MEC_RS64_INVALIDATE_ICACHE | MEC_RS64_PIPE_RESET.iter().fold(0, |a, b| a | b);
        let actives = MEC_RS64_PIPE_ACTIVE.iter().fold(0, |a, b| a | b);
        if enable {
            data &= !(reset_and_invalidate | MEC_RS64_HALT);
            data |= actives;
        } else {
            data |= reset_and_invalidate | MEC_RS64_HALT;
            data &= !actives;
        }
        data
    } else {
        let mut data = live;
        if enable {
            data &= !MEC_ME1_HALT;
            // Only when the MES does not own the KIQ. With MES KIQ enabled,
            // ME2 stays halted and the scheduler drives it.
            if !enable_kiq {
                data &= !MEC_ME2_HALT;
            }
        } else {
            data |= MEC_ME1_HALT | MEC_ME2_HALT;
        }
        data
    }
}

/// `udelay(50)` at the end of `gfx_v11_0_cp_compute_enable`.
pub const MEC_ENABLE_DELAY_US: u32 = 50;

/// `gfx_v11_0_cp_set_doorbell_range` — the doorbell windows the CP honours.
///
/// Four registers, and the pairs are in **different** GC windows: the RB pair
/// is window 0 at 0x1dfa/0x1dfb and so is the MEC pair at 0x1dfc/0x1dfd, while
/// `CP_MEC_RS64_CNTL` beside them is window 1.
///
/// Each value is `(assignment_index * 2) << 2` — the doorbell index doubled
/// into the dword space, then placed at the field's shift of 2. Both of those
/// factors are easy to lose, and losing either puts the window somewhere else
/// entirely.
///
/// Linux writes these raw rather than through `REG_SET_FIELD`, unlike
/// `gfx_v11_0_cp_gfx_set_doorbell` two functions away. The field is ten bits at
/// shift 2 and all four Phoenix values fit it, so masking is a no-op on real
/// input; it is applied anyway, because a value outside a field is never
/// intended and the assignment table is the kind of thing that grows.
pub fn build_cp_set_doorbell_range(gc_base_idx0: u32) -> Gfx11Sequence {
    use crate::amdgpu_ring::doorbell_assignment as db;
    let mut seq = Gfx11Sequence::default();
    let place = |index: u16| ((u32::from(index) * 2) << 2) & GFX11_DOORBELL_RANGE_LOWER_MASK;
    seq.write(
        gc_base_idx0,
        GFX11_CP_RB_DOORBELL_RANGE_LOWER,
        place(db::GFX_RING0),
    );
    seq.write(
        gc_base_idx0,
        GFX11_CP_RB_DOORBELL_RANGE_UPPER,
        place(db::GFX_USERQUEUE_END),
    );
    seq.write(
        gc_base_idx0,
        GFX11_CP_MEC_DOORBELL_RANGE_LOWER,
        place(db::KIQ),
    );
    seq.write(
        gc_base_idx0,
        GFX11_CP_MEC_DOORBELL_RANGE_UPPER,
        place(db::USERQUEUE_END),
    );
    seq
}

/// `gfx_v11_0_cp_gfx_resume` for graphics ring 0 on pipe 0 —
/// the register sequence that points the GFX11 command processor at a ring.
///
/// This is NOT the GFX9 sequence in [`build_gfx9_ring_init`]: GFX11 reaches
/// the same registers through different offsets and in a different order, and
/// adds the write-pointer poll address and `CP_RB_ACTIVE` that GFX9 has no
/// equivalent of.
///
/// # This is the NON-async path, and the driver carries pieces of both
///
/// `gfx_v11_0_cp_resume` forks on the `amdgpu_async_gfx_ring` module
/// parameter, and the two arms bring a graphics ring up in different ways:
///
/// ```text
///   async_gfx_ring = 0        async_gfx_ring = 1   (Linux's DEFAULT)
///   ------------------        --------------------------------------
///   cp_gfx_resume             cp_async_gfx_ring_resume
///     CP_RB0_* registers        kgq_init_queue      -> the MQD
///     cp_gfx_set_doorbell       amdgpu_gfx_enable_kgq -> MES ADD_QUEUE
///     cp_gfx_start                                     (or KIQ MAP_QUEUES)
///                               cp_gfx_start
/// ```
///
/// **This function is the left column, and the left column is NOT the arm this
/// driver targets.** `amdgpu_async_gfx_ring` defaults to 1, so the right
/// column is what Linux runs on a stock Phoenix, and it is the arm
/// [`crate::amdgpu_bringup::CP_RESUME_ASYNC`] plans. The MQD
/// ([`crate::amdgpu_mqd::gfx_mqd_init`]), the legacy-queue mapping
/// ([`crate::amdgpu_mes::build_map_legacy_queue`]) and
/// `GfxContext::map_legacy_args` are the right column.
///
/// This arm is kept rather than deleted because it is the shorter path to a
/// first submission — it needs no MES at all — and so is the better thing to
/// reach for if the scheduler turns out to be the part that does not come up.
/// But it is the fallback, and a caller choosing it is choosing to diverge
/// from what the firmware is usually exercised against. Pick one arm; do not
/// interleave them.
///
/// They disagree on the doorbell, which is the trap:
///
/// * Left: the per-queue doorbell comes from `CP_RB_DOORBELL_CONTROL`, written
///   here, and `CP_RB_DOORBELL_RANGE_UPPER` is set to the field's full mask.
/// * Right: the per-queue doorbell comes from the MQD's
///   `cp_hqd_pq_doorbell_control`, and the ranges are whatever
///   [`build_cp_set_doorbell_range`] left — `gfx_v11_0_cp_gfx_set_doorbell` is
///   reached only from `cp_gfx_resume` and so never runs on the async arm.
///
/// So on the async arm the full-mask `RANGE_UPPER` this function writes never
/// happens, and `(GFX_USERQUEUE_END * 2) << 2` stands instead. Running both
/// arms would write the ring's address into the CP registers *and* hand the
/// scheduler a descriptor pointing at the same ring, with two doorbell
/// configurations layered.
///
/// `cp_gfx_start`'s clear-state preamble
/// ([`crate::amdgpu_clearstate::build_preamble`]) is common to both.
///
/// `gfx_v11_0_cp_gfx_switch_pipe` reads `GRBM_GFX_CNTL` and sets its PIPEID
/// field. Read-modify-write needs the live value, which a sequence cannot
/// carry, so `grbm_gfx_cntl` is passed in — the caller reads it once.
///
/// `GRBM_GFX_CNTL` is also the one register here in GC base window **1**
/// (BASE_IDX 1); everything else is window 0. Both windows are therefore
/// parameters, because a single `gc_base` silently puts the pipe select on
/// whatever register sits at that offset in the other window.
///
/// LINUX-GAP: ring 1 on pipe 1 is not emitted. Linux brings it up when
/// `num_gfx_rings > 1`; one ring is enough to submit, and a second doubles the
/// bring-up surface for no gain until the first works.
///
/// `gfx_v11_0_cp_gfx_start` is deliberately not part of this: it writes a PM4
/// `CONTEXT_CONTROL` / `CLEAR_STATE` preamble INTO the ring and rings the
/// doorbell, which needs a live ring object rather than a register list. That
/// preamble is [`crate::amdgpu_clearstate::build_preamble`], and a caller runs
/// it after this sequence has been applied.
#[allow(clippy::too_many_arguments)]
pub fn build_gfx11_ring_init(
    gc_base: u32,
    // `gc_base_1` is GC base window 1, where `GRBM_GFX_CNTL` lives. Every
    // other register in this sequence is BASE_IDX 0 and uses `gc_base`.
    // Passing `gc_base` for both would put the pipe select on an unrelated
    // register — a mistake this parameter exists to make visible.
    gc_base_1: u32,
    grbm_gfx_cntl: u32,
    ring_phys: u64,
    ring_size_bytes: u64,
    // `ring->doorbell_index` — the DWORD index space, twice the
    // `AMDGPU_NAVI10_DOORBELL_*` assignment value. `Ring::doorbell_index_dw`
    // returns it; `Ring::queue_idx` is the other space and would halve both
    // the control offset and the range.
    doorbell_idx: u32,
    use_doorbell: bool,
    rptr_writeback_phys: u64,
    wptr_poll_phys: u64,
) -> Result<Gfx11Sequence, GfxError> {
    // `order_base_2(ring_size / 8)` underflows below 8 bytes, and a
    // non-power-of-two size cannot be described by a log2 field.
    if ring_size_bytes < 8 || !ring_size_bytes.is_power_of_two() {
        return Err(GfxError::BadRingSize);
    }
    // The base register holds the address shifted right by 8.
    if ring_phys & 0xFF != 0 {
        return Err(GfxError::UnalignedRingPhys);
    }
    if rptr_writeback_phys & 0x7 != 0 {
        return Err(GfxError::UnalignedRptrWriteback);
    }

    let mut seq = Gfx11Sequence::default();

    // The write-pointer delay and the ring's VMID, both to zero.
    seq.write(gc_base, GFX11_CP_RB_WPTR_DELAY, 0);
    seq.write(gc_base, GFX11_CP_RB_VMID, 0);

    // Select pipe 0. Read-modify-write of the caller's live value: PIPEID is
    // bits 1:0, and pipe 0 means clearing them.
    //
    // `GRBM_GFX_CNTL` is BASE_IDX **1**, so it is addressed from the second
    // GC window. This was emitted against `gc_base` when the sequence was
    // first written; the two windows are different base addresses and the
    // write would have landed on whatever register sits at that offset in
    // window 0.
    let pipe0 = grbm_gfx_cntl & !0x3;
    seq.write(gc_base_1, GFX11_GRBM_GFX_CNTL, pipe0);

    // `rb_bufsz = order_base_2(ring_size / 8)`.
    //
    // Note this is spelled differently from the MQD's
    // `order_base_2(queue_size / 4) - 1` and means the SAME number — log2 of
    // a quarter is one more than log2 of an eighth. Transcribing one in place
    // of the other produces a ring the hardware believes is twice or half its
    // real size, which is why both are written out as Linux writes them
    // rather than factored into a shared helper.
    let rb_bufsz = (ring_size_bytes / 8).trailing_zeros();
    let cntl = rb_bufsz | (rb_bufsz.wrapping_sub(2) << 8);
    seq.write(gc_base, GFX11_CP_RB0_CNTL, cntl);

    // Write pointer to zero.
    seq.write(gc_base, GFX11_CP_RB0_WPTR, 0);
    seq.write(gc_base, GFX11_CP_RB0_WPTR_HI, 0);

    // Read-pointer writeback, high half masked to 16 bits.
    seq.write(gc_base, GFX11_CP_RB0_RPTR_ADDR, rptr_writeback_phys as u32);
    seq.write(
        gc_base,
        GFX11_CP_RB0_RPTR_ADDR_HI,
        ((rptr_writeback_phys >> 32) as u32) & GFX11_RPTR_ADDR_HI_MASK,
    );

    // Where the CP polls for the host's write pointer. GFX9 has no equivalent.
    seq.write(
        gc_base,
        GFX11_CP_RB_WPTR_POLL_ADDR_LO,
        wptr_poll_phys as u32,
    );
    seq.write(
        gc_base,
        GFX11_CP_RB_WPTR_POLL_ADDR_HI,
        (wptr_poll_phys >> 32) as u32,
    );

    // `mdelay(1)` and then CP_RB0_CNTL AGAIN, with the same value. Linux does
    // this deliberately; the second write latches the configuration after the
    // addresses are in place. Dropping it looks like removing a redundant
    // line.
    seq.delay(1000);
    seq.write(gc_base, GFX11_CP_RB0_CNTL, cntl);

    // The ring base, shifted right by 8.
    let rb_addr = ring_phys >> 8;
    seq.write(gc_base, GFX11_CP_RB0_BASE, rb_addr as u32);
    seq.write(gc_base, GFX11_CP_RB0_BASE_HI, (rb_addr >> 32) as u32);

    // The ring is live.
    seq.write(gc_base, GFX11_CP_RB_ACTIVE, 1);

    // `gfx_v11_0_cp_gfx_set_doorbell`. The control register is a
    // read-modify-write in Linux; its reset value is zero and nothing earlier
    // in this sequence touches it, so composing from zero is the same result.
    let mut doorbell = 0u32;
    if use_doorbell {
        doorbell |= (doorbell_idx << GFX11_DOORBELL_OFFSET_SHIFT) & GFX11_DOORBELL_OFFSET_MASK;
        doorbell |= GFX11_DOORBELL_EN;
    }
    seq.write(gc_base, GFX11_CP_RB_DOORBELL_CONTROL, doorbell);
    seq.write(
        gc_base,
        GFX11_CP_RB_DOORBELL_RANGE_LOWER,
        (doorbell_idx << GFX11_DOORBELL_RANGE_LOWER_SHIFT) & GFX11_DOORBELL_RANGE_LOWER_MASK,
    );
    // Linux writes the whole mask here, not `index + 1` — the range is opened
    // to its maximum. The GFX9 sequence in this file writes `index + 1`,
    // which is that era's convention and not this one's.
    seq.write(
        gc_base,
        GFX11_CP_RB_DOORBELL_RANGE_UPPER,
        GFX11_DOORBELL_RANGE_UPPER_MASK,
    );

    Ok(seq)
}

// ── Ring test ──────────────────────────────────────────────────────

/// `regSCRATCH_REG0` — dword 0x2040 on GC BASE_IDX **1**.
///
/// The ring test's whole mechanism: the host writes a sentinel here, the ring
/// carries a packet that overwrites it, and the host polls for the new value.
/// If the second value appears, the command processor fetched from the ring,
/// executed a packet and reached a register — which is the only evidence that
/// any of the bring-up above worked.
pub const GFX11_SCRATCH_REG0: u32 = 0x2040;

/// `0xCAFEDEAD` — what the host writes before submitting.
///
/// It matters that this is not zero and not the value the packet writes: a
/// register that reads back the expected value because it was never written,
/// or because the register does not exist and reads as all-ones, must not look
/// like a pass.
pub const RING_TEST_SEED: u32 = 0xCAFE_DEAD;
/// `0xDEADBEEF` — what the packet writes and the host polls for.
pub const RING_TEST_EXPECT: u32 = 0xDEAD_BEEF;

/// `gfx_v11_0_ring_test_ring`'s packet: set `SCRATCH_REG0` to
/// [`RING_TEST_EXPECT`].
///
/// Three dwords — `PACKET3(SET_UCONFIG_REG, 1)`, the register's offset within
/// the UCONFIG aperture, and the value.
///
/// **The offset is base-dependent, and that is the trap.** Linux writes
/// `SOC15_REG_OFFSET(GC, 0, regSCRATCH_REG0) - PACKET3_SET_UCONFIG_REG_START`:
/// the register's *resolved* dword address minus the aperture base, both in the
/// same absolute space. `regSCRATCH_REG0` alone is 0x2040 and means nothing to
/// the CP. With GC BASE_IDX 1 at 0xA000 the resolved address is 0xC040 and the
/// packet carries 0x40 — the same shape as the tile-steering register in
/// [`crate::amdgpu_clearstate::build_preamble`], and the same reason this takes
/// a base rather than a constant.
///
/// Returns `None` when the resolved address falls outside
/// `[SET_UCONFIG_REG_START, SET_UCONFIG_REG_END)`. Outside that range the
/// subtraction still produces a number, and the packet would name some other
/// register entirely — so a bad base is a refusal rather than a write to an
/// address nobody chose.
///
/// Linux reserves **5** dwords for a 3-dword packet. That is not padding
/// inside the packet: `amdgpu_ring_commit` pads the *ring* up to the engine's
/// fetch granule, which for every GFX11 ring is `align_mask = 0xff` — 256
/// dwords. The reservation just has to cover the packet plus whatever that
/// padding adds. [`crate::amdgpu_ring::Ring`] has the alignment helper; the
/// packet itself is exactly these three dwords.
pub fn build_ring_test_packet(gc_base_idx1: u32) -> Option<[u32; 3]> {
    use crate::amdgpu_pm4_defs as pm4;
    let resolved = gc_base_idx1.checked_add(GFX11_SCRATCH_REG0)?;
    if !(pm4::PACKET3_SET_UCONFIG_REG_START..pm4::PACKET3_SET_UCONFIG_REG_END).contains(&resolved) {
        return None;
    }
    Some([
        pm4::packet3(pm4::PACKET3_SET_UCONFIG_REG, 1),
        resolved - pm4::PACKET3_SET_UCONFIG_REG_START,
        RING_TEST_EXPECT,
    ])
}

/// The resolved dword address of `SCRATCH_REG0`, for the host-side write and
/// poll that bracket the packet.
///
/// Separate from [`build_ring_test_packet`] because the host reaches the
/// register directly through MM_INDEX while the CP reaches it through the
/// aperture-relative offset in the packet — two different addressings of one
/// register, and conflating them is how the poll ends up watching something
/// the packet never wrote.
pub fn ring_test_scratch_dword(gc_base_idx1: u32) -> Option<u32> {
    gc_base_idx1.checked_add(GFX11_SCRATCH_REG0)
}

// ── Compute queue context ──────────────────────────────────────────

/// Why [`ComputeContext::new`] or [`ComputeContext::write_mqd`] refused.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum ComputeCtxError {
    /// Allocation failed.
    NoMemory,
    /// `Ring::new` refused.
    Ring(RingError),
    /// `compute_mqd_init` rejected the derived properties.
    BadProp,
    /// The (mec, pipe, queue) coordinate is outside what the MEC has.
    BadCoordinate,
    Revoked,
}

impl From<RingError> for ComputeCtxError {
    fn from(e: RingError) -> Self {
        ComputeCtxError::Ring(e)
    }
}

/// Per-queue compute submission context: ring, writeback page, queue
/// descriptor and end-of-pipe buffer.
///
/// The compute side had no owner. [`crate::amdgpu_compute::ComputeQueue`] is
/// bookkeeping — it records an `(me, pipe, queue)` coordinate and an
/// `mqd_phys` some caller supplies — so nothing allocated the ring, the
/// descriptor or the EOP buffer, exactly as nothing allocated the graphics
/// descriptor before [`GfxContext`] took it on.
#[derive(Debug)]
pub struct ComputeContext {
    ring: Ring,
    wb: Memory,
    mqd: Memory,
    /// End-of-pipe buffer. Linux allocates **one** region for every compute
    /// ring and carves it at `ring_id * GFX11_MEC_HPD_SIZE`; one per context
    /// here, because a context owns its own pages and the carve is only a
    /// consequence of the shared allocation.
    eop: Memory,
    /// `ring->me`, which is **`mec + 1`** — `gfx_v11_0_compute_ring_init`
    /// comments "mec0 is me1". The graphics ME is 0, so the first MEC's queues
    /// report 1, and a coordinate built with `me = mec` names the graphics
    /// engine's pipe instead.
    me: u32,
    pipe: u32,
    queue: u32,
    /// Next sequence number to publish, as on [`GfxContext`].
    next_seq: u64,
}

/// `v11_compute_mqd` is 512 dwords, like the graphics image.
pub const COMPUTE_MQD_BYTES: usize = crate::amdgpu_mqd::COMPUTE_MQD_DWORDS * 4;

impl ComputeContext {
    pub(crate) fn diagnose(&self) {
        diagnose_queue("compute", &self.ring, &self.wb, &self.mqd, self.next_seq);
    }
    /// Boot proof through the production GC11 padded publication path.
    /// # Safety
    /// Exclusive initialized queue, owned IB and BAR2 under current authority.
    pub(crate) unsafe fn submit_gc11_probe(
        &mut self,
        ib: u64,
        dwords: u32,
        bar2: &narf_driver_runtime::MmioRegion,
    ) -> Result<Fence, SubmitError> {
        self.next_seq += 1;
        let seq = self.next_seq;
        let mut packet = [0; 4];
        let mut builder = Pm4Builder::new(&mut packet);
        builder.indirect_buffer_valid(ib, dwords, 0)?;
        let mut words = packet.to_vec();
        words.extend(crate::amdgpu_gfx11_submit::release_mem_fence(
            self.fence_phys(),
            seq as u32,
        ));
        // SAFETY: forwarded queue, IB lifetime and authority contract.
        unsafe { self.emit_packets(&words, bar2) }?;
        Ok(Fence { seq })
    }
    pub(crate) fn uses_vram(&self) -> bool {
        self.ring.is_vram() && self.wb.is_vram() && self.mqd.is_vram() && self.eop.is_vram()
    }
    /// Emit an already encoded kernel frame and publish its write pointer.
    /// # Safety
    /// Caller exclusively owns this verified queue, keeps GFX powered,
    /// invokes current device authority and supplies its permanent BAR2 map.
    pub(crate) unsafe fn emit_packets(
        &mut self,
        words: &[u32],
        bar2: &narf_driver_runtime::MmioRegion,
    ) -> Result<(), RingError> {
        // SAFETY: forwarded queue ownership; read pointer is this queue's
        // own coherent writeback. Full-ring refusal leaves its wptr intact.
        let pad = (256 - ((self.ring.wptr() + words.len() as u64) & 255)) & 255;
        // gfx_v11_ring_insert_nop; align_mask 0xff on both GC11 queues.
        // Only the NOP header is written: its count covers the padding
        // body, which the CP skips without decoding, so the body dwords
        // are never stored (and no frame Vec is allocated per job).
        let nop_header = (pad != 0).then(|| {
            if pad == 1 {
                crate::amdgpu_ring::NOP_DW
            } else {
                crate::amdgpu_pm4_defs::packet3(crate::amdgpu_pm4_defs::PACKET3_NOP, pad as u32 - 2)
            }
        });
        let total_dw = words.len() + pad as usize;
        // SAFETY: exclusive verified queue and current authority as above;
        // one space check covers payload and padding before any wptr advance.
        unsafe {
            // No partial advance if the consumer has not freed enough room.
            let consumer = gc11_read_pointer(
                self.ring.wptr(),
                self.ring_rptr() as u32,
                self.ring.capacity_dw(),
            )
            .ok_or(RingError::Full)?;
            gc11_admit(
                self.ring.wptr(),
                consumer,
                self.ring.capacity_dw(),
                total_dw,
            )?;
            self.ring
                .submit_padded(words, nop_header, total_dw, consumer)?;
            self.commit(bar2);
        }
        Ok(())
    }
    /// Allocate a compute context for ring `ring_id` on `(mec, pipe, queue)`.
    ///
    /// `ring_id` picks the doorbell: `AMDGPU_NAVI10_DOORBELL_MEC_RING0 +
    /// ring_id`, which is the assignment-enum space [`Ring::new`] takes.
    pub fn new(ring_id: u32, mec: u32, pipe: u32, queue: u32) -> Result<Self, ComputeCtxError> {
        Self::new_with_allocator(ring_id, mec, pipe, queue, &Allocator::Coherent)
    }
    pub(crate) fn new_with_allocator(
        ring_id: u32,
        mec: u32,
        pipe: u32,
        queue: u32,
        allocator: &Allocator,
    ) -> Result<Self, ComputeCtxError> {
        Self::new_sized(
            ring_id,
            mec,
            pipe,
            queue,
            allocator,
            crate::amdgpu_ring::RING_SIZE_DW,
        )
    }
    pub(crate) fn new_gc11(
        ring_id: u32,
        mec: u32,
        pipe: u32,
        queue: u32,
        allocator: &Allocator,
    ) -> Result<Self, ComputeCtxError> {
        Self::new_sized(
            ring_id,
            mec,
            pipe,
            queue,
            allocator,
            crate::amdgpu_ring::GC11_RING_SIZE_DW,
        )
    }
    fn new_sized(
        ring_id: u32,
        mec: u32,
        pipe: u32,
        queue: u32,
        allocator: &Allocator,
        capacity_dw: usize,
    ) -> Result<Self, ComputeCtxError> {
        use crate::amdgpu_ring::doorbell_assignment as db;
        // The assignment table is 16-bit and the MEC block is small; a
        // ring_id that walks off it would collide with another engine's
        // doorbell rather than fail.
        let slot = u32::from(db::MEC_RING0)
            .checked_add(ring_id)
            .filter(|s| *s < u32::from(db::USERQUEUE_END))
            .ok_or(ComputeCtxError::BadCoordinate)?;

        // A compute doorbell carries the dword wptr as a quadword, the same
        // protocol the GFX ring and the MES use.
        let ring = Ring::new_sized(
            slot as u16,
            crate::amdgpu_ring::DoorbellKind::Gfx,
            allocator,
            capacity_dw,
        )?;
        let wb = allocator
            .allocate(WB_BYTES)
            .map_err(|_| ComputeCtxError::NoMemory)?;
        let mqd = allocator
            .allocate(COMPUTE_MQD_BYTES)
            .map_err(|_| ComputeCtxError::NoMemory)?;
        let eop = allocator
            .allocate(crate::amdgpu_mqd::MEC_HPD_BYTES as usize)
            .map_err(|_| ComputeCtxError::NoMemory)?;
        // SAFETY: identity-mapped DMA pages this context owns.
        unsafe {
            for offset in (0..WB_BYTES as u64).step_by(8) {
                core::ptr::write_volatile(wb.cpu_mut_ptr_at::<u64>(offset), 0);
            }
            for offset in (0..COMPUTE_MQD_BYTES as u64).step_by(8) {
                core::ptr::write_volatile(mqd.cpu_mut_ptr_at::<u64>(offset), 0);
            }
            for offset in (0..crate::amdgpu_mqd::MEC_HPD_BYTES).step_by(8) {
                core::ptr::write_volatile(eop.cpu_mut_ptr_at::<u64>(offset), 0);
            }
        }
        Ok(Self {
            ring,
            wb,
            mqd,
            eop,
            // mec0 is me1.
            me: mec + 1,
            pipe,
            queue,
            next_seq: 0,
        })
    }

    pub fn ring_phys(&self) -> u64 {
        self.ring.phys_addr()
    }
    pub fn mqd_phys(&self) -> u64 {
        self.mqd.gpu_address()
    }
    pub fn eop_phys(&self) -> u64 {
        self.eop.gpu_address()
    }
    pub fn rptr_phys(&self) -> u64 {
        self.wb.gpu_address() + WB_RPTR_OFFSET
    }
    pub fn wptr_phys(&self) -> u64 {
        self.wb.gpu_address() + WB_WPTR_OFFSET
    }
    pub fn fence_phys(&self) -> u64 {
        self.wb.gpu_address() + WB_FENCE_OFFSET
    }
    /// `(me, pipe, queue)` — with `me` already `mec + 1`.
    pub fn coordinate(&self) -> (u32, u32, u32) {
        (self.me, self.pipe, self.queue)
    }
    pub fn doorbell_index_dw(&self) -> u32 {
        self.ring.doorbell_index_dw()
    }
    pub fn doorbell_offset(&self) -> u64 {
        self.ring.doorbell_offset()
    }

    /// One dword of the descriptor, by its `v11_compute_mqd` index.
    pub fn mqd_dword(&self, index: usize) -> u32 {
        if index >= crate::amdgpu_mqd::COMPUTE_MQD_DWORDS {
            return 0;
        }
        // SAFETY: identity-mapped page this context owns, index bounded above.
        unsafe { core::ptr::read_volatile(self.mqd.cpu_ptr_at::<u32>((index * 4) as u64)) }
    }

    /// Build this queue's descriptor from the context's own addresses and
    /// write it into the page the firmware reads.
    ///
    /// No [`crate::amdgpu_mqd::MqdProp`] parameter, for the reason
    /// [`GfxContext::write_mqd`] has none: the addresses appear in the
    /// descriptor, the mapping packet and (on the KIQ path) the HQD registers,
    /// and a caller filling them separately can fill them differently.
    pub fn write_mqd(&self) -> Result<(), ComputeCtxError> {
        let prop = MqdProp {
            mqd_gpu_addr: self.mqd_phys(),
            hqd_base_gpu_addr: self.ring_phys(),
            rptr_gpu_addr: self.rptr_phys(),
            wptr_gpu_addr: self.wptr_phys(),
            queue_size: self.ring.capacity_dw() as u64 * 4,
            doorbell_index: self.ring.doorbell_index_dw(),
            use_doorbell: true,
            kernel_queue: true,
            tmz_queue: false,
            // Ring 0 is not a high-priority compute queue, so neither
            // priority field is raised.
            priority: crate::amdgpu_mqd::QueuePriority::Normal,
            shadow_addr: 0,
            gds_bkup_addr: 0,
            csa_addr: 0,
            fence_address: 0,
        };
        let mqd = crate::amdgpu_mqd::compute_mqd_init(&prop, self.eop_phys())
            .map_err(|_| ComputeCtxError::BadProp)?;
        // SAFETY: identity-mapped page this context owns; `mqd` is exactly
        // COMPUTE_MQD_DWORDS dwords and the allocation is COMPUTE_MQD_BYTES.
        unsafe {
            for (i, dw) in mqd.iter().enumerate() {
                core::ptr::write_volatile(self.mqd.cpu_mut_ptr_at::<u32>((i * 4) as u64), *dw);
            }
        }
        self.mqd.flush().map_err(|_| ComputeCtxError::Revoked)?;
        Ok(())
    }

    /// `amdgpu_gfx_mqd_reset_restore`: the descriptor as it was before the
    /// queue ran, and an empty ring.
    ///
    /// # Safety
    /// The queue is unmapped and the MEC runs nothing of it.
    pub(crate) unsafe fn restore(&mut self) -> Result<(), ComputeCtxError> {
        self.write_mqd()?;
        // SAFETY: forwarded; the slots are this context's own.
        unsafe {
            self.ring.clear();
            core::ptr::write_volatile(self.wb.cpu_mut_ptr_at::<u32>(WB_RPTR_OFFSET), 0);
            core::ptr::write_volatile(self.wb.cpu_mut_ptr_at::<u64>(WB_WPTR_OFFSET), 0);
        }
        self.wb.flush().map_err(|_| ComputeCtxError::Revoked)
    }

    /// The MES legacy-queue mapping for this compute queue.
    ///
    /// `queue_type` is `Compute`, not `Gfx` — the scheduler places the queue
    /// on a MEC pipe from that field, and the graphics value would send it to
    /// the wrong engine with an otherwise valid-looking packet.
    pub fn map_legacy_args(&self) -> crate::amdgpu_mes::MesMapLegacyQueueArgs {
        crate::amdgpu_mes::MesMapLegacyQueueArgs {
            pipe_id: self.pipe,
            queue_id: self.queue,
            doorbell_offset: self.ring.doorbell_index_dw(),
            mqd_addr: self.mqd_phys(),
            wptr_addr: self.wptr_phys(),
            queue_type: crate::amdgpu_mes::MesQueueType::Compute,
        }
    }

    /// How far the MEC has consumed this ring, read back from the writeback
    /// page. Mirrors [`GfxContext::ring_rptr`]: before the engine has run it
    /// reads 0, which makes the ring behave as write-once.
    pub fn ring_rptr(&self) -> u64 {
        // SAFETY: identity-mapped DMA-coherent page owned by this context;
        // the slot is within it and the MEC only ever writes this dword.
        let rptr: u32 =
            unsafe { core::ptr::read_volatile(self.wb.cpu_ptr_at::<u32>(WB_RPTR_OFFSET)) };
        u64::from(rptr)
    }

    /// Publish the host write pointer to the shadow the MEC polls, then ring
    /// the doorbell. Mirrors [`GfxContext::commit`].
    ///
    /// # Safety
    /// `bar2` must map the doorbell window of this GPU, and the caller owns
    /// the doorbell range for this queue.
    pub unsafe fn commit(&self, bar2: &narf_driver_runtime::MmioRegion) {
        let payload = self.ring.doorbell_payload();
        // SAFETY: identity-mapped page this context owns; one aligned 64-bit
        // store, matching Linux's atomic64.
        unsafe {
            core::ptr::write_volatile(self.wb.cpu_mut_ptr_at::<u64>(WB_WPTR_OFFSET), payload);
        }
        // The shadow has to be visible before the doorbell announces it.
        compiler_fence(Ordering::SeqCst);
        // SAFETY: caller-asserted doorbell ownership.
        unsafe { self.ring.ring_doorbell(bar2) };
    }

    /// Submit a pre-built IB and request the MEC publish a fence when it
    /// retires. Same 9-dword layout as [`GfxContext::submit_ib`]
    /// (`INDIRECT_BUFFER` + `WRITE_DATA`), so one IB-test shape covers both
    /// kernel rings.
    ///
    /// # Safety
    /// Caller owns the ring exclusively for this call. Subsequent
    /// submissions to the same queue must not overlap. The ring must have
    /// been mapped through MES and the MEC unhalted; otherwise the doorbell
    /// write in [`ComputeContext::commit`] has no effect.
    pub unsafe fn submit_ib(
        &mut self,
        ib_phys: u64,
        ib_size_dw: u32,
    ) -> Result<Fence, SubmitError> {
        self.next_seq += 1;
        let seq = self.next_seq;

        let mut staging = [0u32; 9];
        {
            let mut b = Pm4Builder::new(&mut staging);
            // gfx_v11_0_ring_emit_ib_compute requires INDIRECT_BUFFER_VALID.
            b.indirect_buffer_valid(ib_phys, ib_size_dw, 0)?;
            b.write_data(self.fence_phys(), seq as u32)?;
        }

        // SAFETY: caller-promised ring exclusivity.
        unsafe {
            self.ring.submit(&staging, self.ring_rptr())?;
        }
        compiler_fence(Ordering::SeqCst);

        Ok(Fence { seq })
    }

    /// Has the MEC retired through (or past) `fence`? Mirrors
    /// [`GfxContext::fence_completed`].
    pub fn fence_completed(&self, fence: &Fence) -> bool {
        let observed: u32 =
            // SAFETY: identity-mapped DMA backing, exclusive owner.
            unsafe { core::ptr::read_volatile(self.wb.cpu_ptr_at::<u32>(WB_FENCE_OFFSET)) };
        (observed as u64) >= fence.seq
    }

    /// Most-recently-issued fence (for diagnostics).
    pub fn last_fence_seq(&self) -> u64 {
        self.next_seq
    }
}

impl ComputeContext {
    /// Test scaffolding: simulate the MEC retiring through `seq` by
    /// writing the fence dword directly. Mirrors
    /// [`GfxContext::set_fence_for_test`]; production callers never reach
    /// for this (the MEC writes the fence dword).
    pub fn set_fence_for_test(&self, seq: u32) {
        // SAFETY: identity-mapped DMA backing, exclusive owner.
        unsafe {
            core::ptr::write_volatile(self.wb.cpu_mut_ptr_at::<u32>(WB_FENCE_OFFSET), seq);
        }
    }
}

#[cfg(feature = "kernel-test")]
mod compute_boot_tests {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    fn compute_boot_ib_carries_valid_and_preserves_its_address_and_length() -> TestResult {
        let mut queue = ComputeContext::new(0, 0, 0, 0).unwrap();
        // SAFETY: inert fixture; no physical engine can fetch the allocated ring.
        let fence = unsafe { queue.submit_ib(0x12_3456_7800, 17) }.unwrap();
        // SAFETY: the queue owns the ring and these four written dwords.
        let packet = unsafe { core::array::from_fn::<_, 4, _>(|i| queue.ring.peek(i as u64)) };
        assert_eq!(packet, [0xc0023f00, 0x3456_7800, 0x12, (1 << 23) | 17]);
        assert!(!queue.fence_completed(&fence));
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/gpu/phoenix-boot",
        compute_boot_ib_carries_valid_and_preserves_its_address_and_length
    );
}
#[cfg(feature = "kernel-test")]
mod boot_probe_tests {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};
    fn gc11_startup_has_linux_headroom_and_scratch_proof() -> TestResult {
        let barbuf =
            crate::amdgpu_dma::alloc_coherent(4096, narf_driver_runtime::DomainId::DRIVER_2)
                .unwrap();
        let bar = narf_driver_runtime::MmioRegion {
            phys: narf_memory::PhysAddr::new(0),
            virt: barbuf.cpu_ptr_at::<u8>(0) as u64,
            len: barbuf.len() as u64,
            kind: narf_bus::BarKind::Mmio64 {
                prefetchable: false,
            },
        };
        let mut gfx = GfxContext::new_gc11(
            crate::amdgpu_ring::doorbell_assignment::GFX_RING0,
            &Allocator::Coherent,
        )
        .unwrap();
        let compute = ComputeContext::new_gc11(0, 0, 0, 0, &Allocator::Coherent).unwrap();
        gfx.write_mqd().unwrap();
        compute.write_mqd().unwrap();
        // Linux max_dw1024 * hw_submissions2 =2048 DWORDs. Descriptor sizes
        // must describe the allocated capacity rather than the old constant.
        assert_eq!(gfx.ring.capacity_dw(), 2048);
        assert_eq!(compute.ring.capacity_dw(), 2048);
        assert_eq!(
            gfx.mqd_dword(crate::amdgpu_mqd::CP_GFX_HQD_CNTL) & 0x3f3f,
            0x080a
        );
        assert_eq!(
            compute.mqd_dword(crate::amdgpu_mqd::C_CP_HQD_PQ_CONTROL) & 0x3f,
            10
        );
        let csb = crate::amdgpu_clearstate::build_preamble(0xa000, 0).unwrap();
        let probe = build_ring_test_packet(0xa000).unwrap();
        // SAFETY: inert, owned queues and BAR2; no actual GPU can fetch.
        unsafe { gfx.start_gc11(&csb, &probe, &bar) }.unwrap();
        assert_eq!(gfx.ring.wptr(), 1280);
        assert_eq!(gfx.ring.free_dw(0), 768);
        assert_eq!(gfx.last_fence_seq(), 0); // startup did not fabricate a job fence
                                             // SAFETY: initialized positions in fixture-owned backing.
        let emitted =
            unsafe { core::array::from_fn::<_, 3, _>(|i| gfx.ring.peek(1024 + i as u64)) };
        assert_eq!(emitted, [0xc0017900, 0x40, 0xdead_beef]);
        // A wrapped empty index extends to the current lap. Full and
        // empty cannot alias: publication always reserves one slot.
        assert_eq!(gc11_read_pointer(2048, 0, 2048), Some(2048));
        assert_eq!(gc11_read_pointer(2304, 256, 2048), Some(2304));
        assert_eq!(gc11_admit(1792, 0, 2048, 256), Err(RingError::Full));
        assert_eq!(gc11_admit(2304, 2304, 2048, 256), Ok(()));
        // The second half of a larger ring must not alias the first page.
        // SAFETY: owned logical slots; the supplied consumer has retired startup.
        unsafe { gfx.ring.submit(&[0x12345678], 1280) }.unwrap();
        // SAFETY: initialized slots in this fixture's retained backing.
        let slots = unsafe { (gfx.ring.peek(1280), gfx.ring.peek(0)) };
        assert_eq!(slots.0, 0x12345678);
        assert_ne!(slots.1, 0x12345678);
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/gpu/phoenix-boot",
        gc11_startup_has_linux_headroom_and_scratch_proof
    );

    fn gc11_modulo_reports_cross_wrap_and_full_publications_are_atomic() -> TestResult {
        let bar = crate::amdgpu_dma::alloc_coherent(4096, narf_driver_runtime::DomainId::DRIVER_2)
            .unwrap();
        let map = narf_driver_runtime::MmioRegion {
            phys: narf_memory::PhysAddr::new(bar.dma_addr().raw()),
            virt: bar.cpu_mut_ptr_at::<u8>(0) as u64,
            len: 4096,
            kind: narf_bus::BarKind::Mmio64 {
                prefetchable: false,
            },
        };
        let mut gfx = GfxContext::new_gc11(
            crate::amdgpu_ring::doorbell_assignment::GFX_RING0,
            &Allocator::Coherent,
        )
        .unwrap();
        // Fill seven padded commits with no consumer progress. The eighth
        // would alias full with empty and must not advance or write.
        for _ in 0..7 {
            // SAFETY: inert, exclusively owned fixture queue and BAR2 map.
            unsafe { gfx.emit_packets(&[0xc0001000, 0], &map) }.unwrap();
        }
        assert_eq!(gfx.ring.wptr(), 1792);
        assert_eq!(
            // SAFETY: same inert fixture ownership; publication must be refused.
            unsafe { gfx.emit_packets(&[0xc0001000, 0], &map) },
            Err(RingError::Full)
        );
        assert_eq!(gfx.ring.wptr(), 1792);
        for _ in 0..12 {
            let producer = gfx.ring.wptr();
            // SAFETY: fixture-owned writeback, an explicit modulo report.
            unsafe {
                core::ptr::write_volatile(
                    gfx.wb.cpu_mut_ptr_at::<u32>(WB_RPTR_OFFSET),
                    (producer & 2047) as u32,
                )
            };
            // SAFETY: exclusively owned inert queue and doorbell mapping.
            unsafe { gfx.emit_packets(&[0xc0001000, 0], &map) }.unwrap();
            assert_eq!(gfx.ring.wptr(), producer + 256);
        }
        assert_eq!(gc11_read_pointer(0, 0, 0), None);
        assert_eq!(gc11_read_pointer(0, 0, 1), None);
        assert_eq!(gc11_read_pointer(0, 0, 1536), None);
        assert_eq!(gc11_admit(0, 0, 2048, 2048), Err(RingError::TooLarge));
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/gpu/phoenix-boot",
        gc11_modulo_reports_cross_wrap_and_full_publications_are_atomic
    );

    fn gc11_boot_probes_use_padded_release_fences() -> TestResult {
        let barbuf =
            crate::amdgpu_dma::alloc_coherent(4096, narf_driver_runtime::DomainId::DRIVER_2)
                .unwrap();
        let bar = narf_driver_runtime::MmioRegion {
            phys: narf_memory::PhysAddr::new(0),
            virt: barbuf.cpu_ptr_at::<u8>(0) as u64,
            len: barbuf.len() as u64,
            kind: narf_bus::BarKind::Mmio64 {
                prefetchable: false,
            },
        };
        let mut gfx = GfxContext::new(0).unwrap();
        let mut compute = ComputeContext::new(0, 0, 0, 0).unwrap();
        // SAFETY: inert queues and private fake doorbell page; no hardware.
        let g = unsafe { gfx.submit_gc11_probe(0x80_01234000, 3, &bar) }.unwrap();
        // SAFETY: same exclusive fixture, now the compute queue.
        let c = unsafe { compute.submit_gc11_probe(0x80_01234000, 3, &bar) }.unwrap();
        for (ring, valid) in [(&gfx.ring, false), (&compute.ring, true)] {
            // SAFETY: both contexts retain their own allocated ring backing.
            let dw = unsafe {
                [
                    ring.peek(1),
                    ring.peek(2),
                    ring.peek(3),
                    ring.peek(4),
                    ring.peek(12),
                ]
            };
            if ring.wptr() != 256
                || dw[0] != 0x1234000
                || dw[1] != 0x80
                || dw[2] != 3 | if valid { 1 << 23 } else { 0 }
                || dw[3]
                    != crate::amdgpu_pm4_defs::packet3(
                        crate::amdgpu_pm4_defs::PACKET3_RELEASE_MEM,
                        6,
                    )
                || dw[4]
                    != crate::amdgpu_pm4_defs::packet3(crate::amdgpu_pm4_defs::PACKET3_NOP, 242)
            {
                return TestResult::Fail(
                    "GC11 boot path omitted IB encoding, RELEASE_MEM or 256-DWORD padding",
                );
            }
        }
        if gfx.fence_completed(&g) || compute.fence_completed(&c) {
            return TestResult::Fail("submission fabricated a hardware fence");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/gpu/phoenix-boot",
        gc11_boot_probes_use_padded_release_fences
    );

    fn gc11_emit_writes_frame_and_nop_header_not_padding_body() -> TestResult {
        let bar = crate::amdgpu_dma::alloc_coherent(4096, narf_driver_runtime::DomainId::DRIVER_2)
            .unwrap();
        let map = narf_driver_runtime::MmioRegion {
            phys: narf_memory::PhysAddr::new(bar.dma_addr().raw()),
            virt: bar.cpu_mut_ptr_at::<u8>(0) as u64,
            len: 4096,
            kind: narf_bus::BarKind::Mmio64 {
                prefetchable: false,
            },
        };
        let mut gfx = GfxContext::new_gc11(
            crate::amdgpu_ring::doorbell_assignment::GFX_RING0,
            &Allocator::Coherent,
        )
        .unwrap();
        // Fill the whole ring with a sentinel and report it consumed, so
        // the next padded emit wraps over sentinel dwords: its padding
        // body must keep the sentinel (the NOP count covers it), while
        // WPTR still advances by the full 256-dword fetch granule.
        // SAFETY: inert, exclusively owned fixture ring.
        unsafe {
            for _ in 0..8 {
                gfx.ring.submit(&[0x5eed_5eed; 256], 0).unwrap();
            }
            core::ptr::write_volatile(gfx.wb.cpu_mut_ptr_at::<u32>(WB_RPTR_OFFSET), 2048);
            gfx.emit_packets(&[0xc0001000, 0], &map).unwrap();
        }
        // SAFETY: fixture-owned ring slots.
        let (frame0, nop, body) = unsafe { (gfx.ring.peek(0), gfx.ring.peek(2), gfx.ring.peek(3)) };
        if gfx.ring.wptr() != 2304
            || frame0 != 0xc0001000
            || nop != crate::amdgpu_pm4_defs::packet3(crate::amdgpu_pm4_defs::PACKET3_NOP, 252)
        {
            return TestResult::Fail("padded emit must land frame + NOP header at the granule");
        }
        if body != 0x5eed_5eed {
            return TestResult::Fail("padded emit rewrote the NOP padding body");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/gpu/phoenix-boot",
        gc11_emit_writes_frame_and_nop_header_not_padding_body
    );
}
