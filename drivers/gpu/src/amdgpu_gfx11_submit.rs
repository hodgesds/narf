// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! GFX11 (RDNA3 Navi31/32/33) command submission: the
//! [`amdgpu_cs::Submitter`](crate::amdgpu_cs::Submitter) over the graphics
//! and compute rings, its fences, and its context switch.
//!
//! Mirrors the emit order of Linux `amdgpu_ib_schedule` +
//! `amdgpu_vm_flush` for GC 11.0 (`gfx_v11_0.c`, `gmc_v11_0.c`,
//! `amdgpu_ib.c`):
//!
//! 1. pipeline sync (`WAIT_REG_MEM` on the ring fence) when the job flushes
//!    its VM or its scheduler entity differs from the ring's previous job's
//!    (`amdgpu_vm_need_pipeline_sync`, `need_ctx_switch`);
//! 2. the VM flush (`gmc_v11_0_emit_flush_gpu_tlb`: write the VMID's
//!    page-table base, then request and await a legacy invalidation on the
//!    ring's invalidation engine; `PFP_SYNC_ME` on the gfx ring) when the
//!    job's `amdgpu_vmid_grab` grant needs one, and the PASID mapping
//!    (`gmc_v11_0_emit_pasid_mapping`: the GFXHUB `IH_VMID_<vmid>_LUT` ← the
//!    client's PASID) when the grant asks for it — followed by a dedicated
//!    VM fence (`RELEASE_MEM`) before the client IBs, so VMID reuse waits
//!    on that writeback while active jobs retain their own final fences;
//! 3. ring-ordered HDP flush; gfx: `CONTEXT_CONTROL` (context switch when
//!    the client context changes) and `FRAME_CONTROL` start;
//! 4. the IBs (`INDIRECT_BUFFER` with `vmid << 24`, compute adding
//!    `INDIRECT_BUFFER_VALID`);
//! 5. gfx: `FRAME_CONTROL` end; HDP read-cache invalidation; then the ring
//!    fence (`RELEASE_MEM` with a fresh 32-bit sequence); gfx:
//!    `SWITCH_BUFFER` after the fence.
//!
//! At most [`HW_SUBMISSIONS`] (2) submissions are outstanding per ring, as
//! on Navi22: a submission first waits for the fence two behind it.
//!
//! ## What is per-die, what is a parameter, what is unresolved
//!
//! The GFXHUB registers a VM flush writes differ by die: Navi31 and Navi33
//! take the `gfxhub_v3_0` table (GC 11.0.0 offsets), Navi32 the
//! `gfxhub_v3_0_3` table (GC 11.0.3 offsets, +0x10) —
//! `gmc_v11_0_set_gfxhub_funcs` selects by discovered GC version, and only
//! 11.0.3 takes the v3_0_3 table. [`GfxHubRegs`] carries the table; the
//! invalidate-request value is the same on both
//! (`gfxhub_v3_0_get_invalidate_req` / `gfxhub_v3_0_3_get_invalidate_req`
//! with `flush_type` 0).
//!
//! The HDP flush request/done registers and CP0/CP2 masks are
//! NBIO-version-dependent (`nbio_v7_0`/`v7_4`/`v7_9`/`v7_11` all differ),
//! and Navi31's NBIO version comes from the discovery binary, not from any
//! static table in the ref tree — lane 3 already concluded no NBIO version
//! is groundable from source for Navi3x. The HDP read-cache invalidate
//! register likewise depends on the discovered HDP version (0xd1 on HDP
//! 4.0/5.0; HDP 6.0 has no invalidate callback at all). Both therefore
//! arrive in [`Gfx11Layout`] from the platform lane, which reads them from
//! discovery; nothing here hardcodes Navi22's NBIO 2.3 values.
//!
//! The VM invalidation engine per ring comes from
//! `amdgpu_gmc_allocate_vm_inv_eng`'s ring order, which is bring-up
//! dependent (lowest free bit of `AMDGPU_VMHUB_INV_ENG_BITMAP`, engine 5
//! reserved once MES is enabled — and MES-KIQ *is* enabled on all three
//! RDNA3 dies, per lane 6's `uses_mes_kiq`). It is a constructor input
//! ([`SubmitterConfig::inv_engines`]), not a hardcoded table: Navi22's
//! 0/4/13/14 mapping is Navi22's ring order, not Navi31's.
//!
//! ## Scope
//!
//! Graphics and compute rings only. SDMA submissions are lane 7's surface:
//! the SDMA 6.0 frame encoder (`sdma_v6_0_ring_emit_*`) belongs to the
//! SDMA owner, so [`ring_for`](crate::amdgpu_cs::Submitter::ring_for)
//! refuses DMA entities until that lane wires its submit path — a gfx or
//! compute submission no longer reports ENODEV once this submitter is
//! registered, a DMA one still does. VCN/JPEG likewise stay with lane 10.
//!
//! The submitter performs no MMIO itself. The platform lane supplies the
//! rings through [`RingBackend`]; until the CP rings (lane 6) and PSP
//! dispatch exist, no backend exists and nothing registers — the submitter
//! is the validated, fixture-tested description of what the platform lane
//! will drive. `install_preamble` is the one place the clear-state table
//! meets a ring: it emits [`build_preamble`](crate::amdgpu_clearstate::build_preamble)
//! on the gfx ring, and the second ring's `CLEAR_STATE` when the card runs
//! two gfx rings (`GFX11_NUM_GFX_RINGS` is 2 unless RS64 or `disable_kq`).

extern crate alloc;

use alloc::boxed::Box;
use alloc::collections::VecDeque;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::future::Future;
use core::pin::Pin;
use core::sync::atomic::{AtomicBool, Ordering};
use narf_filesystem::FsError;
use narf_lib::sync::IrqSafeSpinLock;

use crate::amdgpu_clearstate;
use crate::amdgpu_ctx::Health;
use crate::amdgpu_discovery::GcInfo;
use crate::amdgpu_fence_navi22::signaled;
use crate::amdgpu_pm4_defs as pm4;
use crate::amdgpu_uapi as uapi;
use crate::amdgpu_vm::{Geometry, VmState};
use crate::amdgpu_vmid::{GrabRequest, Grant, VmidManager};

/// Errors the encoder and the ring backend report; mapped to [`FsError`]
/// at the [`Submitter`](crate::amdgpu_cs::Submitter) boundary.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    Invalid,
    Busy,
    NoDevice,
}
impl Error {
    fn to_fs(self) -> FsError {
        match self {
            Error::Invalid => FsError::InvalidData,
            Error::Busy => FsError::Busy,
            Error::NoDevice => FsError::NoDevice,
        }
    }
}

// ── Per-die parameters ─────────────────────────────────────────────

/// An RDNA3 die, by its discovered GC version — the corrected pairing
/// (lane 1, PR #2459): Navi31 is GC 11.0.0, Navi32 is GC 11.0.3, Navi33 is
/// GC 11.0.2. The programme record originally had Navi32/33 swapped.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Gfx11Die {
    /// GC 11.0.0: RX 7900 XTX/XT/GRE, Radeon Pro W7900/W7800.
    Navi31,
    /// GC 11.0.3: RX 7800 XT / 7700 XT, Radeon Pro W7700/V710.
    Navi32,
    /// GC 11.0.2: RX 7600/7600 XT, Radeon Pro W7500.
    Navi33,
    /// GC11.0.1 integrated Phoenix/HawkPoint; backend admission stays separate.
    Phoenix,
}
impl Gfx11Die {
    /// The die's discovered GC version.
    pub const fn gc_version(self) -> (u8, u8, u8) {
        match self {
            Gfx11Die::Navi31 => (11, 0, 0),
            Gfx11Die::Navi32 => (11, 0, 3),
            Gfx11Die::Navi33 => (11, 0, 2),
            Gfx11Die::Phoenix => (11, 0, 1),
        }
    }
    /// The die for a discovered GC version; this selects an encoder table,
    /// never a platform startup or client-readiness gate.
    pub const fn from_gc(major: u8, minor: u8, revision: u8) -> Option<Self> {
        match (major, minor, revision) {
            (11, 0, 0) => Some(Gfx11Die::Navi31),
            (11, 0, 3) => Some(Gfx11Die::Navi32),
            (11, 0, 2) => Some(Gfx11Die::Navi33),
            (11, 0, 1) => Some(Gfx11Die::Phoenix),
            _ => None,
        }
    }
}

/// The GFXHUB registers a VM flush writes, as the die's gfxhub init sets
/// them (`hub->ctx0_ptb_addr_lo32`, `vm_inv_eng0_req/ack`): GC BASE_IDX 0
/// register dwords. `ctx_addr_distance` is 2 and `eng_distance` is 1 on
/// both tables, so they are not carried.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GfxHubRegs {
    /// `regGCVM_CONTEXT0_PAGE_TABLE_BASE_ADDR_LO32`.
    pub ptb_lo: u32,
    /// `regGCVM_INVALIDATE_ENG0_REQ`.
    pub inv_req: u32,
    /// `regGCVM_INVALIDATE_ENG0_ACK`.
    pub inv_ack: u32,
}

/// The die's GFXHUB register table.
///
/// `gmc_v11_0_set_gfxhub_funcs`: only GC 11.0.3 takes
/// `gfxhub_v3_0_3_funcs`; every other GFX11 die takes `gfxhub_v3_0_funcs`
/// — so Navi33 (11.0.2) shares Navi31's table, and the 11.0.3 table is
/// Navi32's alone.
pub const fn gfxhub_regs(die: Gfx11Die) -> GfxHubRegs {
    match die {
        Gfx11Die::Navi31 | Gfx11Die::Navi33 | Gfx11Die::Phoenix => GfxHubRegs {
            // linux: gc_11_0_0_offset.h
            ptb_lo: 0x16f3,
            inv_req: 0x16ab,
            inv_ack: 0x16bd,
        },
        Gfx11Die::Navi32 => GfxHubRegs {
            // linux: gc_11_0_3_offset.h
            ptb_lo: 0x1703,
            inv_req: 0x16bb,
            inv_ack: 0x16cd,
        },
    }
}

/// `gfxhub_v3_0_get_invalidate_req` / `gfxhub_v3_0_3_get_invalidate_req`
/// with `flush_type` 0: legacy per-VMID invalidate, L2 PTEs + PDE0/1/2 +
/// L1 PTEs. The field shifts (`gc_11_0_0_sh_mask.h`,
/// `gc_11_0_3_sh_mask.h`) agree: `PER_VMID_INVALIDATE_REQ` at 0,
/// `INVALIDATE_L2_PTES` at 0x13, PDE0 at 0x14, PDE1 at 0x15, PDE2 at 0x16,
/// `INVALIDATE_L1_PTES` at 0x17 — so the value is `(1 << vmid) |
/// 0xF80000` on both dies.
pub const fn invalidate_request(vmid: u8) -> u32 {
    (1u32 << vmid) | 0x00f8_0000
}

/// `mmIH_VMID_0_LUT` (OSSSYS BASE_IDX 0): the GFXHUB VMID → PASID LUT
/// `gmc_v11_0_emit_pasid_mapping` writes, one dword per VMID. The value is
/// 0x0000 in every OSSSYS header from 4.0 through 7.1.0, so it does not
/// depend on which OSSSYS version the discovery blob reports.
pub const IH_VMID_0_LUT: u32 = 0x0000;

/// `gfx_v11_0_constants_init` sets `adev->gfx.config
/// .pa_sc_tile_steering_override = 0`: the clear-state preamble carries a
/// zero tile-steering override on GFX11, not a per-ASIC value.
pub const TILE_STEERING_OVERRIDE: u32 = 0;

/// `regGDS_COMPUTE_MAX_WAVE_ID` (`gc_11_0_0_offset.h`, BASE_IDX 0).
pub const GDS_COMPUTE_MAX_WAVE_ID: u32 = 0x20e8;
/// `GDS_COMPUTE_MAX_WAVE_ID__MAX_WAVE_ID_MASK` (`gc_11_0_0_sh_mask.h`).
pub const GDS_MAX_WAVE_ID_MASK: u32 = 0xfff;

/// `gfx_v11_0_set_gds_init`: `total_cu * 32 - 1`, where `total_cu` is
/// `max_cu_per_sh * max_sh_per_se * max_shader_engines`. `None` when the
/// discovery geometry is absent or the limit does not fit the mask — a
/// compute submission asking to reset the wave-id limit is then refused
/// rather than programmed with a truncated value.
pub fn gds_max_wave_id(gc: Option<GcInfo>) -> Option<u32> {
    gc.and_then(|gc| {
        gc.num_se
            .checked_mul(gc.num_sa_per_se)?
            .checked_mul(gc.num_cu_per_sa)?
            .checked_mul(32)?
            .checked_sub(1)
    })
    .filter(|&id| id <= GDS_MAX_WAVE_ID_MASK)
}

// ── Layout ─────────────────────────────────────────────────────────

/// The HDP flush a ring's `emit_hdp_flush` performs
/// (`gfx_v11_0_ring_emit_hdp_flush` + `amdgpu_gfx_get_hdp_flush_mask`):
/// absolute NBIO register dwords and the ring's flush mask, all
/// NBIO-version-dependent and therefore supplied by the platform lane
/// from discovery — never Navi22's NBIO 2.3 literals. The masks are the
/// `ref_and_mask_cp0`/`cp2` values shifted by the ring's pipe; both owned
/// queues are pipe 0.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HdpFlush {
    /// NBIO HDP flush request register dword.
    pub req: u32,
    /// NBIO HDP flush done register dword.
    pub done: u32,
    /// GFX ring mask (`ref_and_mask_cp0 << pipe`).
    pub gfx_mask: u32,
    /// Compute ring mask (`ref_and_mask_cp2 << pipe`).
    pub compute_mask: u32,
}

/// The register windows a GFX11 frame is encoded against. GC bases are the
/// `AmdGpu::gc_base()` / `gc_base_1()` dword bases (BASE_IDX 0 / 1);
/// `oss_base` is the OSSSYS BASE_IDX 0 dword base.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Gfx11Layout {
    /// GC BASE_IDX 0 dword base.
    pub gc_base: u32,
    /// GC BASE_IDX 1 dword base (also the clear-state tile-steering base).
    pub gc_base_1: u32,
    /// OSSSYS BASE_IDX 0 dword base.
    pub oss_base: u32,
    /// The HDP flush for both rings.
    pub hdp_flush: HdpFlush,
    /// HDP read-cache invalidate register dword, if the discovered HDP has
    /// one (`hdp_v5_0`: HDP base + 0xd1; `hdp_v6_0` has no invalidate
    /// callback, so `None` skips the step exactly as Linux does).
    pub hdp_read_cache_invalidate: Option<u32>,
}

// ── Rings, IBs, frames ─────────────────────────────────────────────

/// A submittable ring. `GfxSecondary` is the second gfx ring, which
/// carries only the preamble's `CLEAR_STATE` copy
/// (`gfx_v11_0_cp_gfx_start`'s tail) — no fence, no submissions.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Ring {
    Gfx,
    Compute,
    GfxSecondary,
}

/// Ring ids in ticket space: the low four bits of a ticket's ring index.
pub const RING_IDS: usize = 2;

/// `amdgpu_ctx_get_entity` for this ASIC: gfx ring 0, compute rings 0–3
/// on the one kernel compute queue (Navi22 precedent — Linux runs several
/// compute queues, NARF runs one). DMA/VCN/JPEG entities are refused here;
/// their submit paths belong to lanes 7 and 10.
pub fn ring_id(ip_type: u32, ip_instance: u32, ring: u32) -> Option<usize> {
    match (ip_type, ip_instance, ring) {
        (uapi::AMDGPU_HW_IP_GFX, 0, 0) => Some(0),
        (uapi::AMDGPU_HW_IP_COMPUTE, 0, 0..=3) => Some(1),
        _ => None,
    }
}

/// `amdgpu_sched_hw_submission` default: at most two submissions
/// outstanding per ring.
pub const HW_SUBMISSIONS: u32 = 2;
/// Largest IB count per submission, Linux's `amdgpu_ring_max_ibs`:
/// 192 on GFX, 125 on compute — the counts Navi22 already reports.
/// Mesa's RADV packs a submission's IBs up to the reported
/// `AMDGPU_INFO_MAX_IBS`, so the old bound of 16 split one client
/// submission into up to twelve CS ioctls, each paying its own HDP
/// flush, fence and doorbell. The worst-case frame still fits half
/// the GC11 ring (2048 dwords, two hardware submissions in flight):
/// every optional packet plus 192 gfx IBs encodes to 852 dwords, and
/// 125 compute IBs each resetting the GDS wave-id limit to 956 — both
/// under 1024, as the fixture test proves against `encode_cp` itself.
pub const MAX_IBS_GFX: usize = 192; // linux: amdgpu_ring_max_ibs(AMDGPU_RING_TYPE_GFX)
pub const MAX_IBS_COMPUTE: usize = 125; // linux: amdgpu_ring_max_ibs(AMDGPU_RING_TYPE_COMPUTE)
/// How many IBs one submission on `ring` may carry
/// (`amdgpu_ring_max_ibs`); 0 for the secondary gfx ring, which takes
/// no client submissions.
pub const fn max_ibs(ring: Ring) -> usize {
    match ring {
        Ring::Gfx => MAX_IBS_GFX,
        Ring::Compute => MAX_IBS_COMPUTE,
        Ring::GfxSecondary => 0,
    }
}
/// Largest single IB, in dwords (`length_dw` is 20 bits in the packet).
pub const MAX_IB_DWORDS: u32 = (1 << 20) - 1;

/// One `AMDGPU_CHUNK_ID_IB`, already checked against the client's VM.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Ib {
    pub va: u64,
    pub dwords: u32,
    pub flags: u32,
}
impl Ib {
    /// The address an IB packet carries: [`Ib::va`] (hole stripped, for VM
    /// lookups) sign-extended back, as Linux emits `ib->gpu_addr`.
    pub fn gpu_addr(&self) -> u64 {
        crate::amdgpu_vm::sign_extend(self.va)
    }
}
impl From<&crate::amdgpu_cs::Ib> for Ib {
    fn from(ib: &crate::amdgpu_cs::Ib) -> Self {
        Self {
            va: ib.va_start,
            dwords: ib.length_dw,
            flags: ib.flags,
        }
    }
}

/// The VM a submission runs in, as its `amdgpu_vmid_grab` grant decided.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VmRef {
    pub vmid: u8,
    /// `amdgpu_gmc_pd_addr(root)`: the value programmed into
    /// `PAGE_TABLE_BASE_ADDR` for this VMID, flags included.
    pub page_table_base: u64,
    /// The client's PASID, written to the VMID's IH LUT entry.
    pub pasid: u16,
    /// Point the VMID's context at `page_table_base` and invalidate it.
    pub flush: bool,
    /// Rewrite the VMID's IH LUT entry with `pasid`.
    pub map_pasid: bool,
}

/// Per-ring scheduling memory: which client context (scheduler entity) ran
/// last (`amdgpu_ring::current_ctx`), the GDS wave-id limit the discovery
/// geometry allows, and the last fence sequence emitted. 0 is no client
/// context.
#[derive(Clone, Copy, Debug, Default)]
pub struct RingState {
    context: u64,
    gds_max_wave_id: Option<u32>,
    seq: u32,
}
impl RingState {
    pub const fn new() -> Self {
        Self {
            context: 0,
            gds_max_wave_id: None,
            seq: 0,
        }
    }
    /// `gfx_v11_0_set_gds_init` from the discovery geometry.
    pub fn configure_gds(&mut self, gc: Option<GcInfo>) {
        self.gds_max_wave_id = gds_max_wave_id(gc);
    }
    /// The context that ran last on this ring.
    pub fn context(&self) -> u64 {
        self.context
    }
    /// The last fence sequence emitted on this ring.
    pub fn seq(&self) -> u32 {
        self.seq
    }
}

/// `gfx_v11_0_wait_reg_mem`: `WAIT_REG_MEM`, function equal, poll
/// interval `inv`. Identical field layout to Navi22's — the packet format
/// did not change between GC 10.3 and 11.0.
#[allow(clippy::too_many_arguments, reason = "mirrors gfx_v11_0_wait_reg_mem")]
fn wait_reg_mem(
    eng_sel: u32,
    mem: u32,
    write_wait: u32,
    a0: u32,
    a1: u32,
    r: u32,
    m: u32,
    i: u32,
) -> [u32; 7] {
    [
        pm4::packet3(pm4::PACKET3_WAIT_REG_MEM, 5),
        (mem << 4) | (write_wait << 6) | 3 | (eng_sel << 8),
        a0,
        a1,
        r,
        m,
        i,
    ]
}
/// `gfx_v11_0_ring_emit_wreg` for a gfx (`ENGINE_SEL` 1) or compute ring:
/// `WRITE_DATA`, `WR_CONFIRM`, register dword, value.
fn cp_wreg(gfx: bool, reg: u32, value: u32) -> [u32; 5] {
    let cmd = if gfx { (1 << 30) | (1 << 20) } else { 1 << 20 };
    [pm4::packet3(pm4::PACKET3_WRITE_DATA, 3), cmd, reg, 0, value]
}

/// `gfx_v11_0_ring_emit_fence`, 32-bit data with an EOP interrupt request
/// (delivered only once IH enables the CP timestamp interrupt): the
/// `RELEASE_MEM` the ring writes after a job. The GCR is
/// `SEQ | GL2_WB | GLM_INV | GLM_WB | CACHE_POLICY(3) |
/// EVENT_TYPE(CACHE_FLUSH_AND_INV_TS_EVENT = 0x14) | EVENT_INDEX(5)`.
///
/// 32-bit, not 64-bit: Linux's `amdgpu_ib_schedule` passes
/// `AMDGPU_FENCE_FLAG_64BIT` to the fence emitter, but NARF's fence
/// writeback slots are 32-bit sequences, as on Navi22 and Navi48 — the
/// ledger tracks 32-bit sequences, so the packet writes 32-bit data.
/// `DATA_SEL(1) | INT_SEL(2)`.
pub fn release_mem_fence(address: u64, seq: u32) -> [u32; 8] {
    [
        pm4::packet3(pm4::PACKET3_RELEASE_MEM, 6),
        pm4::PACKET3_RELEASE_MEM_GCR_SEQ
            | pm4::PACKET3_RELEASE_MEM_GCR_GL2_WB
            | pm4::PACKET3_RELEASE_MEM_GCR_GLM_INV
            | pm4::PACKET3_RELEASE_MEM_GCR_GLM_WB
            | pm4::packet3_release_mem_cache_policy(3)
            | pm4::packet3_release_mem_event_type(0x14)
            | pm4::packet3_release_mem_event_index(5),
        pm4::packet3_release_mem_data_sel(1) | pm4::packet3_release_mem_int_sel(2),
        address as u32,
        (address >> 32) as u32,
        seq,
        0,
        0,
    ]
}

/// `gfx_v11_0_ring_emit_fence`, 64-bit data, no interrupt: the user fence
/// write (`amdgpu_ring_emit_fence` after the IBs, as in Linux). DATA_SEL 2
/// writes the full ticket in one packet, so a polling reader never sees a
/// torn value; the address must be 8-byte aligned (the submitter filters).
pub fn release_mem_fence_64(address: u64, ticket: u64) -> [u32; 8] {
    [
        pm4::packet3(pm4::PACKET3_RELEASE_MEM, 6),
        pm4::PACKET3_RELEASE_MEM_GCR_SEQ
            | pm4::PACKET3_RELEASE_MEM_GCR_GL2_WB
            | pm4::PACKET3_RELEASE_MEM_GCR_GLM_INV
            | pm4::PACKET3_RELEASE_MEM_GCR_GLM_WB
            | pm4::packet3_release_mem_cache_policy(3)
            | pm4::packet3_release_mem_event_type(0x14)
            | pm4::packet3_release_mem_event_index(5),
        pm4::packet3_release_mem_data_sel(2),
        address as u32,
        (address >> 32) as u32,
        ticket as u32,
        (ticket >> 32) as u32,
        0,
    ]
}

/// `gfx_v11_0_ring_emit_cntxcntl`: `load_enable`, plus the context-switch
/// loads (global config/uconfig, CS SH, per-context and gfx SH regs) when
/// the client context changes. Identical to Navi22's — the packet did not
/// change between GC 10.3 and 11.0.
pub fn context_control(context_switch: bool) -> [u32; 3] {
    let dw2 = 0x8000_0000
        | if context_switch {
            0x8001 | 0x0100_0000 | 0x1_0002
        } else {
            0
        };
    [pm4::packet3(pm4::PACKET3_CONTEXT_CONTROL, 1), dw2, 0]
}

/// `gfx_v11_0_ring_emit_frame_cntl` with `secure = false`:
/// `FRAME_CMD(start ? 0 : 1)`.
fn frame_control(start: bool) -> [u32; 2] {
    [
        pm4::packet3(pm4::PACKET3_FRAME_CONTROL, 0),
        pm4::frame_cmd(if start { 0 } else { 1 }),
    ]
}

/// `gfx_v11_0_emit_mem_sync`: whole-cache acquisition before client IBs.
/// The GCR is identical to Navi22's — every term matches
/// `gfx_v11_0_emit_mem_sync` one for one.
const CP_MEM_SYNC_GCR: u32 = {
    use crate::amdgpu_pm4_defs::*;
    packet3_acquire_mem_gcr_cntl_gl2_inv(1)
        | packet3_acquire_mem_gcr_cntl_gl2_wb(1)
        | packet3_acquire_mem_gcr_cntl_glm_inv(1)
        | packet3_acquire_mem_gcr_cntl_glm_wb(1)
        | packet3_acquire_mem_gcr_cntl_gl1_inv(1)
        | packet3_acquire_mem_gcr_cntl_glv_inv(1)
        | packet3_acquire_mem_gcr_cntl_glk_inv(1)
        | packet3_acquire_mem_gcr_cntl_gli_inv(1)
};

/// One submission's ring frame, after the flush decision.
#[derive(Clone, Copy, Debug)]
pub struct Frame<'a> {
    pub gfx: bool,
    /// GFXHUB invalidation engine of the ring.
    pub engine: u32,
    /// Pipeline sync: (ring fence address, last emitted sequence).
    pub sync: Option<(u64, u32)>,
    pub flush: Option<VmRef>,
    /// IH LUT write: (absolute `IH_VMID_<vmid>_LUT` dword, PASID).
    pub pasid_map: Option<(u32, u16)>,
    /// Dedicated writeback after the flush and LUT write, before client IBs.
    pub vm_fence: Option<(u64, u32)>,
    pub vmid: u8,
    pub context_switch: bool,
    pub gds_max_wave_id: Option<u32>,
    pub ibs: &'a [Ib],
    pub fence: u64,
    pub seq: u32,
    /// Ring-written user fence (`AMDGPU_CHUNK_ID_FENCE`): the GPU address
    /// of the client's 8-byte slot and the full ticket to write there once
    /// the IBs complete. `None` keeps the CPU fallback on retire.
    pub user_fence: Option<(u64, u64)>,
}

/// Encode one CP submission (gfx or compute), in `amdgpu_ib_schedule`
/// order. `hub` is the die's GFXHUB table; `layout` carries the register
/// windows. A compute IB asking to reset the GDS wave-id limit without a
/// discovered limit is refused (`Error::Invalid`) rather than programmed
/// with a guessed value.
pub fn encode_cp(layout: &Gfx11Layout, hub: &GfxHubRegs, f: &Frame<'_>) -> Result<Vec<u32>, Error> {
    let (gfx, engine, vmid) = (f.gfx, f.engine, f.vmid);
    let base = layout.gc_base;
    let eng_sel = u32::from(gfx);
    let mut w = Vec::new();
    if let Some((address, value)) = f.sync {
        // gfx_v11_0_ring_emit_pipeline_sync
        w.extend(wait_reg_mem(
            eng_sel,
            1,
            0,
            address as u32,
            (address >> 32) as u32,
            value,
            u32::MAX,
            4,
        ));
    }
    if let Some(vm) = f.flush {
        let v = u32::from(vm.vmid);
        // gmc_v11_0_emit_flush_gpu_tlb: no semaphore on GFXHUB
        // (gmc_v11_0_use_invalidate_semaphore is MMHUB-only).
        w.extend(cp_wreg(
            gfx,
            base + hub.ptb_lo + 2 * v,
            vm.page_table_base as u32,
        ));
        w.extend(cp_wreg(
            gfx,
            base + hub.ptb_lo + 1 + 2 * v,
            (vm.page_table_base >> 32) as u32,
        ));
        // emit_reg_write_reg_wait with cp_fw_write_wait (true on GC 11.0).
        w.extend(wait_reg_mem(
            eng_sel,
            0,
            1,
            base + hub.inv_req + engine,
            base + hub.inv_ack + engine,
            invalidate_request(vm.vmid),
            1 << v,
            0x20,
        ));
        if gfx {
            w.extend([pm4::packet3(pm4::PACKET3_PFP_SYNC_ME, 0), 0]);
        }
    }
    if let Some((lut, pasid)) = f.pasid_map {
        // gmc_v11_0_emit_pasid_mapping via gfx_v11_0_ring_emit_wreg.
        w.extend(cp_wreg(gfx, lut, u32::from(pasid)));
    }
    if let Some((address, sequence)) = f.vm_fence {
        w.extend(release_mem_fence(address, sequence));
    }
    // amdgpu_ib_schedule inspects the first IB for this job-wide request.
    if f.ibs
        .first()
        .is_some_and(|ib| ib.flags & uapi::AMDGPU_IB_FLAG_EMIT_MEM_SYNC != 0)
    {
        w.extend([
            pm4::packet3(pm4::PACKET3_ACQUIRE_MEM, 6),
            0,
            u32::MAX,
            0x00ff_ffff,
            0,
            0,
            10,
            CP_MEM_SYNC_GCR,
        ]);
    }
    // gfx_v11_0_ring_emit_hdp_flush: GFX pipe0 uses PFP (eng_sel 1), MEC
    // pipe0 uses ME (eng_sel 0). Both owned queues are pipe 0, so the
    // masks arrive unshifted in the layout.
    let hdp_mask = if gfx {
        layout.hdp_flush.gfx_mask
    } else {
        layout.hdp_flush.compute_mask
    };
    w.extend(wait_reg_mem(
        eng_sel,
        0,
        1,
        layout.hdp_flush.req,
        layout.hdp_flush.done,
        hdp_mask,
        hdp_mask,
        0x20,
    ));
    if gfx {
        // gfx_v11_0_ring_emit_cntxcntl + emit_frame_cntl(start).
        w.extend(context_control(f.context_switch));
        w.extend(frame_control(true));
    }
    for ib in f.ibs {
        if !gfx && ib.flags & uapi::AMDGPU_IB_FLAG_RESET_GDS_MAX_WAVE_ID != 0 {
            // gfx_v11_0_ring_emit_ib_compute: writing
            // GDS_COMPUTE_MAX_WAVE_ID resets wave ID counters in ME and
            // GDS to 0 for this ring. Validate at submission admits the
            // request only with a limit derived from this GPU's discovery
            // geometry.
            let Some(limit) = f.gds_max_wave_id else {
                return Err(Error::Invalid);
            };
            w.extend([
                pm4::packet3(pm4::PACKET3_SET_CONFIG_REG, 1),
                GDS_COMPUTE_MAX_WAVE_ID,
                limit,
            ]);
        }
        // gfx_v11_0_ring_emit_ib_gfx / _compute (no CE/preemption bits:
        // NARF's CS path submits no preemptible IBs).
        let control = ib.dwords | (u32::from(vmid) << 24) | if gfx { 0 } else { 1 << 23 };
        w.extend([
            pm4::packet3(pm4::PACKET3_INDIRECT_BUFFER, 2),
            ib.gpu_addr() as u32,
            (ib.gpu_addr() >> 32) as u32,
            control,
        ]);
    }
    if gfx {
        w.extend(frame_control(false));
    }
    // amdgpu_device_invalidate_hdp: hdp_v5_0_invalidate_hdp's emit_wreg.
    // HDP 6.0 has no invalidate step (layout carries None).
    if let Some(reg) = layout.hdp_read_cache_invalidate {
        w.extend(cp_wreg(gfx, reg, 1));
    }
    w.extend(release_mem_fence(f.fence, f.seq));
    if let Some((address, ticket)) = f.user_fence {
        // The job's own fence first, then the user fence: a client polling
        // the slot sees the ticket only after the IBs ran.
        w.extend(release_mem_fence_64(address, ticket));
    }
    if gfx {
        // amdgpu_ib_schedule: emit_switch_buffer after the job fence
        // (gfx_v11_0_ring_emit_sb), gfx ring only.
        w.extend([pm4::packet3(pm4::PACKET3_SWITCH_BUFFER, 0), 0]);
    }
    Ok(w)
}

/// Validate a submission before any ring access: a gfx/compute ring, a
/// user VMID, 1..=`max_ibs(ring)` IBs, each non-empty, dword-aligned and within the
/// 20-bit size field.
pub fn validate(ring: Ring, vm: VmRef, ibs: &[Ib]) -> Result<(), Error> {
    if !matches!(ring, Ring::Gfx | Ring::Compute) {
        return Err(Error::Invalid);
    }
    if !(1..=15).contains(&vm.vmid) || ibs.is_empty() || ibs.len() > max_ibs(ring) {
        return Err(Error::Invalid);
    }
    if ibs
        .iter()
        .any(|ib| ib.dwords == 0 || ib.dwords > MAX_IB_DWORDS || ib.va % 4 != 0)
    {
        return Err(Error::Invalid);
    }
    Ok(())
}

// ── Ring backend ───────────────────────────────────────────────────

/// The rings a platform lane lends the submitter: the two kernel queues
/// lane 6 brings up, their fence writeback slots, and the doorbell that
/// makes the CP fetch. The submitter never touches MMIO; the backend
/// owns every register and every ring buffer.
///
/// A ring the backend does not provision reports no fence address, and
/// `ring_for` refuses it — so a half-built platform (gfx only, say) still
/// submits on what exists instead of failing the whole card.
pub trait RingBackend: Send + Sync {
    /// Close physical queue admission without releasing backing memory.
    /// Platforms retain published buffers until reset or observed retirement.
    fn withdraw(&self) {}
    /// Failure-only snapshot of retained queues before admission closes.
    /// Never fabricate completion or release unconfirmed backing memory.
    fn diagnose_timeout(&self, _ring: Ring, _sequence: u32, _vmid: u8) {}
    /// GPU address of `ring`'s fence writeback slot (the `RELEASE_MEM`
    /// target), or `None` when the ring is not provisioned.
    fn fence_address(&self, ring: Ring) -> Option<u64>;
    /// GPU address of `ring`'s VM-programming writeback slot, or `None`
    /// when the ring is not provisioned.
    fn vm_fence_address(&self, ring: Ring) -> Option<u64>;
    /// Write `words` to `ring`'s buffer and ring its doorbell. `Busy`
    /// when the ring has no room for the frame (the submitter waits for
    /// the oldest outstanding job and retries).
    fn emit(&self, ring: Ring, words: &[u32]) -> Result<(), Error>;
    /// Last fence sequence the ring's writeback reports, or `None` when
    /// the device stopped answering.
    fn completed(&self, ring: Ring) -> Option<u32>;
    /// Last VM-programming fence sequence the ring reports, or `None`
    /// when the device stopped answering.
    fn vm_completed(&self, ring: Ring) -> Option<u32>;
}

// ── Job ledger ─────────────────────────────────────────────────────

/// Signal times kept: the latest jobs' (ticket, ns). Older jobs' fences
/// fall back to the time a reader first saw them signalled.
const SIGNAL_TIMES: usize = 256; // linux: n/a (NARF bound on recorded fence timestamps)

/// API completion and physical retirement are separate on the native
/// GFX11 queues. Only observed writebacks can retire memory; reset/loss
/// errors wake clients while every unconfirmed resource remains
/// quarantined. (Navi22's `amdgpu_navi22_jobs::Jobs`, cut to this
/// submitter's two rings and no media engines.)
///
/// A job queued behind its dependencies has a scheduler ticket but no
/// hardware fence yet: it can neither complete nor hang a ring until the
/// drainer publishes it, and a job that fails before emission never
/// retires (its ticket may pass the ring's completion watermark, but it
/// never ran).
struct Jobs {
    epoch: u64,
    completed: [u32; RING_IDS],
    /// The highest scheduler ticket observed complete per ring id. Rings
    /// complete in scheduler order, so a ticket at or below the watermark
    /// is done even after it left `pending`.
    done_ticket: [u32; RING_IDS],
    terminal: Option<FsError>,
    /// (scheduler ticket, hardware fence once emitted — `None` while the
    /// job is queued — context health, VMID the job ran in; 0 when not
    /// recorded).
    pending: Vec<(u64, Option<u64>, Arc<Health>, u8)>,
    /// Jobs a recovery failed while the submitter carried on, with their
    /// hardware fence (`None` for a job that failed before emission, which
    /// never ran) and their error, kept after they retire. Bounded: the
    /// oldest entries go first.
    failed: Vec<(u64, Option<u64>, FsError)>,
    /// When each recently completed job was first seen complete
    /// (`dma_fence_signal_timestamp` from `amdgpu_fence_process`), oldest
    /// first, at most [`SIGNAL_TIMES`].
    signalled_at: VecDeque<(u64, u64)>,
}
/// The ticket's ring id (the low four bits of its ring index).
fn jobs_ring_id(ticket: u64) -> usize {
    ((ticket >> 32) as u32 & 15) as usize
}
/// How many failed jobs keep their error after they retire.
const FAILED_KEPT: usize = 64; // linux: n/a (NARF bound)
impl Jobs {
    fn new(epoch: u64) -> Self {
        Self {
            epoch,
            completed: [0; RING_IDS],
            done_ticket: [0; RING_IDS],
            terminal: None,
            pending: Vec::new(),
            failed: Vec::new(),
            signalled_at: VecDeque::new(),
        }
    }
    /// Whether the job's hardware fence passed (or an older scheduler
    /// ticket's completion already subsumed it: rings complete in
    /// scheduler order, so the watermark answers for jobs that already
    /// left `pending`). A queued job has no hardware fence and never
    /// retires; a job that failed before emission never retires either,
    /// however far the watermark advanced past its ticket; a ticket of
    /// another epoch never retires here.
    fn retired(&self, ticket: u64) -> bool {
        let ring = (ticket >> 32) as u32;
        if ring & !15 != ring_index(self.epoch, 0) {
            return false;
        }
        if self
            .failed
            .iter()
            .find(|(t, _, _)| *t == ticket)
            .is_some_and(|(_, hw, _)| hw.is_none())
        {
            return false;
        }
        if self
            .pending
            .iter()
            .find(|(t, _, _, _)| *t == ticket)
            .is_some_and(|(_, hw, _, _)| hw.is_none())
        {
            return false;
        }
        let id = (ring & 15) as usize;
        if (ticket as u32).wrapping_sub(self.done_ticket[id]) as i32 <= 0 {
            return true;
        }
        self.hw(ticket).is_some_and(|hw| {
            self.completed
                .get(id)
                .is_some_and(|&done| signaled(done, hw as u32))
        })
    }
    /// The hardware fence of a queued-or-running job, if it was emitted.
    fn hw(&self, ticket: u64) -> Option<u64> {
        self.pending
            .iter()
            .find(|(t, _, _, _)| *t == ticket)
            .and_then(|(_, hw, _, _)| *hw)
    }
    /// Each ring's last observed completed sequence: the per-ring fence
    /// cache. Readers use it without touching the device; only a sample
    /// that proves more (or a fresh `observe`) moves a ring forward.
    fn completed(&self) -> [u32; RING_IDS] {
        self.completed
    }
    /// `observe` for one ring only: adopt `seq` when it is at or past the
    /// cached value (a stale sample never steps a ring back), retire that
    /// ring's newly completed jobs and stamp their signal times. The other
    /// ring's cached sequence — and its pending jobs — are untouched.
    /// Queued jobs have no hardware fence yet and never complete here.
    fn observe_ring(&mut self, ring: usize, seq: u32) {
        if self.terminal.is_some() {
            return;
        }
        let Some(done) = self.completed.get_mut(ring) else {
            return;
        };
        if !signaled(seq, *done) {
            return;
        }
        *done = seq;
        let completed = self.completed;
        let epoch = self.epoch;
        let now = narf_time::wall::monotonic_ns().max(1);
        let done_tickets: Vec<u64> = self
            .pending
            .iter()
            .filter_map(|(ticket, hw, _, _)| match hw {
                Some(hw) if jobs_ring_id(*ticket) == ring && job_done(epoch, completed, *hw) => {
                    Some(*ticket)
                }
                _ => None,
            })
            .collect();
        for ticket in &done_tickets {
            let id = jobs_ring_id(*ticket);
            self.done_ticket[id] = *ticket as u32;
            if self.signalled_at.len() == SIGNAL_TIMES {
                self.signalled_at.pop_front();
            }
            self.signalled_at.push_back((*ticket, now));
        }
        self.pending
            .retain(|(ticket, _, _, _)| !done_tickets.contains(ticket));
    }
    fn observe(&mut self, completed: [u32; RING_IDS]) {
        if self.terminal.is_some() {
            return;
        }
        self.completed = completed;
        let epoch = self.epoch;
        // amdgpu_fence_process: every job this sample completes signals now.
        // Queued jobs have no hardware fence yet and never complete here.
        let now = narf_time::wall::monotonic_ns().max(1);
        let done: Vec<u64> = self
            .pending
            .iter()
            .filter_map(|(ticket, hw, _, _)| match hw {
                Some(hw) if job_done(epoch, completed, *hw) => Some(*ticket),
                _ => None,
            })
            .collect();
        for ticket in &done {
            let id = jobs_ring_id(*ticket);
            self.done_ticket[id] = *ticket as u32;
            if self.signalled_at.len() == SIGNAL_TIMES {
                self.signalled_at.pop_front();
            }
            self.signalled_at.push_back((*ticket, now));
        }
        self.pending
            .retain(|(ticket, _, _, _)| !done.contains(ticket));
    }
    /// A job queued behind its dependencies, before its hardware fence
    /// exists: its scheduler ticket is already handed out, so waiters and
    /// the hang detector must find it, but nothing may treat it as running.
    fn queued(&mut self, ticket: u64, health: &Arc<Health>) {
        self.pending.push((ticket, None, health.clone(), 0));
    }
    /// The queued job was emitted with hardware fence `hw` on VMID `vmid`.
    fn published(&mut self, ticket: u64, hw: u64, vmid: u8) {
        if let Some(entry) = self.pending.iter_mut().find(|(t, _, _, _)| *t == ticket) {
            entry.1 = Some(hw);
            entry.3 = vmid;
        }
    }
    /// A queued job failed before emission (its dependencies never
    /// signalled, or its context died): record the error and drop the
    /// ledger entry, so no later sample treats it as a running job. The
    /// entry keeps no hardware fence, so it never retires — but note the
    /// bound: once `FAILED_KEPT` later failures evict it, the watermark
    /// may retire it, and a user-fence hold still deferred for it would
    /// then be written. That needs a failed job with a user fence followed
    /// by that many later failures; the client already knows it failed
    /// from `WAIT_CS`.
    fn fail_queued(&mut self, ticket: u64, error: FsError) {
        self.pending.retain(|(t, _, _, _)| *t != ticket);
        if self.failed.len() == FAILED_KEPT {
            self.failed.remove(0);
        }
        self.failed.push((ticket, None, error));
    }
    /// The oldest unfinished RUNNING job on `ring` (the one a timeout
    /// blames) and its VMID. Queued jobs have no hardware fence and cannot
    /// hang a ring. Consumed by the future hang-watchdog lane.
    #[allow(dead_code)]
    fn oldest(&self, ring: usize) -> Option<(u64, u8)> {
        self.pending
            .iter()
            .find(|(ticket, hw, _, _)| hw.is_some() && jobs_ring_id(*ticket) == ring)
            .map(|(ticket, _, _, vmid)| (*ticket, *vmid))
    }
    fn finish(&mut self, error: FsError) {
        if self.terminal.is_none() || error == FsError::NoDevice {
            self.terminal = Some(error);
        }
        for (_, _, health, _) in &self.pending {
            health.mark_canceled();
        }
    }
    fn submission_error(&self, health: &Health) -> Option<FsError> {
        match (health.error(), self.terminal) {
            // Device loss cancels pending contexts, but that bookkeeping
            // must not hide the device's terminal error on their next job.
            (Some(FsError::Canceled), Some(FsError::NoDevice)) => Some(FsError::NoDevice),
            (context, terminal) => context.or(terminal),
        }
    }
    /// A job on `ring` hung: the oldest job's context is guilty, every
    /// other job is abandoned (`-ECANCELED`). A watchdog lane calls this;
    /// there is no recovery owner yet, so the terminal error stands until
    /// the platform lane registers a new submitter.
    #[allow(dead_code)]
    fn hang(&mut self, ring: usize) {
        if self.terminal.is_none() {
            if let Some((_, _, health, _)) = self
                .pending
                .iter()
                .find(|(t, hw, _, _)| hw.is_some() && jobs_ring_id(*t) == ring)
            {
                health.mark_guilty();
            }
            self.finish(FsError::Canceled);
        }
    }
    /// When job `ticket` was seen complete (`Submitter::signal_time`).
    fn signal_time(&self, ticket: u64) -> Option<u64> {
        self.signalled_at
            .iter()
            .rev()
            .find(|(done, _)| *done == ticket)
            .map(|&(_, at)| at)
    }
    fn error(&self, ticket: u64) -> Option<FsError> {
        if let Some(&(_, _, error)) = self.failed.iter().find(|(t, _, _)| *t == ticket) {
            return Some(error);
        }
        if self.retired(ticket) {
            return None;
        }
        self.terminal.map(|error| {
            if error == FsError::Canceled {
                self.pending
                    .iter()
                    .find(|(t, _, _, _)| *t == ticket)
                    .and_then(|(_, _, h, _)| h.error())
                    .unwrap_or(error)
            } else {
                error
            }
        })
    }
}

// ── Submitter ──────────────────────────────────────────────────────

/// Client VMIDs the GMC owner lends for client work: 1–7 on GFX11
/// (8–15 stay KFD's, as `gmc_v11_0_sw_init` sets `first_kfd_vmid` 8).
/// Lane 3's owner lends this range; until it merges, the platform lane
/// passes the same range explicitly.
pub const CLIENT_VMIDS: (u8, u8) = (1, 7);

/// Bound on waiting out the per-ring throttle or for an idle VMID before
/// giving up with EBUSY.
const THROTTLE_NS: u64 = 10_000_000_000; // linux: n/a (NARF policy)
/// Cap on one fence-wait park. Waiters park on
/// `amdgpu_fence_navi22::wait_change`, so an IH EOP notify (or the Phoenix
/// service loop's sample) wakes them as soon as completion is observed;
/// this cap is only the lost-IRQ fallback that bounds how stale a sample
/// can get, as Linux's fence wait is IRQ-driven with no poll at all.
const POLL_NS: u64 = 1_000_000;
/// How long a cached fence sample stays fresh without an interrupt: a lost
/// IRQ must not leave a query stale forever. One fence poll interval.
const SAMPLE_MAX_AGE_NS: u64 = 1_000_000; // linux: n/a (NARF poll policy)

/// What the platform lane supplies to build a submitter.
#[derive(Clone, Copy, Debug)]
pub struct SubmitterConfig {
    /// The die this submitter runs on.
    pub die: Gfx11Die,
    /// The register windows the frames are encoded against.
    pub layout: Gfx11Layout,
    /// VM invalidation engine per ring ([gfx, compute]), from
    /// `amdgpu_gmc_allocate_vm_inv_eng`'s ring order.
    pub inv_engines: [u32; RING_IDS],
    /// Client VMID range the GMC owner lent.
    pub client_vmids: (u8, u8),
    /// Discovery GC geometry for the GDS wave-id limit, if known.
    pub gc: Option<GcInfo>,
}

/// The ticket ring index of ring `id` in recovery epoch `epoch`.
pub const fn ring_index(epoch: u64, id: usize) -> u32 {
    ((epoch as u32 & 0x07ff_ffff) << 4) | id as u32
}
/// Whether `ticket` completed, given each ring's completed sequence in
/// `epoch`. Tickets of another epoch were abandoned by a recovery.
pub fn job_done(epoch: u64, completed: [u32; RING_IDS], ticket: u64) -> bool {
    let index = (ticket >> 32) as u32;
    if index & !15 != ring_index(epoch, 0) {
        return true;
    }
    let done = completed.get((index & 15) as usize).copied().unwrap_or(0);
    signaled(done, ticket as u32)
}
/// The ring's scheduler entity for a job: Linux compares the entity's
/// fence context (`ring->current_ctx`), one per (open's VM, context) and
/// ring. Low 32 bits of the never-reused `VmState::owner` above the
/// context id; 0 is reserved for "none" and never produced (owners start
/// at 1).
pub const fn entity(owner: u64, ctx_id: u32) -> u64 {
    owner << 32 | ctx_id as u64
}
/// The submission request `amdgpu_vmid_grab` decides on, for a job of
/// `vm` at root `pd_addr` on ticket ring `ring`.
pub fn grab_request(
    vm: &VmState,
    pd_addr: u64,
    pasid: crate::amdgpu_vmid::Pasid,
    ring: u32,
) -> GrabRequest {
    GrabRequest {
        owner: vm.owner(),
        pd_addr,
        tlb_seq: vm.tlb_seq(),
        pasid,
        ring,
    }
}
/// The ring-side VM state of a job granted `grant`.
pub fn vm_ref(request: &GrabRequest, grant: Grant) -> VmRef {
    VmRef {
        vmid: grant.vmid,
        page_table_base: request.pd_addr,
        pasid: request.pasid,
        flush: grant.needs_flush,
        map_pasid: grant.map_pasid,
    }
}

/// RDNA3 has no gang scheduler: all IBs must name exactly one userspace
/// entity, even when several logical compute rings share a hardware queue.
/// Run before dependency waits and BO placement, and recheck at submission.
fn submission_ring(ibs: &[crate::amdgpu_cs::Ib]) -> Result<usize, FsError> {
    let first = ibs.first().ok_or(FsError::InvalidData)?;
    let ent = (first.ip_type, first.ip_instance, first.ring);
    let id = ring_id(ent.0, ent.1, ent.2).ok_or(FsError::InvalidData)?;
    if ibs.iter().any(|ib| {
        (ib.ip_type, ib.ip_instance, ib.ring) != ent
            || ib.flags & (uapi::AMDGPU_IB_FLAGS_SECURE | uapi::AMDGPU_IB_FLAG_CE) != 0
    }) {
        return Err(FsError::InvalidData);
    }
    Ok(id)
}

/// The Navi31/32/33 queues behind `AMDGPU_CS` on DRM card `card`.
///
/// No `Debug`: the backend is a trait object and the job ledger carries
/// fence state, neither of which has a useful debug form.
#[allow(missing_debug_implementations)]
pub struct Navi31Submitter {
    card: u32,
    die: Gfx11Die,
    layout: Gfx11Layout,
    hub: GfxHubRegs,
    backend: Arc<dyn RingBackend>,
    /// Recovery epoch. 0 until a recovery owner exists: a recovery
    /// registers a new submitter with a fresh manager, so every VMID is
    /// flushed and remapped before its next use.
    epoch: u64,
    vmids: IrqSafeSpinLock<VmidManager>,
    /// One lock per ring, not one for both: a submit on the GFX ring
    /// never waits on a submit (or a fence sample) on the compute ring.
    rings: [IrqSafeSpinLock<RingState>; RING_IDS],
    inv_engines: [u32; RING_IDS],
    admission: [crate::amdgpu_admission::Queue; RING_IDS],
    /// Scheduler sequences per ring id, handed out at queue time. A ticket
    /// is not a hardware fence: the drainer allocates the hardware fence
    /// when it emits the job.
    tickets: IrqSafeSpinLock<[u32; RING_IDS]>,
    /// Per-ring FIFO of jobs waiting to emit. One drainer per ring serves
    /// its queue in order; `submit` only enqueues.
    queues: [crate::amdgpu_cs::SubmitQueue; RING_IDS],
    jobs: IrqSafeSpinLock<Jobs>,
    /// Tickets whose user fence the ring wrote at emit time (see
    /// `amdgpu_cs::WrittenUserFences`).
    written: crate::amdgpu_cs::WrittenUserFences,
    /// `amdgpu_fence_navi22::change_sequence()` at the last full sample,
    /// and the monotonic instant of that sample: `progress()` returns the
    /// cached per-ring sequences without touching the device while neither
    /// has moved (bounded by `SAMPLE_MAX_AGE_NS` below).
    last_change: core::sync::atomic::AtomicU64,
    sampled_at: core::sync::atomic::AtomicU64,
    /// FULLSCREEN_3D workload profile for the GFX ring: the SMU hint
    /// Linux sends on first GFX use. Only Navi31 sends it — it is the
    /// one GFX11 die with a retained SMU owner carrying
    /// `SetWorkloadMask` (SMU 13.0.0, 0x24); Navi32 has no boot path,
    /// Navi33's 13.0.7 layout is ungrounded, and Phoenix's SMU 13.0.4
    /// has no such message (see `amdgpu_workload_profile`).
    workload: IrqSafeSpinLock<crate::amdgpu_workload_profile::WorkloadProfile>,
    /// The clear-state preamble has been installed on the gfx ring.
    /// Submissions before it are refused: the CP would run client IBs
    /// against whatever context state the ring held before.
    preamble: AtomicBool,
}

static CURRENT: IrqSafeSpinLock<Option<alloc::sync::Weak<Navi31Submitter>>> =
    IrqSafeSpinLock::new(None);

/// The current submitter, if one is registered and alive.
fn current() -> Option<Arc<Navi31Submitter>> {
    CURRENT.lock().as_ref().and_then(alloc::sync::Weak::upgrade)
}

/// Abandon every outstanding job with `error` (device loss / watchdog).
/// A recovery lane calls this; it finishes the ledger, it does not retire
/// memory — only observed writebacks do that.
#[allow(dead_code)]
pub(crate) fn abandon(error: FsError) {
    if let Some(submitter) = current() {
        submitter.jobs.lock().finish(error);
    }
}

/// Current native Phoenix readiness, including terminal/lost-device state.
pub(crate) fn ready(card: u32) -> bool {
    current()
        .filter(|s| s.card == card && s.die == Gfx11Die::Phoenix && s.preamble_installed())
        .is_some_and(|s| s.progress().is_some())
}

/// One job's inputs to [`Navi31Submitter::encode_and_emit`]: the VMID
/// request and grant, the owning context, and the IBs.
struct Emit<'a> {
    request: &'a GrabRequest,
    grant: Grant,
    context: u64,
    ibs: &'a [Ib],
    /// Ring-written user fence: the client's fence slot and this ring's
    /// ticket index (`None`: CPU fallback on retire).
    user_fence: Option<(u64, u32)>,
}

impl Navi31Submitter {
    /// Build the submitter over `backend`'s rings. Does not register it:
    /// [`register`](Self::register) does that, after the platform lane
    /// has installed the preamble and proven the rings.
    pub fn new(card: u32, config: SubmitterConfig, backend: Arc<dyn RingBackend>) -> Arc<Self> {
        Self::new_epoch(card, config, backend, 0)
    }

    /// A fresh physical queue lifetime must use a fresh ticket epoch, so
    /// its completions cannot retire an older owner's quarantined work.
    pub(crate) fn new_epoch(
        card: u32,
        config: SubmitterConfig,
        backend: Arc<dyn RingBackend>,
        epoch: u64,
    ) -> Arc<Self> {
        let mut rings = [RingState::new(), RingState::new()];
        for state in &mut rings {
            state.configure_gds(config.gc);
        }
        Arc::new(Self {
            card,
            die: config.die,
            layout: config.layout,
            hub: gfxhub_regs(config.die),
            backend,
            epoch,
            vmids: IrqSafeSpinLock::new(VmidManager::new(
                config.client_vmids.0,
                config.client_vmids.1,
            )),
            rings: rings.map(IrqSafeSpinLock::new),
            inv_engines: config.inv_engines,
            admission: [
                crate::amdgpu_admission::Queue::new(),
                crate::amdgpu_admission::Queue::new(),
            ],
            tickets: IrqSafeSpinLock::new([0; RING_IDS]),
            queues: [const { crate::amdgpu_cs::SubmitQueue::new() }; RING_IDS],
            jobs: IrqSafeSpinLock::new(Jobs::new(epoch)),
            written: crate::amdgpu_cs::WrittenUserFences::new(),
            last_change: core::sync::atomic::AtomicU64::new(0),
            sampled_at: core::sync::atomic::AtomicU64::new(0),
            workload: IrqSafeSpinLock::new(crate::amdgpu_workload_profile::WorkloadProfile::new()),
            preamble: AtomicBool::new(false),
        })
    }

    /// Build the submitter and let DRM card `card`'s clients submit
    /// through it. Called with the platform owner held, after a bring-up
    /// whose ring tests passed and whose preamble is installed.
    pub fn register(
        card: u32,
        config: SubmitterConfig,
        backend: Arc<dyn RingBackend>,
    ) -> Arc<Self> {
        let submitter = Self::new(card, config, backend);
        *CURRENT.lock() = Some(Arc::downgrade(&submitter));
        crate::amdgpu_cs::register_submitter(card, submitter.clone());
        submitter
    }

    /// Bind a unique, still-unpublished engine to its final DRM index.
    /// Current/registry weak or strong references make Arc::get_mut fail.
    pub(crate) fn bind_card(this: &mut Arc<Self>, card: u32) -> Result<(), Error> {
        let engine = Arc::get_mut(this).ok_or(Error::Busy)?;
        if engine.rings.iter().any(|r| r.lock().seq != 0) {
            return Err(Error::Busy);
        }
        engine.card = card;
        Ok(())
    }
    /// Publish an already prepared and preamble-proven submitter. Native
    /// platforms call this only after their independent execution probes.
    pub(crate) fn publish(self: &Arc<Self>) -> Result<(), Error> {
        if !self.preamble_installed() {
            return Err(Error::Invalid);
        }
        self.sample().ok_or(Error::NoDevice)?;
        *CURRENT.lock() = Some(Arc::downgrade(self));
        crate::amdgpu_cs::register_submitter(self.card, self.clone());
        Ok(())
    }

    /// Stop accepting submissions for DRM card `card`.
    pub fn unregister(card: u32) {
        crate::amdgpu_cs::unregister_submitter(card);
        if let Some(submitter) = current().filter(|s| s.card == card) {
            let _ = submitter.progress();
            submitter.backend.withdraw();
            submitter.jobs.lock().finish(FsError::NoDevice);
        }
    }

    /// A service pass only observes real writebacks, including after lost IVs.
    pub(crate) fn poll_clients(&self) -> bool {
        let ready = self.progress().is_some();
        crate::amdgpu_fence_navi22::notify_all();
        ready
    }
    /// Linux `amdgpu_gfx_profile_ring_begin_use` on the GFX ring: the
    /// first submission of a busy period sends
    /// `SetWorkloadMask(FULLSCREEN_3D_MASK)` and spawns the idle watch;
    /// later submissions only bump the generation. A failed send rolls
    /// the period back so the next submission retries; the submission
    /// itself is never failed by a hint. Runs before queueing, holding
    /// no lock, so the mailbox transaction can never stall the submit
    /// path's owners. Navi31 only (see the `workload` field).
    async fn begin_gfx_workload(&self) {
        use crate::amdgpu_workload_profile::{BeginUse, FULLSCREEN_3D_MASK};
        if self.die != Gfx11Die::Navi31 {
            return;
        }
        if self.workload.lock().begin_use() != BeginUse::SendAndWatch {
            return;
        }
        match send_workload_mask(FULLSCREEN_3D_MASK).await {
            Ok(()) => {
                narf_scheduler::spawn(workload_idle_watch(self.epoch));
            }
            Err(error) => {
                use core::fmt::Write;
                let _ = writeln!(
                    narf_console::Writer,
                    "amdgpu: navi31 workload mask set: {error:?}"
                );
                self.workload.lock().abort_begin_use();
            }
        }
    }
    /// Whether a GFX job is still queued or running, after sampling
    /// completions so a just-retired job does not hold the profile.
    /// The idle watch re-arms while this holds (Linux
    /// `amdgpu_gfx_profile_idle_work_handler` clears only with no GFX
    /// fence still emitted), so a job running past the idle timeout
    /// keeps the FULLSCREEN_3D mask instead of dropping it mid-job.
    /// A terminal ledger answers `false`: its pending entries are
    /// quarantined, never retiring, and the watch must still reach
    /// the clear instead of re-arming forever.
    fn gfx_job_pending(&self) -> bool {
        if self.progress().is_none() {
            return false;
        }
        self.jobs
            .lock()
            .pending
            .iter()
            .any(|(ticket, _, _, _)| jobs_ring_id(*ticket) == 0)
    }
    /// One bounded hang watcher for a published native queue lifetime.
    /// It observes normal writebacks first; a timeout wakes clients with
    /// errors but never supplies a physical-retirement receipt.
    pub(crate) fn start_watchdog(self: &Arc<Self>) {
        let weak = Arc::downgrade(self);
        narf_scheduler::spawn(async move {
            let mut seen = [None; RING_IDS];
            loop {
                narf_time::SleepUntil::new(narf_time::Deadline::after_ms(10).as_instant()).await;
                let Some(engine) = weak.upgrade() else {
                    return;
                };
                if engine.progress().is_none() {
                    engine.backend.withdraw();
                    return;
                }
                let now = narf_time::monotonic_ns();
                let mut timed_out = None;
                for (ring, seen) in seen.iter_mut().enumerate() {
                    let oldest = engine.jobs.lock().oldest(ring).map(|j| j.0);
                    let previous = seen.as_ref().map(|&(ticket, _)| ticket);
                    if oldest != previous {
                        *seen = oldest.map(|t| (t, now));
                    }
                    if seen.is_some_and(|(_, at)| now.saturating_sub(at) >= THROTTLE_NS) {
                        timed_out = Some(ring);
                        break;
                    }
                }
                if let Some(ring) = timed_out {
                    // A completion may have landed at the deadline. Observe
                    // once more before blaming the still-pending oldest job.
                    if engine.progress().is_none() {
                        engine.backend.withdraw();
                        return;
                    }
                    let pending = engine.jobs.lock().oldest(ring);
                    let Some((ticket, vmid)) = pending else {
                        continue;
                    };
                    if seen[ring].map(|(previous, _)| previous) != Some(ticket) {
                        continue;
                    }
                    // The diagnosis names the job's hardware fence, not
                    // its scheduler ticket.
                    let hw = engine.jobs.lock().hw(ticket).unwrap_or(ticket);
                    engine.backend.diagnose_timeout(
                        if ring == 0 { Ring::Gfx } else { Ring::Compute },
                        hw as u32,
                        vmid,
                    );
                    engine.jobs.lock().hang(ring);
                    engine.backend.withdraw();
                    crate::amdgpu_fence_navi22::notify_all();
                    use core::fmt::Write as _;
                    let _ = writeln!(
                        narf_console::Writer,
                        "amdgpu: Phoenix client ring {ring} timed out; unconfirmed memory retained"
                    );
                    if engine.die == Gfx11Die::Phoenix
                        && crate::amdgpu_platform::gpu_recovery_enabled()
                    {
                        if let Err(error) = crate::amdgpu_platform::recover().await {
                            let _ = writeln!(
                                narf_console::Writer,
                                "amdgpu: phoenix recovery failed: {error:?}"
                            );
                        }
                    }
                    return;
                }
            }
        });
    }

    /// The die this submitter runs on.
    pub fn die(&self) -> Gfx11Die {
        self.die
    }

    /// Whether the clear-state preamble has been installed.
    pub fn preamble_installed(&self) -> bool {
        self.preamble.load(Ordering::Acquire)
    }

    /// Install the clear-state preamble on the gfx ring:
    /// `gfx_v11_0_cp_gfx_start` — the 960-dword CSB
    /// ([`CSB_DWORDS`](crate::amdgpu_clearstate::CSB_DWORDS)) — and, when
    /// the card runs two gfx rings, the second ring's `CLEAR_STATE` copy.
    /// `gc_base_1` is the layout's GC BASE_IDX 1 dword base. The
    /// tile-steering override is [`TILE_STEERING_OVERRIDE`] (0 on GFX11).
    ///
    /// Fails closed (`Error::Invalid`) when the GC window-1 base puts the
    /// tile-steering register outside the context aperture, and
    /// (`Error::NoDevice`) when a ring the backend does not provision is
    /// named. Re-installing is harmless (Linux re-emits it on resume).
    pub fn install_preamble(&self, num_gfx_rings: u32) -> Result<(), Error> {
        let dws = match amdgpu_clearstate::build_preamble(
            self.layout.gc_base_1,
            TILE_STEERING_OVERRIDE,
        ) {
            Some(dws) => dws,
            None => return Err(Error::Invalid),
        };
        self.backend.emit(Ring::Gfx, &dws)?;
        if num_gfx_rings > 1 {
            self.backend.emit(
                Ring::GfxSecondary,
                &amdgpu_clearstate::build_secondary_ring_clear_state(),
            )?;
        }
        self.preamble.store(true, Ordering::Release);
        Ok(())
    }

    /// Every ring's completed sequence, retiring what completed jobs held.
    /// `None` when the device stopped answering. A dark sample finishes
    /// the ledger with `NoDevice`: the loss is terminal, so `error()`
    /// must surface it and later submissions must refuse, instead of
    /// leaving every waiter to re-discover the loss on its own poll.
    /// The per-ring completed sequences, cached and updated from IRQ: a
    /// fence query reads the cache, not the device. A full sample runs
    /// only when an interrupt landed since the last one, or the cached
    /// snapshot is older than `SAMPLE_MAX_AGE_NS` (a lost IRQ must not
    /// leave a query stale forever). The cached path still observes and
    /// retires, so a job emitted after the last sample retires as soon as
    /// its sequence is already covered — with no MMIO at all.
    fn progress(&self) -> Option<[u32; RING_IDS]> {
        use core::sync::atomic::Ordering;
        if self.jobs.lock().terminal.is_some() {
            return None;
        }
        let now = narf_time::monotonic_ns();
        let changed = crate::amdgpu_fence_navi22::change_sequence();
        if self.last_change.load(Ordering::Acquire) == changed
            && now.saturating_sub(self.sampled_at.load(Ordering::Acquire)) < SAMPLE_MAX_AGE_NS
        {
            let completed = self.jobs.lock().completed();
            self.jobs.lock().observe(completed);
            // As below: the ledger translates each scheduler ticket to its
            // hardware fence before its held memory may retire.
            crate::amdgpu_cs::retire(self.card, &|t| self.jobs.lock().retired(t));
            return Some(completed);
        }
        let (completed, _) = match self.sample() {
            Some(sample) => sample,
            None => {
                self.jobs.lock().finish(FsError::NoDevice);
                return None;
            }
        };
        self.last_change.store(changed, Ordering::Release);
        self.sampled_at
            .store(narf_time::monotonic_ns(), Ordering::Release);
        {
            let mut jobs = self.jobs.lock();
            if jobs.terminal.is_some() {
                return None;
            }
            jobs.observe(completed);
        }
        // Tickets are scheduler sequences, not hardware fences: the
        // ledger translates each one before deciding its held memory may
        // retire. Comparing a scheduler ticket with the hardware
        // completions would free a queued job's user fence before it ran.
        crate::amdgpu_cs::retire(self.card, &|t| self.jobs.lock().retired(t));
        Some(completed)
    }

    /// One ring's completed sequence, sampled and adopted into the cache.
    /// `None` when the device stopped answering (the ledger is finished
    /// with `NoDevice`) or the submitter is already terminal: the caller
    /// still checks the ledger first, so a terminal error is not masked.
    fn progress_ring(&self, id: usize) -> Option<u32> {
        if self.jobs.lock().terminal.is_some() {
            return None;
        }
        let ring = if id == 0 { Ring::Gfx } else { Ring::Compute };
        let seq = if self.backend.fence_address(ring).is_some() {
            self.backend.completed(ring)
        } else {
            Some(0)
        };
        let Some(seq) = seq else {
            self.jobs.lock().finish(FsError::NoDevice);
            return None;
        };
        let completed = {
            let mut jobs = self.jobs.lock();
            if jobs.terminal.is_some() {
                return None;
            }
            jobs.observe_ring(id, seq);
            jobs.completed()
        };
        // Tickets are scheduler sequences, not hardware fences: retire
        // through the ledger, which translates each one (a queued job has
        // no hardware fence and never retires here).
        crate::amdgpu_cs::retire(self.card, &|t| self.jobs.lock().retired(t));
        Some(completed[id])
    }

    /// Sample both rings' fence writebacks (job + VM-programming).
    /// `None` when a provisioned ring stopped answering.
    fn sample(&self) -> Option<([u32; RING_IDS], [u32; RING_IDS])> {
        let mut completed = [0; RING_IDS];
        let mut vm_completed = [0; RING_IDS];
        for (id, ring) in [Ring::Gfx, Ring::Compute].iter().enumerate() {
            if self.backend.fence_address(*ring).is_some() {
                completed[id] = self.backend.completed(*ring)?;
                vm_completed[id] = self.backend.vm_completed(*ring)?;
            }
        }
        Some((completed, vm_completed))
    }

    /// Every ring's VM-programming completed sequence. `None` when the
    /// device stopped answering.
    fn vm_progress(&self) -> Option<[u32; RING_IDS]> {
        self.sample().map(|(_, vm)| vm)
    }

    /// Park until the next fence notify or `POLL_NS` elapses, whichever is
    /// first, never past `deadline_ns`. `observed` is the change sequence
    /// captured before the caller's sample, so a notify that landed
    /// between sampling and parking still wakes the wait immediately.
    async fn park(observed: u64, deadline_ns: u64) {
        let cap = deadline_ns.min(narf_time::monotonic_ns().saturating_add(POLL_NS));
        crate::amdgpu_fence_navi22::wait_change(observed, cap).await;
    }

    async fn wait_for(&self, ticket: u64, deadline_ns: u64) -> Result<bool, FsError> {
        // A ticket of another recovery epoch was abandoned by that
        // recovery; report done so waiters cannot wedge.
        if (ticket >> 32) as u32 & !15 != ring_index(self.epoch, 0) {
            return Ok(true);
        }
        loop {
            let observed = crate::amdgpu_fence_navi22::change_sequence();
            if let Some(error) = self.jobs.lock().error(ticket) {
                return Err(error);
            }
            if self.jobs.lock().retired(ticket) {
                return Ok(true);
            }
            let completed = self.progress().ok_or(FsError::NoDevice)?;
            // A queued job has no hardware fence yet: wait for the drainer
            // to publish it (or fail it) rather than comparing its
            // scheduler ticket with hardware sequences.
            if let Some(hw) = self.jobs.lock().hw(ticket) {
                if job_done(self.epoch, completed, hw) {
                    return Ok(true);
                }
            }
            if narf_time::monotonic_ns() >= deadline_ns {
                return Ok(false);
            }
            Self::park(observed, deadline_ns).await;
        }
    }

    /// Wait for a hardware fence (the throttle's older sequence), by
    /// sampling writebacks. Unlike [`wait_for`](Self::wait_for), the
    /// sequence is a ring sequence, not a scheduler ticket.
    async fn wait_hw(&self, ticket: u64, deadline_ns: u64) -> Result<bool, FsError> {
        loop {
            let observed = crate::amdgpu_fence_navi22::change_sequence();
            let completed = self.progress().ok_or(FsError::NoDevice)?;
            if job_done(self.epoch, completed, ticket) {
                return Ok(true);
            }
            if narf_time::monotonic_ns() >= deadline_ns {
                return Ok(false);
            }
            Self::park(observed, deadline_ns).await;
        }
    }

    /// The fence that must signal before another submission may be queued.
    fn throttle_seq(state: &RingState) -> u32 {
        state.seq.wrapping_sub(HW_SUBMISSIONS - 1)
    }

    /// Encode one job's frame and emit it on ring `id`. `completed` is
    /// the sampled fence progress the throttle checks. The ring's sequence
    /// advances only on a successful emit, so a refused frame never
    /// consumes a fence the throttle would wait for.
    fn encode_and_emit(
        &self,
        id: usize,
        state: &mut RingState,
        job: Emit<'_>,
        completed: [u32; RING_IDS],
    ) -> Result<u32, Error> {
        let ring = match id {
            0 => Ring::Gfx,
            _ => Ring::Compute,
        };
        if !signaled(completed[id], Self::throttle_seq(state)) {
            return Err(Error::Busy);
        }
        let fence = self.backend.fence_address(ring).ok_or(Error::NoDevice)?;
        let vm_fence = self.backend.vm_fence_address(ring).ok_or(Error::NoDevice)?;
        let seq = state.seq.wrapping_add(1).max(1);
        // amdgpu_ib_schedule: need_ctx_switch ||
        // amdgpu_vm_need_pipeline_sync.
        let context_switch = state.context != job.context;
        let vm = vm_ref(job.request, job.grant);
        let sync = (vm.flush || context_switch).then_some((fence, state.seq));
        let frame = Frame {
            gfx: ring == Ring::Gfx,
            engine: self.inv_engines[id],
            sync,
            flush: vm.flush.then_some(vm),
            pasid_map: vm.map_pasid.then_some((
                self.layout.oss_base + IH_VMID_0_LUT + u32::from(vm.vmid),
                vm.pasid,
            )),
            vm_fence: (vm.flush || vm.map_pasid).then_some((vm_fence, seq)),
            vmid: vm.vmid,
            context_switch,
            gds_max_wave_id: state.gds_max_wave_id,
            ibs: job.ibs,
            fence,
            seq,
            user_fence: job
                .user_fence
                .map(|(address, index)| (address, (u64::from(index) << 32) | u64::from(seq))),
        };
        let words = encode_cp(&self.layout, &self.hub, &frame)?;
        self.backend.emit(ring, &words)?;
        state.seq = seq;
        state.context = job.context;
        Ok(seq)
    }
    /// The next scheduler ticket on ring `id` (sequence 0 is never handed
    /// out, so a zero sequence stays "no job").
    fn alloc_ticket(&self, id: usize) -> u64 {
        let mut tickets = self.tickets.lock();
        let seq = tickets[id].wrapping_add(1).max(1);
        tickets[id] = seq;
        u64::from(ring_index(self.epoch, id)) << 32 | u64::from(seq)
    }
    /// Serve ring `id`'s queue until it empties: wait for each job's
    /// dependencies (bounded), emit it, record its hardware fence; a job
    /// whose dependencies never signal, or whose context died, fails with
    /// its error and the ring moves on.
    async fn drain(self: Arc<Self>, id: usize) {
        loop {
            let Some(popped) = self.queues[id].pop() else {
                if self.queues[id].stand_down() {
                    return;
                }
                continue;
            };
            // The popped job is owned by this drainer until it emits or
            // fails: if this future is dropped while parked on a
            // dependency or a busy backend, the guard puts the job back
            // at the head of its ring's queue instead of losing it.
            let guard = crate::amdgpu_cs::RequeueOnDrop::new(&self.queues[id], popped);
            let job = guard.job();
            if job.health.reset_epoch() != crate::amdgpu_ctx::recoveries() {
                job.health.mark_canceled();
                let ticket = job.ticket;
                self.jobs.lock().fail_queued(ticket, FsError::Canceled);
                guard.disarm();
                continue;
            }
            if let Some(error) = self.jobs.lock().submission_error(&job.health) {
                let ticket = job.ticket;
                self.jobs.lock().fail_queued(ticket, error);
                guard.disarm();
                continue;
            }
            if let Err(error) =
                crate::amdgpu_cs::wait_deps(self.card, &job.deps, crate::amdgpu_cs::dep_deadline())
                    .await
            {
                let ticket = job.ticket;
                self.jobs.lock().fail_queued(ticket, error);
                guard.disarm();
                continue;
            }
            if let Err(error) = self.emit(job, id).await {
                let ticket = job.ticket;
                self.jobs.lock().fail_queued(ticket, error);
            }
            guard.disarm();
        }
    }
    /// One admission permit for ring `id`, with the same 10 s bound the
    /// ioctl used to wait for one. The drainer is the ring's only
    /// submitter, so this is uncontended in practice; the bound stands
    /// for a future concurrent submitter.
    async fn admit(&self, id: usize) -> Result<crate::amdgpu_admission::Permit<'_>, FsError> {
        let mut admission = core::pin::pin!(self.admission[id].enter());
        let mut timeout = core::pin::pin!(narf_time::SleepUntil::new(
            narf_time::Deadline::after_ns(THROTTLE_NS).as_instant(),
        ));
        core::future::poll_fn(|cx| {
            if let core::task::Poll::Ready(permit) = admission.as_mut().poll(cx) {
                return core::task::Poll::Ready(Ok(permit));
            }
            if timeout.as_mut().poll(cx).is_ready() {
                return core::task::Poll::Ready(Err(FsError::Busy));
            }
            core::task::Poll::Pending
        })
        .await
    }
    /// Emit one queued job on ring `id`: the old `submit` body, now run by
    /// the ring's drainer instead of the ioctl.
    async fn emit(&self, job: &crate::amdgpu_cs::QueuedJob, id: usize) -> Result<(), FsError> {
        let vm = &job.vm;
        let submission = &job.submission;
        let health = &job.health;
        if health.reset_epoch() != crate::amdgpu_ctx::recoveries() {
            health.mark_canceled();
            return Err(FsError::Canceled);
        }
        if let Some(error) = self.jobs.lock().submission_error(health) {
            return Err(error);
        }
        if vm.geometry() != Geometry::GMC11 {
            return Err(FsError::InvalidData);
        }
        if !self.preamble.load(Ordering::Acquire) {
            return Err(FsError::InvalidData);
        }
        let ibs: Vec<Ib> = submission.ibs.iter().map(Ib::from).collect();
        let page_table_base = vm.root_pde().ok_or(FsError::InvalidData)?;
        let pasid = vm.pasid().ok_or(FsError::NoSpace)?;
        let index = ring_index(self.epoch, id);
        let request = grab_request(vm, page_table_base, pasid, index);
        let context = entity(request.owner, submission.ctx_id);
        let deadline = narf_time::monotonic_ns().saturating_add(THROTTLE_NS);
        // The ring writes the user fence after the job fence when the
        // slot is 8-byte aligned (a 64-bit RELEASE_MEM needs it);
        // otherwise the CPU fallback writes on retire.
        let user_fence = submission
            .user_fence_addr
            .filter(|&address| address % 8 == 0)
            .map(|address| (address, index));
        loop {
            let observed = crate::amdgpu_fence_navi22::change_sequence();
            // The admission permit is held only around one emit
            // attempt: a throttle or VMID wait must not park it.
            let _permit = self.admit(id).await?;
            if health.reset_epoch() != crate::amdgpu_ctx::recoveries() {
                health.mark_canceled();
                return Err(FsError::Canceled);
            }
            if let Some(error) = self.jobs.lock().submission_error(health) {
                return Err(error);
            }
            let completed = self.progress().ok_or(FsError::NoDevice)?;
            let vm_completed = self.vm_progress().ok_or(FsError::NoDevice)?;
            let epoch = self.epoch;
            let done = |t: u64| {
                if t & (1 << 63) != 0 {
                    job_done(epoch, vm_completed, t & !(1 << 63))
                } else {
                    job_done(epoch, completed, t)
                }
            };
            let grant = self.vmids.lock().grab(request, &done);
            let Some(grant) = grant else {
                // amdgpu_vmid_grab_idle: every client VMID still has
                // an unfinished job; wait without holding anything.
                drop(_permit);
                if narf_time::monotonic_ns() >= deadline {
                    return Err(FsError::Busy);
                }
                Self::park(observed, deadline).await;
                continue;
            };
            let result = {
                // Only this ring's state lock is taken, for the emit
                // itself: a submit on GFX never waits on compute.
                let mut ring_state = self.rings[id].lock();
                self.encode_and_emit(
                    id,
                    &mut ring_state,
                    Emit {
                        request: &request,
                        grant,
                        context,
                        ibs: &ibs,
                        user_fence,
                    },
                    completed,
                )
            };
            match result {
                Ok(seq) => {
                    let ticket = u64::from(index) << 32 | u64::from(seq);
                    self.vmids
                        .lock()
                        .commit_with_flush(request, grant, ticket, ticket | (1 << 63));
                    if user_fence.is_some() {
                        self.written.note(ticket);
                    }
                    self.jobs.lock().published(job.ticket, ticket, grant.vmid);
                    break;
                }
                Err(Error::Busy) => {
                    // Two jobs in flight: wait for the older without
                    // holding anything.
                    drop(_permit);
                    let oldest = {
                        let state = self.rings[id].lock();
                        u64::from(index) << 32 | u64::from(Self::throttle_seq(&state))
                    };
                    // Backend capacity can be exhausted even when the
                    // throttle fence already signalled (or before the
                    // first client job exists). Never retry that Ready
                    // future in a tight loop inside this executor poll.
                    if narf_time::monotonic_ns() >= deadline
                        || !self.wait_hw(oldest, deadline).await?
                    {
                        let ring = if id == 0 { Ring::Gfx } else { Ring::Compute };
                        let sequence = self.rings[id].lock().seq.wrapping_add(1).max(1);
                        use core::fmt::Write as _;
                        let _ = writeln!(narf_console::Writer,
                                "amdgpu: GFX11 {ring:?} admission timed out before seq={sequence} vmid={}; no new job published", grant.vmid);
                        self.backend.diagnose_timeout(ring, sequence, grant.vmid);
                        return Err(FsError::Busy);
                    }
                    narf_scheduler::yield_now().await;
                    Self::park(observed, deadline).await;
                }
                Err(error) => return Err(error.to_fs()),
            }
        }
        let _ = self.progress();
        Ok(())
    }
}

/// One `SetWorkloadMask` transaction on the installed Navi31 SMU.
/// `Invalid` when no SMU is installed — a boot that failed before its
/// SMU stage, or a die sharing this submitter without the message —
/// so the caller treats it as a skipped send, not a device error.
async fn send_workload_mask(mask: u32) -> Result<(), crate::amdgpu_smu_navi31::Error> {
    let mut slot = crate::amdgpu_smu_navi31::lock().await;
    let smu = slot
        .as_mut()
        .ok_or(crate::amdgpu_smu_navi31::Error::Invalid)?;
    smu.set_workload_mask(mask).await
}

/// Linux `amdgpu_gfx_profile_idle_work_handler`: after
/// `IDLE_TIMEOUT_MS` with no GFX job queued or running, clear the
/// mask; while a GFX job is still pending the watch re-arms for
/// another timeout, and a submission racing the clear re-sets the
/// mask and the watch keeps running.
/// A failed clear send retries after another timeout instead of
/// dropping the period — the state machine still mirrors PMFW.
/// Exits when the mask is clear or the submitter is gone (recovery).
/// The submitter is re-fetched for every state-machine step and never
/// held across an await, so the watch future stays `'static`.
async fn workload_idle_watch(epoch: u64) {
    use crate::amdgpu_workload_profile::{
        ClearOutcome, ClearStep, CLEAR_MASK, FULLSCREEN_3D_MASK, IDLE_TIMEOUT_MS,
    };
    loop {
        narf_time::SleepUntil::new(narf_time::Deadline::after_ms(IDLE_TIMEOUT_MS).as_instant())
            .await;
        let Some(submitter) = current().filter(|s| s.epoch == epoch) else {
            return;
        };
        if submitter.gfx_job_pending() {
            // A GFX fence is still emitted (or the job is queued
            // behind its dependencies): Linux re-arms instead of
            // clearing the profile under a running job. The state
            // machine is untouched, so the generation check on the
            // eventual clear still catches a submission that arrived
            // meanwhile.
            continue;
        }
        let step = submitter.workload.lock().begin_clear();
        let generation = match step {
            ClearStep::Done => return,
            ClearStep::Send(generation) => generation,
        };
        drop(submitter);
        match send_workload_mask(CLEAR_MASK).await {
            Ok(()) => {
                let Some(submitter) = current().filter(|s| s.epoch == epoch) else {
                    return;
                };
                let outcome = submitter.workload.lock().end_clear(generation);
                match outcome {
                    ClearOutcome::Cleared => return,
                    ClearOutcome::Resend => {
                        drop(submitter);
                        // A submission raced the clear: re-set the mask,
                        // then keep watching for the next idle second.
                        if send_workload_mask(FULLSCREEN_3D_MASK).await.is_err() {
                            // PMFW kept the clear but never got the mask
                            // back; roll the period back so the next
                            // submission re-sends it, and stop watching.
                            if let Some(submitter) = current().filter(|s| s.epoch == epoch) {
                                submitter.workload.lock().abort_begin_use();
                            }
                            return;
                        }
                    }
                }
            }
            Err(_) => {
                // The mask is still set in PMFW; retry after another
                // idle timeout. The state machine is untouched, so the
                // generation check on the retry still catches a
                // submission that arrived meanwhile.
                continue;
            }
        }
    }
}

impl crate::amdgpu_cs::Submitter for Navi31Submitter {
    fn validate_submission(
        &self,
        submission: &crate::amdgpu_cs::Submission,
    ) -> Result<(), FsError> {
        self.jobs.lock().terminal.map_or(Ok(()), Err)?;
        submission_ring(&submission.ibs).map(|_| ())
    }
    fn ring_for(&self, ip_type: u32, ip_instance: u32, ring: u32) -> Option<u32> {
        if self.jobs.lock().terminal.is_some() {
            return None;
        }
        ring_id(ip_type, ip_instance, ring)
            .filter(|&id| {
                let r = if id == 0 { Ring::Gfx } else { Ring::Compute };
                self.backend.fence_address(r).is_some()
            })
            .map(|id| ring_index(self.epoch, id))
    }
    /// `ring` is a ticket ring index (`ring_for`); its low four bits are the
    /// ring id.
    fn max_ibs(&self, ring: u32) -> u32 {
        match ring & 15 {
            0 => MAX_IBS_GFX as u32,
            1 => MAX_IBS_COMPUTE as u32,
            _ => 0,
        }
    }
    fn signalled(&self, ticket: u64) -> bool {
        // A ticket of another recovery epoch was abandoned by that
        // recovery; report done so waiters cannot wedge.
        if (ticket >> 32) as u32 & !15 != ring_index(self.epoch, 0) {
            return true;
        }
        // A vanished device makes no more progress; report done so waiters
        // cannot wedge.
        if self.progress().is_none() {
            return true;
        }
        if self.jobs.lock().retired(ticket) || self.jobs.lock().error(ticket).is_some() {
            return true;
        }
        // Not proven by the cache: `progress()` serves a snapshot up to
        // SAMPLE_MAX_AGE_NS old, invalidated only by a fence IRQ, so a
        // fence completed — or a device gone dark — since the last sample
        // is invisible to a one-shot query. Sample only this ticket's
        // ring before answering false, as `retired` already does (and as
        // Navi48's `signalled` does).
        let id = jobs_ring_id(ticket);
        let _ = self.progress_ring(id);
        let jobs = self.jobs.lock();
        jobs.retired(ticket) || jobs.error(ticket).is_some()
    }
    fn retired(&self, ticket: u64) -> bool {
        if self.jobs.lock().retired(ticket) {
            return true;
        }
        let id = jobs_ring_id(ticket);
        let _ = self.progress_ring(id);
        self.jobs.lock().retired(ticket)
    }
    fn error(&self, ticket: u64) -> Option<FsError> {
        if let Some(error) = self.jobs.lock().error(ticket) {
            return Some(error);
        }
        let id = jobs_ring_id(ticket);
        let _ = self.progress_ring(id);
        self.jobs.lock().error(ticket)
    }
    fn signal_time(&self, ticket: u64) -> Option<u64> {
        self.jobs.lock().signal_time(ticket)
    }
    fn user_fence_written(&self, ticket: u64) -> bool {
        self.written.written(ticket)
    }
    fn submit<'a>(
        &'a self,
        vm: &'a VmState,
        submission: &'a crate::amdgpu_cs::Submission,
        health: &'a Arc<Health>,
        deps: &'a [Arc<dyn narf_filesystem::DrmFence>],
    ) -> Pin<Box<dyn Future<Output = Result<u64, FsError>> + Send + 'a>> {
        Box::pin(async move {
            if health.reset_epoch() != crate::amdgpu_ctx::recoveries() {
                health.mark_canceled();
                return Err(FsError::Canceled);
            }
            if let Some(error) = self.jobs.lock().submission_error(health) {
                return Err(error);
            }
            let id = submission_ring(&submission.ibs)?;
            if vm.geometry() != Geometry::GMC11 {
                return Err(FsError::InvalidData);
            }
            if !self.preamble.load(Ordering::Acquire) {
                return Err(FsError::InvalidData);
            }
            if id == 0 {
                // Linux `amdgpu_gfx_profile_ring_begin_use`: the first
                // GFX submission of a busy period sends the
                // FULLSCREEN_3D workload mask and spawns the idle
                // watch. Compute submissions never touch the profile.
                self.begin_gfx_workload().await;
            }
            let ticket = self.alloc_ticket(id);
            self.jobs.lock().queued(ticket, health);
            let deps = crate::amdgpu_cs::elide_ordered_deps(self.card, ticket, deps.to_vec());
            let job = crate::amdgpu_cs::QueuedJob {
                vm: vm.clone(),
                submission: submission.clone(),
                health: health.clone(),
                deps,
                ticket,
            };
            if self.queues[id].push(job) {
                let Some(this) = CURRENT.lock().as_ref().and_then(alloc::sync::Weak::upgrade)
                else {
                    self.jobs.lock().fail_queued(ticket, FsError::NoDevice);
                    return Err(FsError::NoDevice);
                };
                if this.epoch != self.epoch {
                    // A recovery replaced this submitter between the queue
                    // and the spawn: the new submitter owns a different
                    // queue, so fail the job here instead of stranding it.
                    self.jobs.lock().fail_queued(ticket, FsError::NoDevice);
                    return Err(FsError::NoDevice);
                }
                narf_scheduler::spawn(this.drain(id));
            }
            // Wake the platform service loop (and any fence waiter) now
            // instead of at its next idle tick: new work is the event it
            // samples IH/fence state for.
            crate::amdgpu_fence_navi22::notify_all();
            Ok(ticket)
        })
    }
    fn wait(
        &self,
        ticket: u64,
        deadline_ns: u64,
    ) -> Pin<Box<dyn Future<Output = Result<bool, FsError>> + Send + '_>> {
        Box::pin(async move { self.wait_for(ticket, deadline_ns).await })
    }
}

#[cfg(feature = "kernel-test")]
#[path = "amdgpu_gfx11_submit_tests.rs"]
mod tests;
