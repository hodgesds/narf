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
use alloc::vec::Vec;
use core::future::Future;
use core::ops::Range;
use core::pin::Pin;
use core::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use narf_filesystem::FsError;
use narf_lib::sync::{IrqSafeSpinLock, SharedRegistryLock};

use crate::amdgpu_clearstate;
use crate::amdgpu_ctx::Health;
use crate::amdgpu_discovery::GcInfo;
use crate::amdgpu_fence_navi22::signaled;
use crate::amdgpu_gart::RingWrites;
use crate::amdgpu_pm4_defs as pm4;
use crate::amdgpu_uapi as uapi;
use crate::amdgpu_vm::{Geometry, VmState};
use crate::amdgpu_vmid::{GrabRequest, Grant, VmidManager};
use narf_lib::tcb_arena::TcbArc;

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

/// The hardware ring behind ring id `id`.
const fn hw_ring(id: usize) -> Ring {
    match id {
        0 => Ring::Gfx,
        _ => Ring::Compute,
    }
}
/// `ring->name` of the queue behind `ring` (`gfx_v11_0_gfx_ring_init`,
/// `gfx_v11_0_compute_ring_init`): its ME, pipe and queue.
const fn ring_name(ring: Ring) -> &'static str {
    match ring {
        Ring::Gfx => "gfx_0.0.0",
        Ring::Compute => "comp_1.0.0",
        Ring::GfxSecondary => "gfx_0.1.0",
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
/// every optional packet plus 192 gfx IBs encodes to 867 dwords, and
/// 125 compute IBs each resetting the GDS wave-id limit to 971 — both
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
/// geometry allows, the last fence sequence emitted, and what a reset of the
/// queue needs. 0 is no client context.
#[derive(Debug, Default)]
pub struct RingState {
    context: u64,
    gds_max_wave_id: Option<u32>,
    seq: u32,
    /// The frames whose fence was not seen signaled at the last emission,
    /// oldest first: [`HW_SUBMISSIONS`] at most.
    emitted: VecDeque<Emitted>,
    /// The fence sequence that the last reset of the queue blamed
    /// (`ring->guilty_fence`).
    guilty: Option<u32>,
}
/// One frame on a ring, kept so that a reset of the queue can repeat it
/// (`amdgpu_ring_backup_unprocessed_commands`).
#[derive(Debug)]
struct Emitted {
    seq: u32,
    /// The scheduler entity ([`entity`]).
    context: u64,
    words: Vec<u32>,
    /// What a job of a guilty context does without
    /// (`skip_ib_dw_start_offset` to `skip_ib_dw_end_offset`).
    ibs: Range<usize>,
}
impl RingState {
    pub const fn new() -> Self {
        Self {
            context: 0,
            gds_max_wave_id: None,
            seq: 0,
            emitted: VecDeque::new(),
            guilty: None,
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
/// torn value; the address must be 8-byte aligned (`amdgpu_cs` checks it).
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
    /// A second, 64-bit fence the ring writes once the IBs complete: its
    /// GPU address and value. The packet runs in VMID 0, so the address is
    /// one of the kernel's address space (Linux's `job->uf_addr`), never
    /// one a client chose. It comes before the job's own fence, so that a
    /// job whose fence is seen writes nothing more.
    pub user_fence: Option<(u64, u64)>,
    /// Flush VMID 0 first, then write this 64-bit value at this address
    /// (`amdgpu_gart`).
    pub gart_flush: Option<(u64, u64)>,
}

/// Encode one CP submission (gfx or compute), in `amdgpu_ib_schedule`
/// order. `hub` is the die's GFXHUB table; `layout` carries the register
/// windows. A compute IB asking to reset the GDS wave-id limit without a
/// discovered limit is refused (`Error::Invalid`) rather than programmed
/// with a guessed value.
pub fn encode_cp(layout: &Gfx11Layout, hub: &GfxHubRegs, f: &Frame<'_>) -> Result<Vec<u32>, Error> {
    encode_job(layout, hub, f).map(|(words, _)| words)
}
/// [`encode_cp`], with the range of [`Emitted::ibs`].
fn encode_job(
    layout: &Gfx11Layout,
    hub: &GfxHubRegs,
    f: &Frame<'_>,
) -> Result<(Vec<u32>, Range<usize>), Error> {
    let (gfx, engine, vmid) = (f.gfx, f.engine, f.vmid);
    let base = layout.gc_base;
    let eng_sel = u32::from(gfx);
    let mut w = Vec::new();
    if let Some((address, value)) = f.gart_flush {
        w.extend(wait_reg_mem(
            eng_sel,
            0,
            1,
            base + hub.inv_req + engine,
            base + hub.inv_ack + engine,
            invalidate_request(0),
            1,
            0x20,
        ));
        w.extend(release_mem_fence_64(address, value));
    }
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
    let ibs_start = w.len();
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
    let ibs = ibs_start..w.len();
    if let Some((address, ticket)) = f.user_fence {
        w.extend(release_mem_fence_64(address, ticket));
    }
    w.extend(release_mem_fence(f.fence, f.seq));
    if gfx {
        // amdgpu_ib_schedule: emit_switch_buffer after the job fence
        // (gfx_v11_0_ring_emit_sb), gfx ring only.
        w.extend([pm4::packet3(pm4::PACKET3_SWITCH_BUFFER, 0), 0]);
    }
    Ok((w, ibs))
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
    /// Write `seq` to both writeback slots of `ring`, whose queue was reset
    /// and will not write them any more
    /// (`amdgpu_fence_driver_force_completion`).
    fn force_completion(&self, _ring: Ring, _seq: u32) {}
    /// Last fence sequence the ring's writeback reports, or `None` when
    /// the device stopped answering.
    fn completed(&self, ring: Ring) -> Option<u32>;
    /// Last VM-programming fence sequence the ring reports, or `None`
    /// when the device stopped answering.
    fn vm_completed(&self, ring: Ring) -> Option<u32>;
}

// ── Job ledger ─────────────────────────────────────────────────────

use crate::amdgpu_jobs::{record_progress, ring_id as jobs_ring_id, Jobs};
// ── Submitter ──────────────────────────────────────────────────────

/// Client VMIDs the GMC owner lends for client work: 1–7 on GFX11
/// (8–15 stay KFD's, as `gmc_v11_0_sw_init` sets `first_kfd_vmid` 8).
/// Lane 3's owner lends this range; until it merges, the platform lane
/// passes the same range explicitly.
pub const CLIENT_VMIDS: (u8, u8) = (1, 7);

/// Bound on waiting out the per-ring throttle or for an idle VMID before
/// giving up with EBUSY, where no hang watcher bounds the jobs waited for.
const THROTTLE_NS: u64 = 10_000_000_000; // linux: n/a (NARF policy)
/// How long a job may run on a ring before the hang watcher acts
/// (`amdgpu_device_get_job_timeout_settings`).
const JOB_TIMEOUT_NS: u64 = crate::amdgpu_navi22_tdr::TIMEOUT_MS * 1_000_000;
/// Bound on waiting for ring space for one frame that a queue reset repeats.
/// The queue holds two of them at most and the first is all NOPs and fences.
const REISSUE_TIMEOUT_MS: u64 = 100; // linux: n/a (NARF policy)
const REISSUE_POLL_US: u64 = 50; // linux: n/a (NARF policy)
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

pub use crate::amdgpu_jobs::ring_index;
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
    backend: narf_lib::tcb_arena::TcbArc<dyn RingBackend>,
    /// Recovery epoch. 0 until a recovery owner exists: a recovery
    /// registers a new submitter with a fresh manager, so every VMID is
    /// flushed and remapped before its next use.
    epoch: u64,
    vmids: IrqSafeSpinLock<VmidManager>,
    /// One lock per ring, not one for both: a submit on the GFX ring
    /// never waits on a submit (or a fence sample) on the compute ring.
    rings: [SharedRegistryLock<RingState>; RING_IDS],
    inv_engines: [u32; RING_IDS],
    admission: [crate::amdgpu_admission::Queue; RING_IDS],
    /// One hardware emitter per ring selects ready context heads.
    queues: [crate::amdgpu_cs::SubmitQueue; RING_IDS],
    jobs: SharedRegistryLock<Jobs<RING_IDS>>,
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
    /// What the hang watcher must act on without waiting out a job timeout:
    /// one bit for each ring that reported a fault, and [`RESET`].
    reports: AtomicU8,
    /// [`OPEN`], [`DRAINING`] or [`HELD`].
    hold: AtomicU8,
}

/// Jobs reach the rings.
const OPEN: u8 = 0;
/// A system suspend waits for the jobs on the rings. New ones stay queued.
const DRAINING: u8 = 1;
/// The rings are empty and stay so until the resume.
const HELD: u8 = 2;

/// The bit of [`Navi31Submitter::reports`] that asks for a GPU reset no
/// single ring is to blame for.
const RESET: u8 = 1 << RING_IDS;

/// The rings of a submitter, empty and closed to new jobs for a system suspend
/// ([`hold_for_suspend`]). Dropping it lets the queued jobs run.
pub(crate) struct Held(narf_lib::tcb_arena::TcbArc<Navi31Submitter>);
impl Held {
    /// No GPU reset has begun since, so the rings are still these.
    pub(crate) fn intact(&self) -> bool {
        self.0.jobs.lock().terminal.is_none()
    }
    /// `amdgpu_vmid_reset_all` after an s0ix sleep: the next job of each
    /// client VMID flushes it and maps its PASID again.
    pub(crate) fn reset_vmids(&self) {
        self.0.vmids.lock().gpu_reset();
    }
    /// Reset the GPU, whose engines a system resume could not start again. The
    /// queued jobs end as after any other reset, and none reaches the rings.
    pub(crate) async fn recover(self) {
        let engine = self.0.clone();
        let _in_reset = crate::amdgpu_ctx::InReset::begin();
        engine.jobs.lock().finish(FsError::Canceled);
        engine.backend.withdraw();
        // The hang watcher finds its queues withdrawn and ends.
        drop(self);
        crate::amdgpu_fence_navi22::notify_all();
        Navi31Submitter::recover(&engine).await;
    }
}
impl Drop for Held {
    fn drop(&mut self) {
        self.0.hold.store(OPEN, Ordering::Release);
        crate::amdgpu_fence_navi22::notify_change();
    }
}

/// Empty the client rings and keep them empty, for a system suspend. `None` if
/// no queues serve clients. `Busy` if jobs still run after `timeout_ms`, or the
/// queues are being reset: nothing is held then.
pub(crate) async fn hold_for_suspend(timeout_ms: u64) -> Result<Option<Held>, FsError> {
    use crate::amdgpu_cs::Submitter as _;
    let Some(engine) = current().filter(|s| s.die == Gfx11Die::Phoenix) else {
        return Ok(None);
    };
    let ended = engine.jobs.lock().terminal.is_some();
    if ended && !engine.resetting() {
        return Ok(None);
    }
    Navi31Submitter::hold(&engine, timeout_ms)
        .await
        .map(Some)
        .ok_or(FsError::Busy)
}

/// The oldest job the hang watcher saw on each ring, and since when.
type Watched = [Option<(u64, u64)>; RING_IDS];

/// What one pass of the hang watcher found.
#[derive(Debug, PartialEq, Eq)]
enum Verdict {
    Healthy,
    /// The device stopped answering, or the queues were withdrawn.
    Gone,
    /// Ring `ring`'s oldest job `ticket` hangs.
    Hung {
        ring: usize,
        ticket: u64,
        vmid: u8,
    },
    /// A reset was asked for ([`Navi31Submitter::request_reset`]).
    Reset,
}

static CURRENT: IrqSafeSpinLock<Option<narf_lib::tcb_arena::TcbWeak<Navi31Submitter>>> =
    IrqSafeSpinLock::new(None);

/// The current submitter, if one is registered and alive.
fn current() -> Option<narf_lib::tcb_arena::TcbArc<Navi31Submitter>> {
    CURRENT.lock().as_ref().and_then(|weak| weak.upgrade())
}

/// Abandon every outstanding job with `error` (device loss / watchdog).
/// A recovery lane calls this; it finishes the ledger, it does not retire
/// memory — only observed writebacks do that.
#[allow(dead_code)]
pub(crate) fn abandon(error: FsError) {
    if let Some(submitter) = current() {
        submitter.jobs.lock().finish(error);
        for queue in &submitter.queues {
            queue.close(error);
        }
    }
}

/// Current native Phoenix readiness, including terminal/lost-device state.
/// Queues that a reset is about to replace count as ready: `accel_working`
/// stays set over a reset in Linux.
pub(crate) fn ready(card: u32) -> bool {
    use crate::amdgpu_cs::Submitter as _;
    current()
        .filter(|s| s.card == card && s.die == Gfx11Die::Phoenix && s.preamble_installed())
        .is_some_and(|s| s.resetting() || s.progress().is_some())
}

/// One job's inputs to [`Navi31Submitter::encode_and_emit`]: the VMID
/// request and grant, the owning context, and the IBs.
struct Emit<'a> {
    request: &'a GrabRequest,
    grant: Grant,
    context: u64,
    ibs: &'a [Ib],
    writes: RingWrites,
}

impl Navi31Submitter {
    /// Build the submitter over `backend`'s rings. Does not register it:
    /// [`register`](Self::register) does that, after the platform lane
    /// has installed the preamble and proven the rings.
    pub fn new(
        card: u32,
        config: SubmitterConfig,
        backend: narf_lib::tcb_arena::TcbArc<dyn RingBackend>,
    ) -> narf_lib::tcb_arena::TcbArc<Self> {
        Self::new_epoch(card, config, backend, 0)
    }

    /// A fresh physical queue lifetime must use a fresh ticket epoch, so
    /// its completions cannot retire an older owner's work. It is published
    /// only after a reset stopped every engine of the older lifetimes, whose
    /// jobs are retired from then on.
    pub(crate) fn new_epoch(
        card: u32,
        config: SubmitterConfig,
        backend: narf_lib::tcb_arena::TcbArc<dyn RingBackend>,
        epoch: u64,
    ) -> narf_lib::tcb_arena::TcbArc<Self> {
        let mut rings = [RingState::new(), RingState::new()];
        for state in &mut rings {
            state.configure_gds(config.gc);
        }
        narf_lib::tcb_arena::TcbArc::new(Self {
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
            rings: rings.map(SharedRegistryLock::new),
            inv_engines: config.inv_engines,
            admission: [
                crate::amdgpu_admission::Queue::new(),
                crate::amdgpu_admission::Queue::new(),
            ],
            queues: [const { crate::amdgpu_cs::SubmitQueue::new() }; RING_IDS],
            jobs: SharedRegistryLock::new(Jobs::after_reset(epoch)),
            last_change: core::sync::atomic::AtomicU64::new(0),
            sampled_at: core::sync::atomic::AtomicU64::new(0),
            workload: IrqSafeSpinLock::new(crate::amdgpu_workload_profile::WorkloadProfile::new()),
            preamble: AtomicBool::new(false),
            reports: AtomicU8::new(0),
            hold: AtomicU8::new(OPEN),
        })
    }

    /// Build the submitter and let DRM card `card`'s clients submit
    /// through it. Called with the platform owner held, after a bring-up
    /// whose ring tests passed and whose preamble is installed.
    pub fn register(
        card: u32,
        config: SubmitterConfig,
        backend: narf_lib::tcb_arena::TcbArc<dyn RingBackend>,
    ) -> narf_lib::tcb_arena::TcbArc<Self> {
        let submitter = Self::new(card, config, backend);
        *CURRENT.lock() = Some(narf_lib::tcb_arena::TcbArc::downgrade(&submitter));
        crate::amdgpu_cs::register_submitter_arena(card, submitter.clone());
        submitter
    }

    /// Bind a unique, still-unpublished engine to its final DRM index.
    /// Current/registry weak or strong references make get_mut fail.
    pub(crate) fn bind_card(
        this: &mut narf_lib::tcb_arena::TcbArc<Self>,
        card: u32,
    ) -> Result<(), Error> {
        let engine = narf_lib::tcb_arena::TcbArc::get_mut(this).ok_or(Error::Busy)?;
        if engine.rings.iter().any(|r| r.lock().seq != 0) {
            return Err(Error::Busy);
        }
        engine.card = card;
        Ok(())
    }
    /// Publish an already prepared and preamble-proven submitter. Native
    /// platforms call this only after their independent execution probes.
    pub(crate) fn publish(this: &narf_lib::tcb_arena::TcbArc<Self>) -> Result<(), Error> {
        if !this.preamble_installed() {
            return Err(Error::Invalid);
        }
        this.sample(|ring| this.backend.completed(ring))
            .ok_or(Error::NoDevice)?;
        this.sample(|ring| this.backend.vm_completed(ring))
            .ok_or(Error::NoDevice)?;
        *CURRENT.lock() = Some(narf_lib::tcb_arena::TcbArc::downgrade(this));
        crate::amdgpu_cs::register_submitter_arena(this.card, this.clone());
        Ok(())
    }

    /// Stop accepting submissions for DRM card `card`.
    pub fn unregister(card: u32) {
        crate::amdgpu_cs::unregister_submitter(card);
        Self::withdraw(card, FsError::NoDevice);
    }
    /// Close the queues for a GPU reset: the device comes back, so unfinished
    /// jobs end canceled instead of losing their device. The submitter stays
    /// registered, so that new work waits for the next one
    /// ([`resetting`](crate::amdgpu_cs::Submitter::resetting)) and INFO still
    /// names the rings. The caller has it replaced or unregistered.
    pub(crate) fn withdraw_for_reset(card: u32) {
        Self::withdraw(card, FsError::Canceled);
    }
    fn withdraw(card: u32, error: FsError) {
        if let Some(submitter) = current().filter(|s| s.card == card) {
            let _ = submitter.progress();
            submitter.backend.withdraw();
            submitter.jobs.lock().finish(error);
            for queue in &submitter.queues {
                queue.close(error);
            }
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
    /// `SetWorkloadMask(GFX_ACTIVE_MASK)` and spawns the idle watch;
    /// later submissions only bump the generation. A failed send rolls
    /// the period back so the next submission retries; the submission
    /// itself is never failed by a hint. Runs before queueing, holding
    /// no lock, so the mailbox transaction can never stall the submit
    /// path's owners. Navi31 only (see the `workload` field).
    async fn begin_gfx_workload(&self) {
        use crate::amdgpu_workload_profile::{BeginUse, GFX_ACTIVE_MASK};
        if self.die != Gfx11Die::Navi31 {
            return;
        }
        if self.workload.lock().begin_use(narf_time::monotonic_ns()) != BeginUse::SendAndWatch {
            return;
        }
        match send_workload_mask(GFX_ACTIVE_MASK).await {
            Ok(()) => {
                // DRIVER_2: the idle watch only sleeps, reads this
                // submitter's workload scalars and sends the SMU
                // workload mask; client queues stay with serve_queue.
                narf_scheduler::spawn_in_domain(
                    workload_idle_watch(self.epoch),
                    narf_lib::id::DomainId::DRIVER_2,
                );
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
        if !self.jobs.lock().has_pending(0) {
            return false;
        }
        self.progress_ring(0).is_some() && self.jobs.lock().has_pending(0)
    }
    /// `drm_sched_fault`: ring `ring` reported a fault, so the hang watcher
    /// handles its oldest job now instead of after the job timeout.
    pub(crate) fn ring_fault(&self, ring: usize) {
        self.reports.fetch_or(1 << ring, Ordering::AcqRel);
    }
    /// Have the hang watcher reset the GPU though no job hangs.
    pub(crate) fn request_reset(&self) {
        self.reports.fetch_or(RESET, Ordering::AcqRel);
    }
    /// Whether a system suspend holds the empty rings.
    pub(crate) fn held(&self) -> bool {
        self.hold.load(Ordering::Acquire) == HELD
    }
    /// `amdgpu_device_suspend`'s wait for the rings (`amdgpu_vm_flush_entities`,
    /// `amdgpu_fence_wait_empty`). Queued jobs are not waited for: none is
    /// written to a ring before the [`Held`] is dropped. A job that hangs is
    /// the hang watcher's, which goes on until the rings are empty.
    async fn hold(this: &narf_lib::tcb_arena::TcbArc<Self>, timeout_ms: u64) -> Option<Held> {
        this.hold.store(DRAINING, Ordering::Release);
        let held = Held(this.clone());
        let deadline = narf_time::Deadline::after_ms(timeout_ms);
        loop {
            let observed = crate::amdgpu_fence_navi22::change_sequence();
            {
                // No job is being written and no queue reset with both.
                let _gfx = this.admission[0].enter().await;
                let _compute = this.admission[1].enter().await;
                this.progress()?;
                let jobs = this.jobs.lock();
                if (0..RING_IDS).all(|id| jobs.oldest(id).is_none()) {
                    this.hold.store(HELD, Ordering::Release);
                    return Some(held);
                }
            }
            if deadline.expired() {
                return None;
            }
            Self::park(observed, u64::MAX).await;
        }
    }
    /// One pass of the hang watcher at `now`. As `drm_sched_job_timedout`, a
    /// fault on a ring with no job running blames nobody.
    fn check_hang(&self, watched: &mut Watched, now: u64) -> Verdict {
        // drm_sched_stop's cancel_delayed_work: no job runs, and a report waits
        // for the resume.
        if self.held() {
            return Verdict::Healthy;
        }
        let reports = self.reports.swap(0, Ordering::AcqRel);
        if self.progress().is_none() {
            return Verdict::Gone;
        }
        if reports & RESET != 0 {
            return Verdict::Reset;
        }
        for (ring, watched) in watched.iter_mut().enumerate() {
            let oldest = self.jobs.lock().oldest(ring).map(|(ticket, _)| ticket);
            if oldest != watched.map(|(ticket, _)| ticket) {
                *watched = oldest.map(|ticket| (ticket, now));
            }
            let Some((ticket, since)) = *watched else {
                continue;
            };
            if reports & 1 << ring == 0 && now.saturating_sub(since) < JOB_TIMEOUT_NS {
                continue;
            }
            // A completion may have landed at the deadline. Observe
            // once more before blaming the still-pending oldest job.
            if self.progress().is_none() {
                return Verdict::Gone;
            }
            let oldest = self.jobs.lock().oldest(ring);
            if let Some((_, vmid)) = oldest.filter(|&(oldest, _)| oldest == ticket) {
                // The next pass looks after the faults of the later rings.
                let later = reports & !((2u8 << ring) - 1);
                self.reports.fetch_or(later, Ordering::AcqRel);
                return Verdict::Hung { ring, ticket, vmid };
            }
        }
        Verdict::Healthy
    }
    /// End every job because `ticket` hung ring `ring`. If that job finished
    /// during the reset of its queue, nobody is blamed.
    fn give_up(&self, ring: usize, ticket: u64) {
        let mut jobs = self.jobs.lock();
        if jobs
            .oldest(ring)
            .is_some_and(|(oldest, _)| oldest == ticket)
        {
            jobs.hang(ring);
        } else {
            jobs.finish(FsError::Canceled);
        }
    }
    /// One bounded hang watcher for a published native queue lifetime.
    /// It observes normal writebacks first; a timeout wakes clients with
    /// errors but never supplies a physical-retirement receipt.
    pub(crate) fn start_watchdog(this: &narf_lib::tcb_arena::TcbArc<Self>) {
        let weak = narf_lib::tcb_arena::TcbArc::downgrade(this);
        crate::domain::spawn(async move {
            use core::fmt::Write as _;
            let mut watched = [None; RING_IDS];
            loop {
                narf_time::SleepUntil::new(narf_time::Deadline::after_ms(10).as_instant()).await;
                let Some(engine) = weak.upgrade() else {
                    return;
                };
                // A context that sees its lost job sees that a reset runs, too.
                let _in_reset = match engine.check_hang(&mut watched, narf_time::monotonic_ns()) {
                    Verdict::Healthy => continue,
                    Verdict::Gone => {
                        engine.backend.withdraw();
                        return;
                    }
                    Verdict::Hung { ring, ticket, vmid } => {
                        // The diagnosis names the job's hardware fence, not
                        // its scheduler ticket.
                        let hw = engine.jobs.lock().hw(ticket).unwrap_or(ticket);
                        let queue = hw_ring(ring);
                        engine.backend.diagnose_timeout(queue, hw as u32, vmid);
                        let signaled = engine.jobs.lock().completed()[ring];
                        let emitted = engine.rings[ring].lock().seq;
                        let _ = writeln!(
                            narf_console::Writer,
                            "amdgpu: ring {} timeout, signaled seq={signaled}, emitted seq={emitted}",
                            ring_name(queue)
                        );
                        if engine.die == Gfx11Die::Phoenix
                            && crate::amdgpu_platform::gpu_recovery_enabled()
                            && crate::out_of_line::boxed!(engine.reset_ring(
                                ring,
                                ticket,
                                Self::reset_queue(queue, vmid)
                            ))
                            .await
                        {
                            watched[ring] = None;
                            continue;
                        }
                        let in_reset = crate::amdgpu_ctx::InReset::begin();
                        engine.give_up(ring, ticket);
                        let _ = writeln!(
                            narf_console::Writer,
                            "amdgpu: Phoenix client ring {ring} hangs; unconfirmed memory retained"
                        );
                        in_reset
                    }
                    Verdict::Reset => {
                        let in_reset = crate::amdgpu_ctx::InReset::begin();
                        engine.jobs.lock().finish(FsError::Canceled);
                        in_reset
                    }
                };
                engine.backend.withdraw();
                crate::amdgpu_fence_navi22::notify_all();
                if engine.die == Gfx11Die::Phoenix {
                    Navi31Submitter::recover(&engine).await;
                }
                return;
            }
        });
    }
    /// `amdgpu_ring_reset` for ring `id`, whose oldest job `ticket` hangs:
    /// `reset` resets its queue alone. That job then ends with `TimedOut`,
    /// the others of its context on the ring with `Canceled`, and those of
    /// other contexts run again. A job that hangs a second time, so without
    /// its IBs, takes every job on the ring with it.
    ///
    /// False if the whole GPU needs a reset. True if `ticket` finished before.
    async fn reset_ring(&self, id: usize, ticket: u64, reset: impl Future<Output = bool>) -> bool {
        use core::fmt::Write as _;
        // drm_sched_wqueue_stop: jobs queued behind wait for the permit.
        let _stopped = self.admission[id].enter().await;
        if self.progress_ring(id).is_none() {
            return false;
        }
        let guilty = {
            let jobs = self.jobs.lock();
            if jobs.oldest(id).is_none_or(|(oldest, _)| oldest != ticket) {
                return true;
            }
            jobs.hw(ticket).unwrap_or(ticket) as u32
        };
        let again = self.rings[id].lock().guilty.replace(guilty) == Some(guilty);
        let name = ring_name(hw_ring(id));
        let _ = writeln!(narf_console::Writer, "amdgpu: Starting {name} ring reset");
        let done = reset.await && {
            // Contexts are told of the reset (`gpu_reset_counter`), and each
            // VMID is flushed and mapped again (`amdgpu_vmid_had_gpu_reset`).
            crate::amdgpu_platform::count_phoenix_recovery(false);
            self.vmids.lock().gpu_reset();
            self.reports.fetch_and(!(1 << id), Ordering::AcqRel);
            self.reissue(id, ticket, guilty, again).await
        };
        let _ = writeln!(
            narf_console::Writer,
            "amdgpu: Ring {name} reset {}",
            if done { "succeeded" } else { "failed" }
        );
        let _ = self.progress_ring(id);
        crate::amdgpu_fence_navi22::notify_all();
        done
    }
    /// `amdgpu_ring_set_fence_errors_and_reemit`: end the jobs that the reset
    /// of ring `id` stopped, or repeat their frames in order. The frames of
    /// the guilty context keep all but their IBs, so that fences, user fences
    /// and VM updates still happen. If `again`, nothing is repeated.
    /// The caller holds the ring's admission permit.
    async fn reissue(&self, id: usize, ticket: u64, guilty: u32, again: bool) -> bool {
        // A job may have finished on its way into the reset.
        let Some(done) = self.progress_ring(id) else {
            return false;
        };
        let ring = hw_ring(id);
        let (mut frames, last) = {
            let mut state = self.rings[id].lock();
            (core::mem::take(&mut state.emitted), state.seq)
        };
        if again {
            self.jobs.lock().ring_reset(id, ticket, |_| true);
            self.backend.force_completion(ring, last);
            return true;
        }
        let context = frames.iter().find(|f| f.seq == guilty).map(|f| f.context);
        frames.retain(|f| !signaled(done, f.seq));
        self.jobs.lock().ring_reset(id, ticket, |seq| {
            frames
                .iter()
                .any(|f| f.seq == seq && Some(f.context) == context)
        });
        let mut repeated = true;
        for frame in &mut frames {
            if Some(frame.context) == context {
                frame.words[frame.ibs.clone()].fill(crate::amdgpu_ring::NOP_DW);
            }
            repeated = repeated && self.repeat(ring, &frame.words).await;
        }
        self.rings[id].lock().emitted = frames;
        repeated
    }
    /// Emit a frame again once the ring has room for it.
    async fn repeat(&self, ring: Ring, words: &[u32]) -> bool {
        let deadline = narf_time::Deadline::after_ms(REISSUE_TIMEOUT_MS);
        loop {
            match self.backend.emit(ring, words) {
                Ok(()) => return true,
                Err(Error::Busy) if !deadline.expired() => {}
                Err(_) => return false,
            }
            let next = narf_time::Deadline::after_us(REISSUE_POLL_US);
            narf_time::SleepUntil::new(next.as_instant()).await;
        }
    }
    /// Reset the hardware queue behind `ring`, whose job hung on `vmid`.
    async fn reset_queue(ring: Ring, vmid: u8) -> bool {
        use core::fmt::Write as _;
        let mut owner = crate::amdgpu_platform::graphics_owner().await;
        let Some(boot) = owner.get_phoenix() else {
            return false;
        };
        let result = boot.reset_client_ring(ring, vmid).await;
        if let Err(error) = result {
            let _ = writeln!(
                narf_console::Writer,
                "amdgpu: ring {} queue reset: {error:?}",
                ring_name(ring)
            );
        }
        result.is_ok()
    }
    /// Reset the GPU after these queues failed, under the per-boot budget that
    /// Navi22 and Raphael have: each reset keeps the memory of the owner it
    /// replaces. Without a reset the queues stay withdrawn. The display uses
    /// none of them and goes on.
    async fn recover(this: &narf_lib::tcb_arena::TcbArc<Self>) {
        use crate::amdgpu_navi22_tdr::{claim_automatic_recovery, MAX_AUTOMATIC_RECOVERIES};
        use core::fmt::Write as _;
        if !crate::amdgpu_platform::gpu_recovery_enabled() {
            let _ = writeln!(
                narf_console::Writer,
                "amdgpu: phoenix GPU recovery disabled (amdgpu.gpu_recovery=0); client queues withdrawn, the display stays on"
            );
        } else if !claim_automatic_recovery() {
            let _ = writeln!(
                narf_console::Writer,
                "amdgpu: phoenix GPU recovery limit ({MAX_AUTOMATIC_RECOVERIES} per boot) reached; client queues withdrawn, the display stays on"
            );
        } else {
            // Out of line: the recovery holds a whole bring-up, too large for
            // the watcher's poll frame.
            match crate::out_of_line::boxed!(crate::amdgpu_platform::recover()).await {
                Ok(()) => return,
                Err(error) => {
                    let _ = writeln!(
                        narf_console::Writer,
                        "amdgpu: phoenix recovery failed: {error:?}; client queues withdrawn"
                    );
                }
            }
        }
        if current().is_some_and(|engine| narf_lib::tcb_arena::TcbArc::ptr_eq(&engine, this)) {
            Self::unregister(this.card);
        }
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
            return record_progress(&self.jobs, self.card, |_| {});
        }
        let completed = match self.sample(|ring| self.backend.completed(ring)) {
            Some(sample) => sample,
            None => {
                self.jobs.lock().finish(FsError::NoDevice);
                return None;
            }
        };
        let merged = record_progress(&self.jobs, self.card, |jobs| jobs.observe(completed))?;
        self.last_change.store(changed, Ordering::Release);
        self.sampled_at.store(now, Ordering::Release);
        Some(merged)
    }

    /// One ring's completed sequence, sampled and adopted into the cache.
    /// `None` when the device stopped answering (the ledger is finished
    /// with `NoDevice`) or the submitter is already terminal: the caller
    /// still checks the ledger first, so a terminal error is not masked.
    fn progress_ring(&self, id: usize) -> Option<u32> {
        if id >= RING_IDS || self.jobs.lock().terminal.is_some() {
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
        record_progress(&self.jobs, self.card, |jobs| jobs.observe_ring(id, seq)).map(|c| c[id])
    }

    /// Sample one type of writeback on the provisioned rings.
    fn sample(&self, read: impl Fn(Ring) -> Option<u32>) -> Option<[u32; RING_IDS]> {
        let mut completed = [0; RING_IDS];
        for (id, ring) in [Ring::Gfx, Ring::Compute].into_iter().enumerate() {
            if self.backend.fence_address(ring).is_some() {
                completed[id] = read(ring)?;
            }
        }
        Some(completed)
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
        let ring = jobs_ring_id(ticket);
        loop {
            let observed = crate::amdgpu_fence_navi22::change_sequence();
            if let Some(result) = self.jobs.lock().ticket_result(ticket) {
                return result;
            }
            // A queued ticket has no hardware sequence yet. Publication
            // reconciles it against writeback even if the IRQ arrived first.
            let progress = self.progress_ring(ring);
            if let Some(result) = self.jobs.lock().ticket_result(ticket) {
                return result;
            }
            progress.ok_or(FsError::NoDevice)?;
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
            user_fence: job.writes.user_fence,
            gart_flush: job.writes.flush,
        };
        let (words, ibs) = encode_job(&self.layout, &self.hub, &frame)?;
        self.backend.emit(ring, &words)?;
        state.emitted.retain(|f| !signaled(completed[id], f.seq));
        state.emitted.push_back(Emitted {
            seq,
            context: job.context,
            words,
            ibs,
        });
        state.seq = seq;
        state.context = job.context;
        Ok(seq)
    }
    /// Emit eligible entity heads and record their hardware fences.
    async fn drain(this: narf_lib::tcb_arena::TcbArc<Self>, id: usize) {
        loop {
            let Some((guard, ready)) = this.queues[id].next(this.card).await else {
                return;
            };
            let job = guard.job();
            if job.health.lost_vram() {
                job.health.mark_canceled();
                let ticket = job.ticket;
                this.jobs.lock().fail_queued(ticket, FsError::Canceled);
                guard.disarm();
                continue;
            }
            let error = this.jobs.lock().submission_error(&job.health);
            if let Some(error) = error {
                let ticket = job.ticket;
                this.jobs.lock().fail_queued(ticket, error);
                guard.disarm();
                continue;
            }
            if let Err(error) = ready {
                let ticket = job.ticket;
                this.jobs.lock().fail_queued(ticket, error);
                guard.disarm();
                continue;
            }
            if let Err(error) = this.emit(job, id).await {
                let ticket = job.ticket;
                this.jobs.lock().fail_queued(ticket, error);
            }
            guard.disarm();
        }
    }
    /// Whether the hang watcher ends a job that others wait for. It is the
    /// only bound on their wait then, as in Linux.
    fn watched(&self) -> bool {
        let jobs = self.jobs.lock();
        self.die == Gfx11Die::Phoenix && (0..RING_IDS).any(|id| jobs.oldest(id).is_some())
    }
    /// Emit one queued job on ring `id`: the old `submit` body, now run by
    /// the ring's drainer instead of the ioctl.
    async fn emit(&self, job: &crate::amdgpu_cs::QueuedJob, id: usize) -> Result<(), FsError> {
        let vm = &job.vm;
        let submission = &job.submission;
        let health = &job.health;
        if health.lost_vram() {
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
        self.jobs.lock().prepare_emit(id)?;
        let mut inline = [Ib::default(); 4];
        let ibs = submission.native_ibs(&mut inline)?;
        let page_table_base = vm.root_pde().ok_or(FsError::InvalidData)?;
        let pasid = vm.pasid().ok_or(FsError::NoSpace)?;
        let index = ring_index(self.epoch, id);
        let request = grab_request(vm, page_table_base, pasid, index);
        let context = entity(request.owner, submission.ctx_id);
        let mut deadline = narf_time::monotonic_ns().saturating_add(THROTTLE_NS);
        loop {
            let observed = crate::amdgpu_fence_navi22::change_sequence();
            // The admission permit is held only around one emit
            // attempt: a throttle or VMID wait must not park it. The reset
            // of the ring's queue holds it too, and is bounded.
            let _permit = self.admission[id].enter().await;
            if self.hold.load(Ordering::Acquire) != OPEN {
                drop(_permit);
                deadline = narf_time::monotonic_ns().saturating_add(THROTTLE_NS);
                Self::park(observed, u64::MAX).await;
                continue;
            }
            if self.watched() {
                deadline = narf_time::monotonic_ns().saturating_add(THROTTLE_NS);
            }
            if health.lost_vram() {
                health.mark_canceled();
                return Err(FsError::Canceled);
            }
            if let Some(error) = self.jobs.lock().submission_error(health) {
                return Err(error);
            }
            let completed = self.progress().ok_or(FsError::NoDevice)?;
            let cached = self.vmids.lock().grab_from_completed(request, &completed);
            let grant = if cached.is_some() {
                cached
            } else {
                let vm_completed = self
                    .sample(|ring| self.backend.vm_completed(ring))
                    .ok_or(FsError::NoDevice)?;
                self.vmids.lock().grab(request, &|ticket| {
                    if ticket & (1 << 63) != 0 {
                        job_done(self.epoch, vm_completed, ticket & !(1 << 63))
                    } else {
                        job_done(self.epoch, completed, ticket)
                    }
                })
            };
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
            let writes = crate::amdgpu_gart::writes(
                self.card,
                submission.fence_buffer.as_ref(),
                job.ticket,
            )?;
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
                        writes,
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
                    self.jobs.lock().published(job.ticket, ticket, grant.vmid);
                    if writes.flush.is_some() {
                        crate::amdgpu_gart::settle_after(self.card, job.ticket);
                    }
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
                        || (!self.wait_hw(oldest, deadline).await? && !self.watched())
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
        ClearOutcome, ClearStep, GFX_ACTIVE_MASK, GFX_IDLE_MASK, IDLE_TIMEOUT_NS,
    };
    let mut delay_ns = IDLE_TIMEOUT_NS;
    loop {
        narf_time::SleepUntil::new(narf_time::Deadline::after_ns(delay_ns).as_instant()).await;
        delay_ns = IDLE_TIMEOUT_NS;
        let Some(submitter) = current().filter(|s| s.epoch == epoch) else {
            return;
        };
        let step = submitter
            .workload
            .lock()
            .begin_clear(narf_time::monotonic_ns());
        let generation = match step {
            ClearStep::Done => return,
            ClearStep::Wait(remaining) => {
                delay_ns = remaining;
                continue;
            }
            ClearStep::Send(_) if submitter.gfx_job_pending() => continue,
            ClearStep::Send(generation) => generation,
        };
        drop(submitter);
        match send_workload_mask(GFX_IDLE_MASK).await {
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
                        if send_workload_mask(GFX_ACTIVE_MASK).await.is_err() {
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
        // During a reset INFO answers as before it, like Linux.
        if !self.resetting() && self.jobs.lock().terminal.is_some() {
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
    fn scheduled(&self, ticket: u64) -> bool {
        let jobs = self.jobs.lock();
        jobs.hw(ticket).is_some() || jobs.retired(ticket) || jobs.error(ticket).is_some()
    }
    fn signalled(&self, ticket: u64) -> bool {
        // A ticket of another recovery epoch was abandoned by that
        // recovery; report done so waiters cannot wedge.
        if (ticket >> 32) as u32 & !15 != ring_index(self.epoch, 0) {
            return true;
        }
        if self.jobs.lock().ticket_result(ticket).is_some() {
            return true;
        }
        self.progress_ring(jobs_ring_id(ticket)).is_none()
            || self.jobs.lock().ticket_result(ticket).is_some()
    }
    fn retired(&self, ticket: u64) -> bool {
        if self.jobs.lock().retired(ticket) {
            return true;
        }
        let id = jobs_ring_id(ticket);
        let _ = self.progress_ring(id);
        self.jobs.lock().retired(ticket)
    }
    fn gone(&self, ticket: u64) -> bool {
        self.retired(ticket) || self.jobs.lock().gone(ticket)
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
    fn resetting(&self) -> bool {
        // Only Phoenix's hang watcher ends the ledger this way, and it either
        // replaces the queues or withdraws them for good.
        self.die == Gfx11Die::Phoenix && self.jobs.lock().terminal == Some(FsError::Canceled)
    }
    fn submit<'a>(
        &'a self,
        vm: &'a VmState,
        submission: &'a crate::amdgpu_cs::Submission,
        health: &'a narf_lib::tcb_arena::TcbArc<Health>,
        deps: &'a [TcbArc<dyn narf_filesystem::DrmFence>],
    ) -> Pin<Box<dyn Future<Output = Result<u64, FsError>> + Send + 'a>> {
        Box::pin(async move {
            if health.lost_vram() {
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
            let submission = submission.for_queue()?;
            let ticket = self.jobs.lock().reserve(id, health)?;
            let deps = crate::amdgpu_cs::elide_ordered_deps(
                health.timeline((ticket >> 32) as u32, false),
                ticket,
                deps.to_vec(),
            );
            let job = crate::amdgpu_cs::QueuedJob {
                order: None,
                vm: vm.clone(),
                submission,
                health: health.clone(),
                deps,
                update: vm.last_update(),
                ticket,
            };
            let worker = self.queues[id]
                .enqueue(job, || current().filter(|s| s.epoch == self.epoch))
                .inspect_err(|_| self.jobs.lock().discard_reservation(ticket))?;
            if let Some(this) = worker {
                crate::domain::spawn(crate::amdgpu_cs::serve_queue(
                    this,
                    move |s| &s.queues[id],
                    move |s| Navi31Submitter::drain(s, id),
                ));
            }
            // Wake the platform service loop (and any fence waiter) now
            // instead of at its next idle tick: new work is the event it
            // samples IH/fence state for.
            crate::amdgpu_fence_navi22::notify_change();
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
