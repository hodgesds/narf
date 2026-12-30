// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Phoenix (GC 11.0.1) cold boot: the sixteen-stage graphics bring-up in
//! coordinator order, following [`crate::amdgpu_raphael_boot`] but with the Phoenix
//! owners and MES-KIQ (`gfx_v11_0.c::gfx_v11_0_hw_init` +
//! `mes_v11_0.c::mes_v11_0_hw_init`).
//!
//! Stages: Smu → MemoryHubs → Gart → Doorbells → Interrupts → GoldenSettings
//! → SdmaTest → InterruptTest → GfxSetup → Kiq → ComputeQueues → GfxRing →
//! SdmaQueues → IbTests → FenceInterrupts → ReadTopology. Media (VCN 4.0.2)
//! is NOT one of the sixteen: there is no VCN 4.0 owner yet, so the media
//! stage is a flagged remainder and `media` is always `None`.
//!
//! The owners this coordinator wires together:
//!
//!   * SMU 13.0.4 MMIO mailbox — [`crate::amdgpu_smu_phoenix`] (C2PMSG_66 /
//!     82 / 90 on MP1 window 1; NOT Raphael's 13.0.5 SMN path, NOT Navi31's
//!     13.0.0 message space).
//!   * GMC — [`crate::amdgpu_gmc_navi31`]'s `Gfx11Die::Phoenix` arm (GC
//!     11.0.1 bank 0, MMHUB 3.0.1 bank 1, OSSSYS 6.0.0/6.0.1; the same HubRegs as
//!     Navi31).
//!   * IH6 — [`crate::amdgpu_ih_phoenix`] (drain-based; no subscribe API).
//!   * SDMA 6.0.1 queue 0 — [`crate::amdgpu_sdma::build_sdma6_ring_init`]
//!     directly. The local-only `rdna3-sdma6` worktree holds fuller SDMA 6.0
//!     owners that deliberately reject Phoenix 6.0.1 and are not headed for
//!     submission (no remote branch, no open PR); they are a known duplicate
//!     for later dedupe, not reused here.
//!   * MES-KIQ — [`crate::amdgpu_mes::MesQueue`] (sched pipe 0, KIQ pipe 1)
//!     with `map_legacy_queue` for the kernel GFX and compute rings.
//!   * GFXOFF — [`crate::amdgpu_raphael_gfxoff::GfxOff`] with a Phoenix
//!     `GcPower` (SMU `set_gfxoff` + RLC `gfx_v11_cntl_pg`).
//!   * Topology — [`crate::amdgpu_gfx11_topology::read_phoenix`].
//!
//! Clock gating is the shared GC11 owner ([`crate::amdgpu_gc11_gating`],
//! `gfx_v11_0_update_gfx_clock_gating` under `soc21.c`'s GC 11.0.1 flags
//! and `amdgpu.cg_mask`): once graphics serves clients, `gate_gfx` gates
//! clocks then power (`amdgpu_device_ip_late_init`'s `set_cg_state` then
//! `set_pg_state`), and `ungate_gfx` undoes them in reverse. Model-tested only: no Phoenix silicon has run the GC11 owner.
//!
//! Register access in this module follows the owners: Cap-invoked direct
//! byte-offset MMIO (`Mmio(gpu.regs)` + `access`), never
//! [`crate::amdgpu::AmdGpu::apply_gfx11_sequence`] (indexed MM_INDEX port,
//! returns `()` and silently no-ops unless the generation is Gfx11).
//! MES version reads also use the bounded direct GC bank, bracketing each
//! pipe's GRBM selection and restoring it even on a failed read.
//!
//! Individual fixtures cover encoders and owners; the complete physical
//! state machine is not validated. The source audit records unresolved
//! prerequisites in the desktop-rw GPU audit report. The platform wiring
//! (`graphics_boot_phoenix` in `amdgpu_platform`) follows the validated
//! Phoenix firmware upload and RLC autoload proof. Client submission and
//! DRM publication remain separate gates.

use crate::amdgpu::AmdGpu;
use crate::amdgpu_cp_navi22::{self as cp22, Doorbells};
use crate::amdgpu_gc11_gating as gc11;
use crate::amdgpu_gfx::{
    self as gfx, ComputeContext, Gfx11Sequence, GfxContext, GfxStep, SubmitError,
};
use crate::amdgpu_gfx11_submit::Ring;
use crate::amdgpu_gfx11_topology::{self as topo11, Topology};
use crate::amdgpu_gmc_navi31::{self as gmc31, Gmc};
use crate::amdgpu_ih_phoenix::{self as ih, Rings};
use crate::amdgpu_kernel_memory::{Allocator, Memory};
use crate::amdgpu_mes::{self as mes, MesQueue};
use crate::amdgpu_mes_hw::{self as meshw, PHOENIX_TOPOLOGY};
use crate::amdgpu_navi22_gating as gating;
use crate::amdgpu_nbio77_boot as nbio;
use crate::amdgpu_raphael_gfxoff::{self as gfxoff, PowerGating};
use crate::amdgpu_rdna2::options::BootOptions;
use crate::amdgpu_smu_phoenix::{self as smu, Smu};
use crate::amdgpu_vram::{Pool, Reservation};
use crate::{amdgpu_discovery as ip, amdgpu_psp_ring::bank};
use alloc::boxed::Box;
use narf_bus::{BusDevice, BusDeviceCap, MmioRegion};
use narf_capabilities::{Cap, CapError, CapOp, Write};

/// SOC21 GC CP bad-opcode, privileged-register and privileged-instruction
/// faults (irqsrcs_gfx_11_0_0.h). EOP 181 is only a wake hint, never a fault.
fn cp_fault(v: &ih::Vector) -> bool {
    v.client == 0x0a && matches!(v.source, 183..=185)
}
/// `gfx_v11_0_handle_priv_fault` / `amdgpu_gfx_handle_priv_fault`: the client
/// ring whose ME, pipe and queue the vector names. Another queue runs no
/// client job.
fn cp_fault_ring(v: &ih::Vector) -> Option<usize> {
    match (v.ring >> 2 & 3, v.ring & 3, v.ring >> 4 & 7) {
        (0, 0, 0) => Some(0),
        (1, 0, 0) => Some(1),
        _ => None,
    }
}
/// What one interrupt pass found for the client rings.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Pumped {
    /// More vectors wait in the ring.
    pub(crate) pending: bool,
    /// Rings whose command processor refused a job: each one's oldest job
    /// goes to the hang watcher at once (`drm_sched_fault`).
    pub(crate) hung: [bool; crate::amdgpu_gfx11_submit::RING_IDS],
    /// A job may have finished.
    signaled: bool,
    /// A fault was reported, whose waiters look again.
    faulted: bool,
}
/// `amdgpu_irq_dispatch` for the client sources. `vm_fault` reads and
/// acknowledges a VM fault. The job that faulted keeps running on the default
/// page, so the fault is recorded for its process and printed, no more
/// (`gmc_v11_0_process_interrupt`).
pub(crate) fn route_events<'a>(
    events: impl Iterator<Item = &'a ih::Event>,
    mut vm_fault: impl FnMut(&ih::Vector) -> Result<Option<crate::amdgpu_vmid::FaultInfo>, gmc31::Error>,
) -> Result<Pumped, Error> {
    use core::fmt::Write as _;
    static LIMIT: crate::ratelimit::RateLimit = crate::ratelimit::RateLimit::new();
    let mut pumped = Pumped::default();
    for event in events {
        let v = &event.vector;
        pumped.signaled |= cp_eop(v);
        if cp_fault(v) {
            pumped.faulted = true;
            let ring = cp_fault_ring(v);
            if let Some(ring) = ring {
                pumped.hung[ring] = true;
            }
            if LIMIT.allow() {
                let _ = writeln!(
                    narf_console::Writer,
                    "amdgpu: phoenix illegal {} in command stream (ring_id:{:#x} vmid:{} pasid:{} client ring:{ring:?})",
                    match v.source {
                        183 => "opcode",
                        184 => "register access",
                        _ => "instruction",
                    },
                    v.ring,
                    v.vmid,
                    v.pasid
                );
            }
        }
        if let Some(info) = vm_fault(v).map_err(Error::MemoryHubs)? {
            pumped.faulted = true;
            crate::amdgpu_vmid::record_fault(v.pasid, info);
            if LIMIT.allow() {
                let _ = writeln!(
                    narf_console::Writer,
                    "amdgpu: phoenix [{}] page fault (src_id:{} ring:{} vmid:{} pasid:{}) at {:#018x} from client {}, status {:#010x}",
                    if v.vmid_source { "mmhub" } else { "gfxhub" },
                    v.source,
                    v.ring,
                    v.vmid,
                    v.pasid,
                    info.addr,
                    v.client,
                    info.status
                );
            }
        }
    }
    Ok(pumped)
}
/// CP end-of-pipe completion (`GFX_11_0__SRCID__CP_EOP_INTERRUPT`, 181,
/// irqsrcs_gfx_11_0_0.h): the job fence's RELEASE_MEM requested it
/// (INT_SEL 2), so its arrival means a ring fence moved. Linux's
/// `gfx_v11_0_eop_irq` signals the ring fence from exactly this vector.
fn cp_eop(v: &ih::Vector) -> bool {
    v.client == 0x0a && v.source == 181
}
/// SDMA engine 0's doorbell assignment index
/// (`AMDGPU_NAVI10_DOORBELL_sDMA_ENGINE0`, via `soc21_init_doorbell_index`);
/// the dword-space index is twice it (`sdma_v6_0.c`: `ring->doorbell_index =
/// sdma_engine[i] << 1`); amdgpu_doorbell.h defines it as0x100 and
/// soc21_init_doorbell_index selects the same assignment.
const SDMA0_DOORBELL_INDEX: u16 = 0x100;
/// MES doorbell dword indices (`AMDGPU_NAVI10_DOORBELL_MES_RING0/1` 0x00B /
/// 0x00C, `amdgpu_doorbell.h`, shifted to dword space).
const MES_SCHED_DOORBELL_DW: u32 = 0x16;
const MES_KIQ_DOORBELL_DW: u32 = 0x18;
/// MES command rings: 16 frames of 64 dwords = 1024 dwords, like
/// `MES_RING_DWORDS`.
const MES_FRAMES: usize = 16;
/// `CP_INT_CNTL_RING0` / `CP_ME1_PIPE0_INT_CNTL` (GC BASE_IDX 0,
/// `gc_11_0_0_offset.h`), and their EOP/fault fields.
const CP_INT_CNTL_RING0: u32 = 0x1e0a;
const CP_ME1_PIPE0_INT_CNTL: u32 = 0x1e25;
const CP_INT_PRIV_INSTR: u32 = 1 << 22;
const CP_INT_PRIV_REG: u32 = 1 << 23;
const CP_INT_OPCODE_ERROR: u32 = 1 << 24;
const CP_INT_TIME_STAMP: u32 = 1 << 26;
const CP_INT_GENERIC0: u32 = 1 << 31;
/// `regSDMA0_CNTL` (SDMA0 BASE_IDX 0) `TRAP_ENABLE`, bit 0
/// (`sdma_v6_0.c:1588`).
const SDMA0_CNTL_REL: u32 = 0x1c * 4;
const SDMA_TRAP_ENABLE: u32 = 1;
/// `regRLC_SAFE_MODE` (GC BASE_IDX 1, `gc_11_0_0_offset.h`) and
/// `regRLC_PG_DELAY_3` (GC BASE_IDX 1): no NARF const exists for either yet;
/// the values are from the Linux headers via the APU audit grounding.
const RLC_SAFE_MODE: u32 = 0x0980;
const RLC_PG_DELAY_3: u32 = 0x4c78;
/// `RLC_PG_DELAY_3_DEFAULT_GC_11_0_1` (`gfx_v11_0.c`).
const RLC_PG_DELAY_3_DEFAULT_11_0_1: u32 = 0x1388;
const IB_DEADLINE_MS: u64 = 100;
const INTERRUPT_TEST_DEADLINE_MS: u64 = 100;
/// `mes_v11_0_hw_init` requires the secondary resource command starting
/// with scheduler revision 0x52 (the running firmware's low twelve bits).
const SET_HW_RSRC_1_MIN_VERSION: u32 = 0x52;

/// One golden-register entry: (GC window, dword register, mask, value),
/// applied as `(live & !mask) | (value & mask)`.
struct Golden {
    window: u32,
    reg: u32,
    mask: u32,
    value: u32,
}
/// `golden_settings_gc_11_0_1[]` (`gfx_v11_0.c:323`), GC 11.0.1 only.
const GOLDEN_11_0_1: [Golden; 9] = [
    Golden {
        window: 1,
        reg: 0x5087,
        mask: 0x9fff8fff,
        value: 0x00000010,
    },
    Golden {
        window: 1,
        reg: 0x5086,
        mask: 0xffff8fff,
        value: 0x00000010,
    },
    Golden {
        window: 0,
        reg: 0x1f53,
        mask: 0x0007ffff,
        value: 0x0000c200,
    },
    Golden {
        window: 1,
        reg: 0x2e0c,
        mask: 0xffff001b,
        value: 0x00f01988,
    },
    Golden {
        window: 0,
        reg: 0x1025,
        mask: 0xf0ffffff,
        value: 0x00880007,
    },
    Golden {
        window: 1,
        reg: 0x0944,
        mask: 0xfffffffd,
        value: 0x00000008,
    },
    Golden {
        window: 1,
        reg: 0x0960,
        mask: 0xfff891ff,
        value: 0x55480100,
    },
    Golden {
        window: 0,
        reg: 0x12e2,
        mask: 0xf7f7ffff,
        value: 0x01030000,
    },
    Golden {
        window: 1,
        reg: 0x19a3,
        mask: 0xfcffffff,
        value: 0x0000000a,
    },
];
/// `golden_settings_gc_11_0[]` (`gfx_v11_0.c:319`): always applied after the
/// 11.0.1 table, per `gfx_v11_0_init_golden_registers`.
const GOLDEN_11_0_0: [Golden; 1] = [Golden {
    window: 1,
    reg: 0x19a2,
    mask: 0x20000000,
    value: 0x20000000,
}];

/// The four GC/MMHub/OSSSYS/NBIF byte bases this coordinator writes through
/// directly, resolved in [`PhoenixColdBoot::new`] via `bank()`.
#[derive(Clone, Copy, Debug)]
struct Banks {
    gc0: u32,
    gc1: u32,
    sdma0: u32,
    nbio: u32,
    nbio_pcie: u32,
    rsmu: u32,
    sdma_range: u32,
    nbio_common: u32,
}

/// Parse one MES firmware image's header for its program-counter entry
/// points (`mes_firmware_header_v1_0`, `amdgpu_ucode.h`: common header is 32
/// bytes; `mes_uc_start_addr_lo` at offset 56, `_hi` at 60). Returns
/// (uc_start_addr, data_start_addr) for ONE pipe. Linux's
/// `amdgpu_mes_init_microcode` reads a separate image for each pipe. The
/// firmware loader validates those containers and supplies their two
/// instruction PCs to `new()` as `[sched, KIQ]`; the data PC is not a KIQ PC.
/// This helper reads only the header fields, not container validity.
pub fn parse_mes_start_addrs(image: &[u8]) -> Option<(u64, u64)> {
    let lo = |off: usize| -> Option<u32> {
        image
            .get(off..off + 4)
            .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    };
    let uc = u64::from(lo(56)?) | (u64::from(lo(60)?) << 32);
    let data = u64::from(lo(64)?) | (u64::from(lo(68)?) << 32);
    if uc == 0 || data == 0 {
        return None;
    }
    Some((uc, data))
}

/// SDMA queue 0: the production queue and the test ring are the same ring
/// (Phoenix has one SDMA instance), so the SdmaTest stage re-verifies the
/// live RB_CNTL and records the queue rather than testing a spare.
struct SdmaRing {
    ring: crate::amdgpu_ring::Ring,
    /// One 4 KiB writeback page: rptr +0, wptr poll +8, fence +16 (u32 each).
    wb: Memory,
    fence_seq: u32,
}
impl SdmaRing {
    fn new(allocator: &Allocator) -> Result<Self, crate::amdgpu_ring::RingError> {
        let ring = crate::amdgpu_ring::Ring::new_with_allocator(
            SDMA0_DOORBELL_INDEX,
            crate::amdgpu_ring::DoorbellKind::Sdma,
            allocator,
        )?;
        let wb = allocator
            .allocate(4096)
            .map_err(|_| crate::amdgpu_ring::RingError::NoMemory)?;
        // SAFETY: identity-mapped, exclusive owner, bounded by the page.
        unsafe {
            for offset in (0..4096u64).step_by(8) {
                core::ptr::write_volatile(wb.cpu_mut_ptr_at::<u64>(offset), 0);
            }
        }
        Ok(Self {
            ring,
            wb,
            fence_seq: 0,
        })
    }
    fn rptr_phys(&self) -> u64 {
        self.wb.gpu_address()
    }
    fn wptr_poll_phys(&self) -> u64 {
        self.wb.gpu_address() + 8
    }
    fn fence_phys(&self) -> u64 {
        self.wb.gpu_address() + 16
    }
    fn fence_observed(&self) -> u32 {
        // SAFETY: identity-mapped DMA backing, exclusive owner.
        unsafe { core::ptr::read_volatile(self.wb.cpu_ptr_at::<u32>(16)) }
    }
    fn rptr_observed(&self) -> u64 {
        // SAFETY: identity-mapped DMA backing, exclusive owner.
        u64::from(unsafe { core::ptr::read_volatile(self.wb.cpu_ptr_at::<u32>(0)) }) >> 2
    }
}

/// Phoenix's `adev->cg_flags`: [`gating::PHOENIX_CG`] under `amdgpu.cg_mask`
/// (`cg_flags &= amdgpu_cg_mask` in `amdgpu_device_ip_early_init`).
fn phoenix_cg_flags(options: &BootOptions<'_>) -> u64 {
    gating::PHOENIX_CG & options.cg_mask
}

/// PMFW's GFXOFF messages and RLC's power gating, for `gfxoff`.
struct GcPower<'a, I = Mmio> {
    smu: &'a mut Smu,
    banks: Banks,
    authority: Cap<BusDeviceCap, Write>,
    io: I,
    /// `adev->cg_flags` after `amdgpu.cg_mask` ([`phoenix_cg_flags`]).
    cg_flags: u64,
}
impl<I: RegisterIo + Send> crate::amdgpu_navi22_gfxoff::Control for GcPower<'_, I> {
    async fn control(&mut self, allow: bool) -> Result<(), ()> {
        self.smu.set_gfxoff(allow).await.map_err(|_| ())
    }
}
impl<I: RegisterIo + Send> GcPower<'_, I> {
    /// One Cap-invoked register read; `u32::MAX` is a vanished device.
    fn read(&mut self, at: u64) -> Result<u32, ()> {
        let io = &mut self.io;
        self.authority
            .invoke(Op(|| io.read(at)))
            .map_err(|_| ())?
            .map_err(|_| ())
    }
    /// One Cap-invoked register write with readback.
    fn write(&mut self, at: u64, value: u32) -> Result<(), ()> {
        let io = &mut self.io;
        self.authority
            .invoke(Op(|| write(io, at, value)))
            .map_err(|_| ())?
            .map_err(|_| ())
    }
    /// RLC_SAFE_MODE.CMD clears when RLC acknowledges the request. Its
    /// posting read may already observe completion; equality with the
    /// command would reject success (gfx_v11_0_set/unset_safe_mode).
    fn command(&mut self, at: u64, value: u32) -> Result<(), ()> {
        let io = &mut self.io;
        self.authority
            .invoke(Op(|| post_write(io, at, value)))
            .map_err(|_| ())?
            .map_err(|_| ())
    }
    /// Poll `RLC_SAFE_MODE` until its CMD bit clears, yielding between
    /// reads; the RLC's safe-mode transition is not instantaneous.
    async fn poll_safe_mode_clear(&mut self, safe_mode: u64) -> Result<(), ()> {
        let deadline = narf_time::Deadline::after_ms(100);
        let mut poll_cap = crate::fixture_poll_budget::FixturePollCap::for_deadline_ms(100);
        loop {
            if self.read(safe_mode)? & 0x1 == 0 {
                return Ok(());
            }
            if poll_cap.tripped() || deadline.expired() {
                return Err(());
            }
            narf_scheduler::yield_now().await;
        }
    }
}
impl<I: RegisterIo + Send> PowerGating for GcPower<'_, I> {
    async fn set_power_gating(&mut self, enable: bool) -> Result<(), ()> {
        // `gfx_v11_cntl_pg`: enter safe mode, `gfx_v11_cntl_power_gating`,
        // exit safe mode. Safe mode only applies when RLC is enabled
        // (`RLC_CNTL` bit 0) and `cg_flags`, after `amdgpu.cg_mask`, carry
        // CGCG | MGCG | 3D_CGCG (`amdgpu_gfx_rlc_enter_safe_mode`).
        // GFXOFF is disallowed for the call (the count is 1 before GATE,
        // and UNGATE ran first), so no other task is touching GC.
        let gc1 = self.banks.gc1;
        let rlc_cntl = gc1 + crate::amdgpu_cp_rdna3::RLC_CNTL * 4;
        let rlc_pg_cntl = gc1 + crate::amdgpu_cp_rdna3::RLC_PG_CNTL * 4;
        let safe_mode = gc1 + RLC_SAFE_MODE * 4;
        let pg_delay_3 = gc1 + RLC_PG_DELAY_3 * 4;
        let live_cntl = self.read(u64::from(rlc_cntl))?;
        let live_pg = self.read(u64::from(rlc_pg_cntl))?;
        let rlc_on = live_cntl & crate::amdgpu_cp_rdna3::RLC_ENABLE_F32 != 0;
        let cg = gating::cg::GFX_CGCG | gating::cg::GFX_MGCG | gating::cg::GFX_3D_CGCG;
        let safe = rlc_on && self.cg_flags & cg != 0;
        if safe {
            // `gfx_v11_0_set_safe_mode` (enter): CMD | (1 << MESSAGE).
            self.command(u64::from(safe_mode), 0x1 | (1 << 1))?;
            self.poll_safe_mode_clear(u64::from(safe_mode)).await?;
        }
        // `gfx_v11_cntl_power_gating`: RLC_PG_CNTL bit 0, only when enabling
        // and the PG flags carry GFX_PG.
        let pg_enable = enable && (gating::PHOENIX_PG & gating::pg::GFX_PG) != 0;
        let want = if pg_enable {
            live_pg | 0x1
        } else {
            live_pg & !0x1
        };
        self.write(u64::from(rlc_pg_cntl), want)?;
        if pg_enable {
            // 11.0.1 only: RLC_PG_DELAY_3 = 0x1388.
            self.write(u64::from(pg_delay_3), RLC_PG_DELAY_3_DEFAULT_11_0_1)?;
        }
        if safe {
            self.command(u64::from(safe_mode), 0x1)?;
            self.poll_safe_mode_clear(u64::from(safe_mode)).await?;
        }
        Ok(())
    }
}

/// Direct byte-offset MMIO over the permanent BAR5 mapping, Cap-invoked per
/// call — the owners' pattern.
#[derive(Debug)]
struct Mmio(MmioRegion);
trait RegisterIo {
    fn read(&mut self, at: u64) -> Result<u32, Error>;
    fn write(&mut self, at: u64, value: u32) -> Result<(), Error>;
}
impl Mmio {
    fn contains(&self, at: u64) -> bool {
        at % 4 == 0 && at.checked_add(4).is_some_and(|end| end <= self.0.len)
    }
}
impl RegisterIo for Mmio {
    fn read(&mut self, at: u64) -> Result<u32, Error> {
        if !self.contains(at) {
            return Err(Error::Invalid);
        }
        // SAFETY: aligned complete dword checked against the permanent BAR;
        // the caller owns this GPU under a current capability invocation.
        match unsafe { self.0.read32(at) } {
            u32::MAX => Err(Error::DeviceGone),
            value => Ok(value),
        }
    }
    fn write(&mut self, at: u64, value: u32) -> Result<(), Error> {
        if !self.contains(at) {
            return Err(Error::Invalid);
        }
        // SAFETY: same bounds, ownership and authority as read above.
        unsafe { self.0.write32(at, value) };
        Ok(())
    }
}
struct NbioIo(MmioRegion);
impl crate::amdgpu_nbio77_boot::Io for NbioIo {
    fn len(&self) -> u64 {
        self.0.len
    }
    fn read(&mut self, bytes: u32) -> Result<u32, ()> {
        if !Mmio(self.0).contains(u64::from(bytes)) {
            return Err(());
        }
        // SAFETY: complete aligned BAR DWORD checked above, exclusive GPU
        // ownership and current capability bracket the whole transaction.
        Ok(unsafe { self.0.read32(u64::from(bytes)) })
    }
    fn write(&mut self, bytes: u32, value: u32) -> Result<(), ()> {
        // Raw BAR write only. The NBIO transport performs its own posting
        // reads, masked readback and selector restoration under the PCIe latch.
        Mmio(self.0).write(u64::from(bytes), value).map_err(|_| ())
    }
}

struct Op<F>(F);
impl<F: FnOnce() -> T, T> CapOp<BusDeviceCap, Write> for Op<F> {
    type Output = T;
    fn execute(self, _: &Cap<BusDeviceCap, Write>) -> Result<T, CapError> {
        Ok((self.0)())
    }
}
fn read(io: &mut Mmio, at: u64) -> Result<u32, Error> {
    io.read(at)
}
/// SOC21 selection is a posted write, not an equality proof. The read
/// completes the transaction and rejects device removal; it need not echo
/// the selected ME/pipe. Linux soc21_grbm_select does not compare it.
fn post_write(io: &mut impl RegisterIo, at: u64, value: u32) -> Result<(), Error> {
    io.write(at, value)?;
    io.read(at)?;
    Ok(())
}

/// `AMDGPU_RESET_MAGIC_NUM` bytes of VRAM contents.
type ResetMagic = [u32; 16];
/// `amdgpu_device_fill_reset_magic`: the first bytes of `memory`.
fn reset_magic(memory: &Memory) -> ResetMagic {
    core::array::from_fn(|i| {
        // SAFETY: bounded read of the coordinator's own mapped memory.
        unsafe { core::ptr::read_volatile(memory.cpu_ptr_at::<u32>(i as u64 * 4)) }
    })
}

/// Non-awaiting selection scope under the caller's live capability.
/// Restore neutral selection even after failed selection/operand reads.
fn with_grbm_selection<I: RegisterIo, T>(
    io: &mut I,
    gc1: u32,
    selection: u32,
    f: impl FnOnce(&mut I) -> Result<T, Error>,
) -> Result<T, Error> {
    let selector = u64::from(gc1 + meshw::GRBM_GFX_CNTL * 4);
    let result = post_write(io, selector, selection).and_then(|()| f(io));
    let restore = post_write(io, selector, 0);
    let value = result?;
    restore?;
    Ok(value)
}

fn write(io: &mut impl RegisterIo, at: u64, value: u32) -> Result<(), Error> {
    io.write(at, value)?;
    let observed = io.read(at)?;
    if observed != value {
        readback_failure(at, u32::MAX, value, observed);
        return Err(Error::Readback);
    }
    Ok(())
}
fn update(io: &mut Mmio, at: u64, mask: u32, value: u32) -> Result<(), Error> {
    let old = read(io, at)?;
    io.write(at, (old & !mask) | (value & mask))?;
    let observed = read(io, at)?;
    if observed & mask != value & mask {
        readback_failure(at, mask, value, observed);
        return Err(Error::Readback);
    }
    Ok(())
}

fn readback_failure(at: u64, mask: u32, expected: u32, observed: u32) {
    use core::fmt::Write as _;
    let _ = writeln!(narf_console::Writer,
        "amdgpu: Phoenix readback addr={at:#x} mask={mask:#x} expected={expected:#x} observed={observed:#x}");
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    Unsupported,
    Invalid,
    Busy,
    Allocation,
    Revoked,
    DeviceGone,
    Readback,
    /// KIQ failed to execute the scheduler MAP_QUEUES plus scratch proof.
    KiqRing {
        observed: u32,
    },
    /// Graphics startup did not execute its scratch-register proof.
    GfxRing {
        observed: u32,
    },
    Nbio(crate::amdgpu_nbio77_boot::Error),
    Smu(smu::Error),
    MemoryHubs(gmc31::Error),
    Interrupts(ih::Error),
    Sdma(crate::amdgpu_sdma::SdmaError),
    SdmaPkt(crate::amdgpu_sdma::SdmaPktError),
    Queues(SubmitError),
    Compute(gfx::ComputeCtxError),
    Gfx(gfx::GfxError),
    Mqd(gfx::MqdError),
    Doorbells(cp22::Error),
    Mes(mes::MesError),
    Topology(topo11::Error),
    GfxOff(gfxoff::Error),
    ClockGating(gc11::Error),
}
impl Error {
    /// The device stopped answering or its authority was withdrawn: no reset
    /// brings it back.
    pub(crate) fn device_lost(&self) -> bool {
        matches!(
            self,
            Self::DeviceGone
                | Self::Revoked
                | Self::Interrupts(ih::Error::DeviceGone | ih::Error::Revoked)
                | Self::MemoryHubs(gmc31::Error::DeviceGone | gmc31::Error::Revoked)
        )
    }
}

/// The sixteen stages in prerequisite order; NBIO routing precedes IH/SDMA.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stage {
    Smu,
    MemoryHubs,
    Gart,
    Interrupts,
    GoldenSettings,
    SdmaTest,
    InterruptTest,
    Doorbells,
    GfxSetup,
    Kiq,
    ComputeQueues,
    GfxRing,
    SdmaQueues,
    IbTests,
    FenceInterrupts,
    ReadTopology,
}
const STAGES: [Stage; 16] = [
    Stage::Smu,
    Stage::MemoryHubs,
    Stage::Gart,
    Stage::Interrupts,
    Stage::GoldenSettings,
    Stage::Doorbells,
    Stage::GfxSetup,
    Stage::Kiq,
    Stage::ComputeQueues,
    Stage::GfxRing,
    Stage::SdmaTest,
    Stage::InterruptTest,
    Stage::SdmaQueues,
    Stage::IbTests,
    Stage::FenceInterrupts,
    Stage::ReadTopology,
];

/// What the SDMA stage proved: queue 0's ring is enabled. The fence proof
/// for the queue lives in [`QueueProof::sdma_fence`] (the IB test); the
/// packet round-trip proof is the SDMA-owner lane's remainder. This stage
/// proves the ring, not the packet builder.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SdmaProof {
    pub rb_enabled: bool,
}
/// What the queue stages proved: one fence per kernel queue.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct QueueProof {
    pub gfx_fence: u64,
    pub compute_fence: u64,
    pub sdma_fence: u32,
}
/// What the MES-KIQ stage proved: both pipes running, the legacy queue map
/// decision, and successful SET_HW_RSRC_1 when required by the firmware.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MesProof {
    pub sched_version: u32,
    pub kiq_version: u32,
    pub legacy_queue_map: bool,
    pub hw_rsrc_1_completed: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Report {
    pub smu: smu::Versions,
    pub aperture: gmc31::Aperture,
    /// The Navi31 GMC has no separate `enable_gart` / `gart()`: GART is
    /// ready once client contexts are prepared (`ClientsReady`).
    pub gart_ready: bool,
    pub sdma: SdmaProof,
    pub queues: QueueProof,
    pub mes: MesProof,
    pub topology: Topology,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[allow(
    clippy::large_enum_variant,
    reason = "boot state snapshots remain Copy and allocation-free, as Raphael's"
)]
pub enum State {
    Prepared,
    Running(Stage),
    Ready(Report),
    Failed { stage: Stage, error: Error },
}

/// One lent GFXHUB client VMID range: the driver range 1..`first_kfd_vmid`
/// (8), lent once to the submitter lane. The Navi31 GMC enables VMIDs 1..15
/// at empty root in `prepare_client_contexts` but tracks no lending; the
/// coordinator does.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ClientVmids {
    pub first: u8,
    pub count: u8,
}

/// Every Phoenix graphics owner, retained through success and failure so no
/// published memory is released while an engine may still reach it.
pub struct PhoenixColdBoot {
    gpu: AmdGpu,
    authority: Cap<BusDeviceCap, Write>,
    pool: Pool,
    smu: Smu,
    // Boxed: the owners are large, and a coordinator holding them inline
    // would put all of them in every frame and future that holds it.
    gmc: Box<Gmc>,
    ih: Box<Rings>,
    sdma: SdmaRing,
    doorbells: Doorbells,
    gfx: Option<GfxContext>,
    compute: Option<ComputeContext>,
    client: Option<narf_lib::tcb_arena::TcbArc<crate::amdgpu_phoenix_client::Backend>>,
    client_heap: Option<ClientHeap>,
    mes_sched: MesQueue,
    mes_kiq: MesQueue,
    /// MES11's secondary-resource cleaner-shader fence. Allocated before
    /// startup and quarantined before its address is handed to firmware.
    mes_resource1: Reservation,
    /// Where MES writes the doorbells of hung queues
    /// (`hung_queue_db_array_gpu_addr`): two dwords for each of its queues.
    mes_hung: Memory,
    /// Per-pipe MES program-counter entry points (`uc_start_addr`), from the
    /// firmware-load lane; see [`parse_mes_start_addrs`].
    mes_start: [u64; 2],
    /// The four byte bases this coordinator writes through directly.
    banks: Banks,
    /// The ring-test IB buffer, shared by the GFX and compute IB tests
    /// (sequential use).
    ib_buf: Memory,
    csib: Memory,
    /// What `csib` began with when the GPU was last reset. Nothing writes that
    /// buffer after its construction, as nothing changes the start of the GART
    /// table where Linux keeps `reset_magic`.
    reset_magic: Option<ResetMagic>,
    csib_dwords: u32,
    versions: Option<smu::Versions>,
    aperture: Option<gmc31::Aperture>,
    gart_ready: bool,
    sdma_proof: Option<SdmaProof>,
    queue_proof: Option<QueueProof>,
    mes_proof: Option<MesProof>,
    topology: Option<Topology>,
    client_vmids_lent: bool,
    state: State,
    /// GFX power gating and GFXOFF for this lifetime; `pg_flags`
    /// ([`gating::PHOENIX_PG`] under `amdgpu.pg_mask`) are consumed at
    /// construction.
    gfxoff: gfxoff::GfxOff,
    /// [`phoenix_cg_flags`]: whether RLC power gating enters safe mode.
    /// Kept apart from `gating`, which is `None` when GC banks do not resolve.
    cg_flags: u64,
    /// GC11 GFX clock gating ([`gc11::PHOENIX_CG`] under `amdgpu.cg_mask`),
    /// or `None` when its GC banks did not resolve (the clocks then stay
    /// ungated, as before the owner existed).
    gating: Option<gc11::Gating>,
    /// `amdgpu.gfxoff`: whether the SMU stage disallows GFXOFF at boot
    /// and the RLC start sequence keeps the SMU handshake enabled.
    gfxoff_enabled: bool,
}

/// `AmdGpu` has no `Debug` impl, so the derived form is unavailable; the
/// coordinator still formats its boot state for the failure path.
impl core::fmt::Debug for PhoenixColdBoot {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("PhoenixColdBoot")
            .field("state", &self.state)
            .field("gart_ready", &self.gart_ready)
            .field("client_vmids_lent", &self.client_vmids_lent)
            .field("gfxoff_enabled", &self.gfxoff_enabled)
            .finish_non_exhaustive()
    }
}

fn is_phoenix_did(vid: u16, did: u16) -> bool {
    // Strix shares Family::Phoenix but is RDNA3.5 with its own bring-up;
    // every Phoenix owner DID-gates on these three.
    matches!(
        (vid, did),
        (crate::amdgpu::AMD_VENDOR, crate::amdgpu::PHOENIX_HAWKPOINT1)
            | (crate::amdgpu::AMD_VENDOR, crate::amdgpu::PHOENIX1)
            | (crate::amdgpu::AMD_VENDOR, crate::amdgpu::PHOENIX2)
    )
}

/// Discovered supporting-IP versions, included in failure diagnostics. The
/// running Linux metadata independently confirms the HawkPoint profile.
const INFERRED: [(&str, u16); 6] = [
    ("NBIF", ip::HW_ID_NBIF),
    ("MMHUB", ip::HW_ID_MMHUB),
    ("ATHUB", ip::HW_ID_ATHUB),
    ("OSSSYS", ip::HW_ID_OSSSYS),
    ("HDP", ip::HW_ID_HDP),
    ("SMUIO", ip::HW_ID_SMUIO),
];
/// One boot line with the discovered versions of [`INFERRED`]'s blocks
/// (instance 0; `-` where discovery lists none), so the first boot on the
/// hardware confirms or refutes them.
fn discovery_line(blocks: &[ip::IpBlock]) -> alloc::string::String {
    use core::fmt::Write as _;
    let mut line = alloc::string::String::from("amdgpu: phoenix discovery:");
    for (name, id) in INFERRED {
        let _ = match ip::find_ip(blocks, id, 0) {
            Some(b) => write!(line, " {name} {}.{}.{}", b.major, b.minor, b.revision),
            None => write!(line, " {name} -"),
        };
    }
    line
}

fn snapshot(gpu: &AmdGpu) -> Result<AmdGpu, Error> {
    let mut blocks = alloc::vec::Vec::new();
    blocks
        .try_reserve_exact(gpu.ip_blocks.len())
        .map_err(|_| Error::Allocation)?;
    blocks.extend_from_slice(&gpu.ip_blocks);
    Ok(AmdGpu {
        fb_bar: gpu.fb_bar,
        regs: gpu.regs,
        chip: gpu.chip,
        vram: gpu.vram,
        ip_blocks: blocks,
        gc_info: gpu.gc_info,
        vbios: None,
        mode: None,
        backlight_percent: None,
        fw_loaded: false,
    })
}

/// The common/GMC/IH owners established before PSP, and the SMU owner
/// established before display. This receipt is consumed once by GC startup.
pub(crate) struct EarlyHardware {
    gmc: Box<Gmc>,
    ih: Box<Rings>,
    smu: Smu,
    versions: Option<smu::Versions>,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum EarlyState {
    Prepared,
    Starting,
    MemoryReady,
    Ready,
    HandedOff,
    Resetting,
}
/// Retains the hardware on failure/cancellation; after a verified mode-2
/// reset the same factory creates fresh owners, never replays a spent one.
pub(crate) struct EarlyBoot {
    gpu: AmdGpu,
    authority: Cap<BusDeviceCap, Write>,
    pool: Pool,
    common: crate::amdgpu_nbio77_boot::Layout,
    hardware: Option<EarlyHardware>,
    state: EarlyState,
    after_reset: bool,
}
impl core::fmt::Debug for EarlyBoot {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("EarlyBoot")
            .field("state", &self.state)
            .finish_non_exhaustive()
    }
}
impl EarlyBoot {
    /// # Safety
    /// The caller owns the whole GPU and pool through firmware and GC init.
    pub(crate) unsafe fn new(
        gpu: &AmdGpu,
        authority: Cap<BusDeviceCap, Write>,
        pool: &Pool,
    ) -> Result<Self, Error> {
        if !is_phoenix_did(gpu.chip.vid, gpu.chip.did) {
            return Err(Error::Unsupported);
        }
        let nbif = ip::find_ip(&gpu.ip_blocks, ip::HW_ID_NBIF, 0)
            .filter(|b| (b.major, b.minor, b.revision) == (7, 7, 0) && b.num_bases >= 6)
            .ok_or(Error::Unsupported)?;
        let common = crate::amdgpu_nbio77_boot::Layout {
            pcie: u32::try_from(
                bank(gpu, ip::HW_ID_NBIF, &[(7, 7, 0)], 0, 0x0f).map_err(|_| Error::Unsupported)?,
            )
            .map_err(|_| Error::Invalid)?,
            aperture: u32::try_from(
                bank(gpu, ip::HW_ID_NBIF, &[(7, 7, 0)], 2, 0x12e)
                    .map_err(|_| Error::Unsupported)?,
            )
            .map_err(|_| Error::Invalid)?,
            port: u32::try_from(
                bank(gpu, ip::HW_ID_NBIF, &[(7, 7, 0)], 1, 1).map_err(|_| Error::Unsupported)?,
            )
            .map_err(|_| Error::Invalid)?,
            sdma: nbif.base_addrs[3]
                .checked_add(0x4f0afb)
                .ok_or(Error::Invalid)?,
            common_base: nbif.base_addrs[5],
        };
        let mut boot = Self {
            gpu: snapshot(gpu)?,
            authority,
            pool: pool.clone(),
            common,
            hardware: None,
            state: EarlyState::Prepared,
            after_reset: false,
        };
        // SAFETY: forwarded whole-device ownership; constructors do not publish.
        boot.hardware = Some(unsafe { boot.prepare_hardware()? });
        Ok(boot)
    }
    unsafe fn prepare_hardware(&self) -> Result<EarlyHardware, Error> {
        // SAFETY: initial exclusive handoff, or caller's all-engine reset.
        unsafe {
            Ok(EarlyHardware {
                gmc: Box::new(
                    Gmc::new(&self.gpu, self.authority, &self.pool).map_err(Error::MemoryHubs)?,
                ),
                ih: Box::new(
                    Rings::new(&self.gpu, self.authority, &self.pool).map_err(Error::Interrupts)?,
                ),
                smu: Smu::new(&self.gpu, self.authority).map_err(Error::Smu)?,
                versions: None,
            })
        }
    }
    pub(crate) async fn before_psp(&mut self, firmware_fb: (u64, u64)) -> Result<(), Error> {
        if !matches!(self.state, EarlyState::Prepared | EarlyState::Resetting) {
            return Err(Error::Busy);
        }
        let reset = self.state == EarlyState::Resetting;
        self.after_reset = reset;
        // Mark spent before any MMIO or await, including on cancellation.
        self.state = EarlyState::Starting;
        if reset {
            // SAFETY: allow_reset's caller resets all engines before boot.
            self.hardware = Some(unsafe { self.prepare_hardware()? });
        }
        self.authority
            .invoke(Op(|| {
                crate::amdgpu_nbio77_boot::initialize_common(
                    &mut NbioIo(self.gpu.regs),
                    self.common,
                )
            }))
            .map_err(|_| Error::Revoked)?
            .map_err(Error::Nbio)?;
        let hw = self.hardware.as_mut().ok_or(Error::Invalid)?;
        // SAFETY: BIOS-trained VRAM, exclusive MMHUB, no firmware submissions.
        unsafe { hw.gmc.initialize_mmhub().await }.map_err(Error::MemoryHubs)?;
        if hw.gmc.framebuffer() != Some(firmware_fb) {
            use core::fmt::Write as _;
            let _ = writeln!(
                narf_console::Writer,
                "amdgpu: Phoenix memory handoff disagrees: MMHUB={:?} PSP/DCN={firmware_fb:?}",
                hw.gmc.framebuffer()
            );
            return Err(Error::Invalid);
        }
        self.authority
            .invoke(Op(|| {
                crate::amdgpu_nbio77_boot::prepare_ih(&mut NbioIo(self.gpu.regs), self.common)
            }))
            .map_err(|_| Error::Revoked)?
            .map_err(Error::Nbio)?;
        // SAFETY: MMHUB VMID0 is ready, before PSP as on Linux's physical PF.
        unsafe { hw.ih.initialize(&hw.gmc) }.map_err(Error::Interrupts)?;
        self.state = EarlyState::MemoryReady;
        boot_phase("common/mmhub/ih", Ok(()));
        Ok(())
    }
    pub(crate) async fn after_psp(&mut self) -> Result<(), Error> {
        if self.state != EarlyState::MemoryReady {
            return Err(Error::Busy);
        }
        self.state = EarlyState::Starting;
        let hw = self.hardware.as_mut().ok_or(Error::Invalid)?;
        let versions = hw.smu.start().await.map_err(Error::Smu)?;
        // smu_set_gfx_imu_enable skips reset/s0ix, but is required at cold boot.
        if !self.after_reset {
            hw.smu.enable_gfx_imu().await.map_err(Error::Smu)?;
        }
        // smu_hw_init precedes display and GC; retain the same mailbox owner.
        // smu_dpm_set_vcn_enable/smu_dpm_set_jpeg_enable: VCN/JPEG 4.0.2 have
        // no engine owner, so `is_vcn_enabled` is false and neither is
        // powered up; PMFW keeps them power gated.
        hw.smu.dpm_set_vcn_enable(true).await.map_err(Error::Smu)?;
        hw.smu.dpm_set_jpeg_enable(true).await.map_err(Error::Smu)?;
        hw.smu.set_gfxoff(false).await.map_err(Error::Smu)?;
        hw.versions = Some(versions);
        self.state = EarlyState::Ready;
        boot_phase("smu", Ok(()));
        Ok(())
    }
    pub(crate) fn take(&mut self) -> Option<EarlyHardware> {
        if self.state != EarlyState::Ready {
            return None;
        }
        self.state = EarlyState::HandedOff;
        self.hardware.take()
    }
    /// # Safety
    /// All engine owners quiesce before this, and perform a verified mode-2
    /// reset before the loader may call before_psp again. Old owners stay retained.
    pub(crate) unsafe fn allow_reset(&mut self) -> Result<(), Error> {
        if self.state != EarlyState::HandedOff {
            return Err(Error::Busy);
        }
        self.state = EarlyState::Resetting;
        Ok(())
    }
}
/// The carve-out range lent to clients, and the heap placed in it.
pub(crate) type ClientHeap = (Reservation, crate::amdgpu_gem::VramHeap);
pub(crate) fn boot_phase(phase: &str, result: Result<(), Error>) {
    use core::fmt::Write as _;
    let _ = writeln!(
        narf_console::Writer,
        "amdgpu: phoenix boot {phase}: {result:?}"
    );
}

impl PhoenixColdBoot {
    /// The PMFW mailbox this coordinator owns, for the APU telemetry
    /// owner's table messages (`amdgpu_smu_apu_telemetry::Coordinator`).
    pub(crate) fn smu_mut(&mut self) -> &mut Smu {
        &mut self.smu
    }
    /// # Safety
    /// Own this physical GPU, permanent mappings, the inventory-derived free
    /// VRAM pool, all GFX/SDMA/MES/IP sources/indexing/reset/PM, and its PCI
    /// interrupt route. The retained coordinator must outlive any published
    /// address, including errors. Preparation validates layouts, reserves
    /// memory and maps BAR2, but never writes a register.
    ///
    /// `mes_start` is `[sched, kiq]`: the two MES program-counter entry
    /// points from the MES firmware header (see [`parse_mes_start_addrs`]);
    /// the firmware-load lane supplies them.
    pub(crate) unsafe fn new(
        gpu: &AmdGpu,
        authority: Cap<BusDeviceCap, Write>,
        pool: &Pool,
        device: &BusDevice,
        mes_start: [u64; 2],
        hardware: Option<EarlyHardware>,
    ) -> Result<Self, Error> {
        if !is_phoenix_did(gpu.chip.vid, gpu.chip.did) {
            return Err(Error::Unsupported);
        }
        {
            use core::fmt::Write as _;
            let _ = writeln!(narf_console::Writer, "{}", discovery_line(&gpu.ip_blocks));
        }
        let gpu = snapshot(gpu)?;
        // SAFETY: forwarded exclusive ownership; every constructor below only
        // validates layouts, reserves memory or maps BAR2.
        unsafe {
            let EarlyHardware {
                smu,
                gmc,
                ih,
                versions,
            } = hardware.ok_or(Error::Busy)?;
            if gmc.die() != gmc31::Gfx11Die::Phoenix
                || gmc.state() != gmc31::State::MmReady
                || ih.state() != ih::State::Ready
                || versions.is_none()
            {
                return Err(Error::Invalid);
            }
            let allocator = Allocator::vram(pool, gmc.hdp_flusher());
            let sdma = SdmaRing::new(&allocator).map_err(|e| Error::Queues(e.into()))?;
            let doorbells = Doorbells::map_phoenix(device).map_err(Error::Doorbells)?;
            let gfx = GfxContext::new_gc11(
                crate::amdgpu_ring::doorbell_assignment::GFX_RING0,
                &allocator,
            )
            .map_err(|e| Error::Queues(e.into()))?;
            let compute =
                ComputeContext::new_gc11(0, 0, 0, 0, &allocator).map_err(Error::Compute)?;
            let mes_sched =
                MesQueue::new_with_allocator(MES_FRAMES, MES_SCHED_DOORBELL_DW, &allocator)
                    .map_err(Error::Mes)?;
            let mes_kiq = MesQueue::new_with_allocator(MES_FRAMES, MES_KIQ_DOORBELL_DW, &allocator)
                .map_err(Error::Mes)?;
            let mes_resource1 = pool.reserve(4096).map_err(|_| Error::Allocation)?;
            let mes_hung = allocator.allocate(4096).map_err(|_| Error::Allocation)?;
            let ib_buf = allocator.allocate(4096).map_err(|_| Error::Allocation)?;
            // The four byte bases this coordinator writes through directly.
            // GC idx 0 reaches user GDS/OA state at0x20df; GC idx1 reaches
            // CGTS_USER_TCC_DISABLE (0x5b96); SDMA0 reaches
            // MINOR_PTR_UPDATE (0xb5). NBIF7.7 idx2 includes self-ring0xf5;
            // its high indexed-register segments remain DWORD metadata.
            let banks = Banks {
                gc0: u32::try_from(
                    bank(&gpu, ip::HW_ID_GC, &[(11, 0, 1)], 0, 0x20df)
                        .map_err(|_| Error::Unsupported)?,
                )
                .map_err(|_| Error::Unsupported)?,
                gc1: u32::try_from(
                    bank(&gpu, ip::HW_ID_GC, &[(11, 0, 1)], 1, 0x5b96)
                        .map_err(|_| Error::Unsupported)?,
                )
                .map_err(|_| Error::Unsupported)?,
                sdma0: u32::try_from(
                    bank(&gpu, ip::HW_ID_SDMA0, &[(6, 0, 1)], 0, 0xb5)
                        .map_err(|_| Error::Unsupported)?,
                )
                .map_err(|_| Error::Unsupported)?,
                nbio: u32::try_from(
                    bank(&gpu, ip::HW_ID_NBIF, &[(7, 7, 0)], 2, 0xf5)
                        .map_err(|_| Error::Unsupported)?,
                )
                .map_err(|_| Error::Invalid)?,
                nbio_pcie: u32::try_from(
                    bank(&gpu, ip::HW_ID_NBIF, &[(7, 7, 0)], 0, 0x0f)
                        .map_err(|_| Error::Unsupported)?,
                )
                .map_err(|_| Error::Invalid)?,
                rsmu: u32::try_from(
                    bank(&gpu, ip::HW_ID_NBIF, &[(7, 7, 0)], 1, 1)
                        .map_err(|_| Error::Unsupported)?,
                )
                .map_err(|_| Error::Invalid)?,
                sdma_range: ip::find_ip(&gpu.ip_blocks, ip::HW_ID_NBIF, 0)
                    .filter(|b| b.num_bases >= 6)
                    .and_then(|b| b.base_addrs[3].checked_add(0x4f0afb))
                    .ok_or(Error::Unsupported)?,
                nbio_common: ip::find_ip(&gpu.ip_blocks, ip::HW_ID_NBIF, 0)
                    .filter(|b| b.num_bases >= 6)
                    .map(|b| b.base_addrs[5])
                    .ok_or(Error::Unsupported)?,
            };
            let csib_words =
                crate::amdgpu_clearstate::build_preamble(banks.gc1 / 4, 0).ok_or(Error::Invalid)?;
            let csib_dwords = u32::try_from(csib_words.len()).map_err(|_| Error::Invalid)?;
            let csib = allocator
                .allocate(csib_words.len() * 4)
                .map_err(|_| Error::Allocation)?;
            for (index, word) in csib_words.iter().enumerate() {
                core::ptr::write_volatile(csib.cpu_mut_ptr_at::<u32>(index as u64 * 4), *word);
            }
            let options = BootOptions::parse(narf_boot::args().raw());
            let pg_flags = gating::PHOENIX_PG & options.pg_mask;
            let cg_flags = phoenix_cg_flags(&options);
            // SAFETY (Gating::new): this coordinator alone writes the GFX
            // clock-gating registers for its lifetime; resolution does no access.
            let gating = match gc11::Gating::new(&gpu, authority, options.cg_mask) {
                Ok(gating) => Some(gating),
                Err(error) => {
                    use core::fmt::Write as _;
                    let _ = writeln!(
                        narf_console::Writer,
                        "amdgpu: phoenix clock gating unavailable: {error:?}"
                    );
                    None
                }
            };
            Ok(Self {
                gpu,
                authority,
                pool: pool.clone(),
                smu,
                gmc,
                ih,
                sdma,
                doorbells,
                gfx: Some(gfx),
                compute: Some(compute),
                client: None,
                client_heap: None,
                mes_sched,
                mes_kiq,
                mes_resource1,
                mes_hung,
                mes_start,
                banks,
                ib_buf,
                csib,
                reset_magic: None,
                csib_dwords,
                versions,
                aperture: None,
                gart_ready: false,
                sdma_proof: None,
                queue_proof: None,
                mes_proof: None,
                topology: None,
                client_vmids_lent: false,
                state: State::Prepared,
                gfxoff: gfxoff::GfxOff::new(options.gfxoff, pg_flags & gating::pg::GFX_PG != 0),
                cg_flags,
                gating,
                gfxoff_enabled: options.gfxoff,
            })
        }
    }
    pub fn state(&self) -> State {
        self.state
    }
    /// A completed run: every kernel queue passed its ring and IB tests.
    pub fn queues_verified(&self) -> bool {
        matches!(self.state, State::Ready(_))
    }
    /// GART is ready once the GMC's client contexts are prepared.
    pub fn memory(&mut self) -> Option<&mut Gmc> {
        matches!(self.state, State::Ready(_)).then_some(&mut *self.gmc)
    }
    /// Lend the GFXHUB driver VMIDs (1..8) once, to the submitter lane.
    pub fn reserve_client_vmids(&mut self) -> Result<ClientVmids, Error> {
        if !self.queues_verified() || self.client_vmids_lent {
            return Err(Error::Busy);
        }
        self.client_vmids_lent = true;
        Ok(ClientVmids { first: 1, count: 7 })
    }
    /// Transfer the original verified queues exactly once. Failure after
    /// transfer retains their Arc and heap in this coordinator for reset.
    pub(crate) fn prepare_clients(
        &mut self,
    ) -> Result<
        (
            narf_lib::tcb_arena::TcbArc<crate::amdgpu_phoenix_client::Backend>,
            crate::amdgpu_gfx11_submit::SubmitterConfig,
            crate::amdgpu_gem::VramHeap,
        ),
        Error,
    > {
        if !self.queues_verified()
            || self.client.is_some()
            || self.gfx.is_none()
            || self.compute.is_none()
        {
            return Err(Error::Busy);
        }
        let config =
            crate::amdgpu_phoenix_client::config(&self.gpu).map_err(|_| Error::Unsupported)?;
        let allocator = Allocator::vram(&self.pool, self.gmc.hdp_flusher());
        let writeback = allocator.allocate(4096).map_err(|_| Error::Allocation)?;
        self.authority
            .invoke(Op(|| {
                for offset in (0..4096).step_by(8) {
                    // SAFETY: fresh exclusive coherent page, bounded stores.
                    unsafe {
                        core::ptr::write_volatile(writeback.cpu_mut_ptr_at::<u64>(offset), 0);
                    }
                }
                Ok(())
            }))
            .map_err(|_| Error::Revoked)??;
        if self.client_heap.is_none() {
            self.client_heap = Some(self.reserve_client_vram()?);
        }
        self.reserve_client_vmids()?;
        let gfx = self.gfx.take().ok_or(Error::Busy)?;
        let compute = self.compute.take().ok_or(Error::Busy)?;
        // SAFETY: original verified queues; this owner retains the Arc
        // through withdrawal/reset. GFXOFF follows `gate_gfx`, not the
        // clients: the queues only need the doorbell to wake GFX.
        let backend = unsafe {
            crate::amdgpu_phoenix_client::Backend::new(
                gfx,
                compute,
                writeback,
                self.doorbells.region(),
                self.authority,
            )
        };
        self.client = Some(backend.clone());
        Ok((
            backend,
            config,
            self.client_heap.as_ref().ok_or(Error::Busy)?.1.clone(),
        ))
    }
    pub(crate) fn enable_client_faults(&mut self) -> Result<(), Error> {
        if !self.has_clients() || self.ih.state() != ih::State::Ready {
            return Err(Error::Busy);
        }
        self.gmc.enable_phoenix_faults().map_err(Error::MemoryHubs)
    }
    /// Consume a bounded IH batch. Fences still require their own writeback
    /// proof. PASIDs are reusable only after two subsequent empty-ring passes.
    pub(crate) fn pump_clients(&mut self) -> Result<Pumped, Error> {
        let batch = self.ih.drain().map_err(Error::Interrupts)?;
        let mut pumped = route_events(batch.events(), |v| self.gmc.phoenix_fault(v))?;
        pumped.pending = batch.pending;
        // A completion (or a fault, or lost vectors that may have held
        // one) moved a ring fence: wake fence waiters to re-sample now
        // instead of at their poll cap. Notify after the drain so a
        // woken waiter never races the ring state it samples.
        if batch.lost || pumped.faulted {
            crate::amdgpu_fence_navi22::notify_all();
        } else if pumped.signaled {
            // Phoenix clients wait on the shared change sequence. The
            // per-engine low-level IRQ slots belong to the RDNA2 queues.
            crate::amdgpu_fence_navi22::notify_change();
        }
        if !batch.pending {
            crate::amdgpu_vmid::ih_drained();
        }
        // Lost IVs do not fabricate job completion; the submitter resamples
        // all real fence slots on every service pass, including overflow.
        Ok(pumped)
    }
    /// The client heap of an owner a reset retired. The carve-out survives a
    /// mode 2 reset, and the clients' buffers and page tables stay in it.
    pub(crate) fn take_client_heap(&mut self) -> Option<ClientHeap> {
        self.client_heap.take()
    }
    /// Serve clients from the heap of the owner this one replaces.
    pub(crate) fn adopt_client_heap(&mut self, heap: ClientHeap) {
        self.client_heap = Some(heap);
    }
    pub(crate) async fn prepare_display(
        &mut self,
    ) -> Result<crate::amdgpu_phoenix_kms::Prepared, narf_filesystem::FsError> {
        if !self.queues_verified() {
            return Err(narf_filesystem::FsError::NoDevice);
        }
        let fb =
            crate::amdgpu_platform::boot_framebuffer().ok_or(narf_filesystem::FsError::NoDevice)?;
        let (base, _) = self
            .gmc
            .framebuffer()
            .ok_or(narf_filesystem::FsError::NoDevice)?;
        // SAFETY: the coordinator is the sole GPU owner, its inherited
        // scanout remains excluded by the original VRAM plan. No native
        // writer for this live pipe exists until this transfer succeeds.
        unsafe { crate::amdgpu_phoenix_kms::prepare(&self.gpu, self.authority, fb, base) }.await
    }
    pub(crate) fn client_info(
        &self,
        card: u32,
        firmware: crate::amdgpu_info_navi22::Firmware,
        imu: u32,
    ) -> Result<crate::amdgpu_info_phoenix::Published, Error> {
        let State::Ready(report) = self.state else {
            return Err(Error::Busy);
        };
        let clock = crate::amdgpu_smuio14::ClockReader::new_phoenix(&self.gpu, self.authority)
            .map_err(|_| Error::Unsupported)?;
        Ok(crate::amdgpu_info_phoenix::Published {
            card,
            did: self.gpu.chip.did as u32,
            pci_rev: self.gpu.chip.revision as u32,
            mall_size: self.gpu.chip.mall_size,
            topology: report.topology,
            firmware,
            imu,
            smc: report.smu.smu,
            mes: [report.mes.sched_version, report.mes.kiq_version],
            clock,
        })
    }
    pub(crate) fn has_clients(&self) -> bool {
        self.client.is_some()
    }
    pub(crate) fn withdraw_clients(&self) {
        if let Some(client) = &self.client {
            client.stop();
        }
    }
    /// All of the carve-out the display left, minus the shared driver
    /// reserve (see [`crate::amdgpu_vram_boot::driver_reserve`]), as a
    /// client heap. Everything an APU's pool holds is CPU-mapped. Halving
    /// the carve-out here stranded half the aperture for no reason; Linux
    /// manages the whole carve-out as one allocator.
    pub fn reserve_client_vram(
        &mut self,
    ) -> Result<(crate::amdgpu_vram::Reservation, crate::amdgpu_gem::VramHeap), Error> {
        const ALIGN: u64 = 2 << 20; // linux: n/a (NARF policy, client heap alignment)
        if !self.queues_verified() {
            return Err(Error::Busy);
        }
        let (fb_base, fb_offset) = self.gmc.framebuffer().ok_or(Error::Invalid)?;
        let size = (self.pool.available()
            - crate::amdgpu_vram_boot::driver_reserve(self.pool.size(), self.pool.available()))
            & !(ALIGN - 1);
        if size < 64 << 20 {
            return Err(Error::Allocation);
        }
        let mut chunk = self
            .pool
            .reserve_aligned(size, ALIGN)
            .map_err(|_| Error::Allocation)?;
        // SAFETY: the reservation is this heap's alone, inside the owned,
        // CPU-mapped carve-out the display path's pool covers.
        let pool = unsafe { Pool::from_owned_range(chunk.mapping(), chunk.address()) }
            .map_err(|_| Error::Allocation)?;
        chunk.publish();
        Ok((
            chunk,
            crate::amdgpu_gem::VramHeap {
                pool,
                fb_base,
                fb_offset,
                unmapped: None,
            },
        ))
    }
}

/// Banks stores CPU byte offsets; CP packet register helpers take discovery
/// dword bases. Both sides must name the same resolved SCRATCH_REG0.
fn boot_ib_test_packet(gc1_bytes: u32) -> Result<(u64, [u32; 3]), Error> {
    if gc1_bytes % 4 != 0 {
        return Err(Error::Invalid);
    }
    let gc1_dwords = gc1_bytes / 4;
    let scratch = gfx::ring_test_scratch_dword(gc1_dwords).ok_or(Error::Invalid)?;
    let packet = gfx::build_ring_test_packet(gc1_dwords).ok_or(Error::Invalid)?;
    Ok((u64::from(scratch) * 4, packet))
}

/// Validate the firmware policy before initializing or mapping MES queues.
fn check_mes_versions(sched: meshw::MesVersion, kiq: meshw::MesVersion) -> Result<(), Error> {
    if sched.raw == u32::MAX || kiq.raw == u32::MAX {
        return Err(Error::DeviceGone);
    }
    if !sched.is_running() || !kiq.is_running() {
        return Err(Error::Invalid);
    }
    // This coordinator implements only MES ADD_QUEUE's legacy-kernel-queue
    // path. Linux uses the separate KIQ fallback below scheduler revision 0x47.
    if !sched.enable_legacy_queue_map() {
        return Err(Error::Unsupported);
    }
    Ok(())
}

/// `AMDGPU_MES_VERSION_MASK`: feature bits in the upper word do not
/// make an old scheduler implement a new command.
fn requires_mes_resource1(sched_version: u32) -> bool {
    sched_version & 0xfff >= SET_HW_RSRC_1_MIN_VERSION
}

/// Prepare the native MES11 resource page. Its address is a GPU framebuffer
/// (MC) address, as `amdgpu_bo_gpu_offset` supplies in Linux, rather than the
/// translated physical VRAM address used in page-table entries.
fn prepare_mes_resource1(
    memory: &mut Reservation,
    authority: Cap<BusDeviceCap, Write>,
) -> Result<alloc::vec::Vec<u32>, Error> {
    if memory.size() != 4096 {
        return Err(Error::Invalid);
    }
    let packet = mes::build_set_hw_resources_1(memory.address()).ok_or(Error::Invalid)?;
    let mapping = memory.mapping();
    authority
        .invoke(Op(|| {
            for offset in (0..4096).step_by(4) {
                // SAFETY: this unpublished page belongs exclusively to the
                // coordinator and the fixed loop stays within its mapping.
                unsafe { mapping.write32(offset, 0) };
            }
            Ok(())
        }))
        .map_err(|_| Error::Revoked)??;
    memory.publish();
    Ok(packet)
}

/// Boot-only checkpoints, never a poll-loop trace.
fn progress(stage: Stage, result: Option<Result<(), Error>>) {
    use core::fmt::Write as _;
    let _ = match result {
        None => writeln!(narf_console::Writer, "amdgpu: phoenix {stage:?}: start"),
        Some(Ok(())) => writeln!(narf_console::Writer, "amdgpu: phoenix {stage:?}: complete"),
        Some(Err(error)) => writeln!(
            narf_console::Writer,
            "amdgpu: phoenix {stage:?}: failed {error:?}"
        ),
    };
}

/// The five HWIP segment bases `mes_v11_0_set_hw_resources` reads
/// (`reg_offset[hw_ip][inst][i]`, i in 0..5): a missing segment contributes 0,
/// exactly what Linux passes, not a failure.
fn hw_segments(gpu: &AmdGpu, id: u16, versions: &[(u8, u8, u8)]) -> [u32; 5] {
    let mut out = [0u32; 5];
    let mut blocks = gpu
        .ip_blocks
        .iter()
        .filter(|b| b.hw_id == id && b.instance == 0);
    let Some(block) = blocks.next() else {
        return out;
    };
    if blocks.next().is_some() || !versions.contains(&(block.major, block.minor, block.revision)) {
        return out;
    }
    // mes_v11_0_set_hw_resources copies reg_offset directly: these are
    // discovery dwords, not CPU byte addresses. Firmware also needs high
    // segments outside the CPU MMIO aperture, so bank() is inappropriate.
    let count = usize::from(block.num_bases)
        .min(out.len())
        .min(block.base_addrs.len());
    out[..count].copy_from_slice(&block.base_addrs[..count]);
    out
}

impl PhoenixColdBoot {
    /// One Cap-invoked direct-MMIO call.
    fn access<T>(&mut self, f: impl FnOnce(&mut Mmio) -> Result<T, Error>) -> Result<T, Error> {
        let mut io = Mmio(self.gpu.regs);
        self.authority
            .invoke(Op(|| f(&mut io)))
            .map_err(|_| Error::Revoked)?
    }
    /// Apply a `Gfx11Sequence` through bounded, posted direct MMIO;
    /// delays go through `amdgpu::delay_us`. The
    /// sequence's addresses are already byte addresses
    /// (`gc_base + (dword_reg << 2)`).
    fn apply_sequence(&mut self, seq: &Gfx11Sequence) -> Result<(), Error> {
        self.access(|io| {
            for step in &seq.steps {
                match step {
                    // Generic sequences include reset pulses and hardware-owned
                    // HQD state. Linux posts writes without assuming the whole
                    // register remains equal. Stage-specific live proofs follow.
                    GfxStep::Write { addr, value } => {
                        post_write(io, u64::from(*addr), *value)?;
                    }
                    GfxStep::Delay { us } => crate::amdgpu::delay_us(*us),
                }
            }
            Ok(())
        })
    }
    /// Failure-only evidence; never add diagnostics to a successful poll.
    fn failure_snapshot(&mut self, stage: Stage) {
        let _ = self.authority.invoke(Op(|| {
            if let Some(queue) = &self.gfx {
                queue.diagnose();
            }
            if let Some(queue) = &self.compute {
                queue.diagnose();
            }
        }));
        let b = self.banks;
        let _ = self.access(|io| {
            use core::fmt::Write as _;
            for (name, base, reg) in [
                ("GRBM_STATUS", b.gc0, 0xda4),
                ("CP_STAT", b.gc0, 0xf40),
                ("CP_ME_CNTL", b.gc1, 0x803),
                ("CP_MEC_CNTL", b.gc1, 0x802),
                ("CP_MES_CNTL", b.gc1, 0x2807),
                ("RB_DB_LO", b.gc0, 0x1dfa),
                ("RB_DB_HI", b.gc0, 0x1dfb),
                ("MEC_DB_LO", b.gc0, 0x1dfc),
                ("MEC_DB_HI", b.gc0, 0x1dfd),
                ("SDMA_F32", b.gc1, 0x589a),
                ("SDMA_RB", b.sdma0, 0x80),
                ("SDMA_RPTR", b.sdma0, 0x83),
                ("SDMA_WPTR", b.sdma0, 0x85),
            ] {
                let at = u64::from(base + reg * 4);
                let value = io.read(at);
                let _ = writeln!(
                    narf_console::Writer,
                    "amdgpu: Phoenix {stage:?} {name} addr={at:#x} value={value:?}"
                );
            }
            with_grbm_selection(io, b.gc1, 0, |io| {
                for (name, reg) in [
                    ("GFX_MQD_LO", 0x1e7e), ("GFX_MQD_HI", 0x1e7f),
                    ("GFX_ACTIVE", 0x1e80), ("GFX_BASE", 0x1e86),
                    ("GFX_BASE_HI", 0x1e87), ("GFX_RPTR", 0x1e88),
                    ("GFX_DB", 0x1e8d), ("GFX_CNTL", 0x1e8f),
                    ("GFX_WPTR", 0x1e91), ("GFX_WPTR_HI", 0x1e92),
                    ("GFX_MAPPED", 0x1e94),
                ] {
                    let at = u64::from(b.gc0 + reg * 4);
                    let value = io.read(at);
                    let _ = writeln!(narf_console::Writer,
                        "amdgpu: Phoenix {stage:?} {name} addr={at:#x} value={value:?}");
                }
                Ok(())
            })?;
            for pipe in [meshw::MES_SCHED_PIPE, meshw::MES_KIQ_PIPE] {
                let values = with_grbm_selection(io, b.gc1,
                    meshw::grbm_select(meshw::MES_ME_ID, pipe, 0, 0), |io| {
                    Ok((
                        read(io, u64::from(b.gc1 + meshw::CP_MES_GP3_LO * 4))?,
                        read(io, u64::from(b.gc1 + meshw::CP_MES_PRGRM_CNTR_START * 4))?,
                        read(io, u64::from(b.gc0 + meshw::CP_HQD_ACTIVE * 4))?,
                        read(io, u64::from(b.gc0 + meshw::CP_HQD_PQ_BASE * 4))?,
                    ))
                });
                let _ = writeln!(narf_console::Writer,
                    "amdgpu: Phoenix {stage:?} MES pipe={pipe} (version,pc,hqd_active,pq_base)={values:?}");
            }
            Ok(())
        });
    }
    fn gc_power(
        smu: &mut Smu,
        banks: Banks,
        authority: Cap<BusDeviceCap, Write>,
        regs: MmioRegion,
        cg_flags: u64,
    ) -> GcPower<'_> {
        GcPower {
            smu,
            banks,
            authority,
            io: Mmio(regs),
            cg_flags,
        }
    }

    /// # Safety
    /// The owner is new, this display owner holds the whole GPU, and the
    /// RLC autoload has completed — the same contract as Raphael's `run`.
    pub(crate) async unsafe fn run(&mut self) -> Result<&Report, Error> {
        if !matches!(self.state, State::Prepared) {
            return Err(Error::Busy);
        }
        for stage in STAGES {
            self.state = State::Running(stage);
            progress(stage, None);
            let result = self.step(stage).await;
            progress(stage, Some(result));
            if let Err(error) = result {
                self.failure_snapshot(stage);
                self.state = State::Failed { stage, error };
                return Err(error);
            }
        }
        let report = Report {
            smu: self.versions.ok_or(Error::Invalid)?,
            aperture: self.aperture.ok_or(Error::Invalid)?,
            gart_ready: self.gart_ready,
            sdma: self.sdma_proof.ok_or(Error::Invalid)?,
            queues: self.queue_proof.ok_or(Error::Invalid)?,
            mes: self.mes_proof.ok_or(Error::Invalid)?,
            topology: self.topology.ok_or(Error::Invalid)?,
        };
        self.state = State::Ready(report);
        Ok(match &self.state {
            State::Ready(report) => report,
            _ => unreachable!(),
        })
    }

    async fn step(&mut self, stage: Stage) -> Result<(), Error> {
        match stage {
            Stage::Smu => self.step_smu().await,
            Stage::MemoryHubs => self.step_memory_hubs().await,
            Stage::Gart => self.step_gart().await,
            Stage::Interrupts => self.step_interrupts().await,
            Stage::GoldenSettings => self.step_golden(),
            Stage::SdmaTest => self.step_sdma_test(),
            Stage::InterruptTest => self.step_interrupt_test().await,
            Stage::Doorbells => self.step_doorbells(),
            Stage::GfxSetup => self.step_gfx_setup().await,
            Stage::Kiq => self.step_kiq().await,
            Stage::ComputeQueues => self.step_compute_queues().await,
            Stage::GfxRing => self.step_gfx_ring().await,
            Stage::SdmaQueues => self.step_sdma_queues(),
            Stage::IbTests => self.step_ib_tests().await,
            Stage::FenceInterrupts => self.step_fence_interrupts(),
            Stage::ReadTopology => self.step_read_topology(),
        }
    }

    async fn step_smu(&mut self) -> Result<(), Error> {
        // Firmware/display init already established this exact SMU owner.
        self.versions.ok_or(Error::Busy).map(|_| ())
    }

    async fn step_memory_hubs(&mut self) -> Result<(), Error> {
        // SAFETY: trained VRAM, completed PSP/RLC startup, exclusive
        // ownership, automatic power gating still disabled (Smu stage ran).
        let aperture = unsafe { self.gmc.initialize().await }.map_err(Error::MemoryHubs)?;
        self.aperture = Some(aperture);
        Ok(())
    }

    async fn step_gart(&mut self) -> Result<(), Error> {
        // Client GPUVM contexts and direct VRAM kernel addressing are distinct
        // prerequisites; this path never treats host DMA as an implicit GART.
        // SAFETY: same ownership as `initialize`.
        unsafe { self.gmc.prepare_client_contexts().await }.map_err(Error::MemoryHubs)?;
        if !self.gmc.state().vmid0_ready() {
            return Err(Error::Invalid);
        }
        if !self.gfx.as_ref().is_some_and(GfxContext::uses_vram)
            || !self.compute.as_ref().is_some_and(ComputeContext::uses_vram)
            || !self.mes_sched.uses_vram()
            || !self.mes_kiq.uses_vram()
            || !self.sdma.ring.is_vram()
            || !self.sdma.wb.is_vram()
            || !self.csib.is_vram()
            || !self.ib_buf.is_vram()
        {
            return Err(Error::Invalid);
        }
        // All kernel storage is directly addressed within owned framebuffer
        // VRAM. No host DMA address is used as an implicit GPU translation.
        self.gart_ready = true;
        Ok(())
    }

    async fn step_interrupts(&mut self) -> Result<(), Error> {
        // Linux's phase-1 IH owner is transferred, never initialized twice.
        if self.ih.state() != ih::State::Ready {
            return Err(Error::Busy);
        }
        Ok(())
    }

    fn step_golden(&mut self) -> Result<(), Error> {
        // `gfx_v11_0_init_golden_registers`: the 11.0.1 table, then always
        // the 11.0.0 table. `Gfx11Sequence` has Write/Delay only (no RMW),
        // so the read-modify-write is inline against live reads.
        for entry in GOLDEN_11_0_1.iter().chain(GOLDEN_11_0_0.iter()) {
            let base = if entry.window == 0 {
                self.banks.gc0
            } else {
                self.banks.gc1
            };
            let addr = u64::from(base + entry.reg * 4);
            let (mask, value) = (entry.mask, entry.value);
            self.access(|io| {
                let live = read(io, addr)?;
                write(io, addr, (live & !mask) | (value & mask))
            })?;
        }
        Ok(())
    }

    fn step_sdma_test(&mut self) -> Result<(), Error> {
        self.sdma.wb.flush().map_err(|_| Error::Revoked)?;
        let seq = crate::amdgpu_sdma::build_sdma6_ring_init(
            self.banks.sdma0,
            self.banks.gc1,
            self.sdma.ring.phys_addr(),
            crate::amdgpu_ring::RING_SIZE_DW as u32,
            self.sdma.ring.doorbell_index_dw(),
            self.sdma.rptr_phys(),
            self.sdma.wptr_poll_phys(),
        )
        .map_err(Error::Sdma)?;
        let sdma0 = self.banks.sdma0;
        let gc1 = self.banks.gc1;
        self.access(|io| {
            use crate::amdgpu_sdma as s;
            let at = |reg: u32| u64::from(sdma0 + reg * 4);
            let f32 = u64::from(gc1 + s::SDMA6_F32_CNTL_REL);
            // sdma_v6_0_start: unhalt the resident firmware without erasing
            // its other control bits, then enable context-empty interrupts.
            update(io, f32, s::SDMA_F32_HALT, 0)?;
            update(io, at(0x1c), 1 << 28, 1 << 28)?;
            write(io, at(0x22), 0)?; // SEM_WAIT_FAIL_TIMER_CNTL
                                     // sdma_v6_0_gfx_resume_instance: watchdog and translation policy
                                     // are prerequisites of enabling this queue, not reset defaults.
            update(io, at(0x2e), 0xff, 1)?; // 100 ms QUEUE_HANG_COUNT
            update(io, at(0x3c), 0x61f, (3 << 9) | 9)?; // RESP_MODE / REDO_DELAY
            update(io, at(0x3f), !0xff0fff, (2 << 12) | (3 << 14) | (1 << 24))?;
            for w in seq.iter() {
                if w.addr == gc1 + s::SDMA6_F32_CNTL_REL {
                    continue; // Never overwrite the full live F32 control.
                }
                if w.addr == sdma0 + s::SDMA6_QUEUE0_RB_CNTL_REL && w.value & s::SDMA_RB_ENABLE != 0
                {
                    // Linux releases TH1 before RB_ENABLE / IB_ENABLE.
                    update(io, f32, s::SDMA_F32_HALT | s::SDMA_F32_TH1_RESET, 0)?;
                }
                // Pointer registers and DOORBELL.CAPTURED can change as soon
                // as the engine runs. Post writes, then prove execution below.
                io.write(u64::from(w.addr), w.value)?;
                read(io, u64::from(w.addr))?;
            }
            Ok(())
        })?;
        let rb_cntl = self.access(|io| {
            read(
                io,
                u64::from(sdma0 + crate::amdgpu_sdma::SDMA6_QUEUE0_RB_CNTL_REL),
            )
        })?;
        let rb_enabled = rb_cntl & crate::amdgpu_sdma::SDMA_RB_ENABLE != 0;
        if !rb_enabled {
            return Err(Error::Invalid);
        }
        self.sdma_proof = Some(SdmaProof { rb_enabled });
        Ok(())
    }

    async fn step_interrupt_test(&mut self) -> Result<(), Error> {
        // Drain every old IV before creating this test's work. Timer updates
        // cannot generate an SDMA trap; require the real source and fence.
        let deadline = narf_time::Deadline::after_ms(INTERRUPT_TEST_DEADLINE_MS);
        let mut poll_cap =
            crate::fixture_poll_budget::FixturePollCap::for_deadline_ms(INTERRUPT_TEST_DEADLINE_MS);
        loop {
            let batch = self.ih.drain().map_err(Error::Interrupts)?;
            if batch.lost {
                return Err(Error::Invalid);
            }
            if !batch.pending {
                break;
            }
            if poll_cap.tripped() || deadline.expired() {
                return Err(Error::Invalid);
            }
            narf_scheduler::yield_now().await;
        }
        let sdma0 = self.banks.sdma0;
        self.access(|io| {
            update(
                io,
                u64::from(sdma0 + SDMA0_CNTL_REL),
                SDMA_TRAP_ENABLE,
                SDMA_TRAP_ENABLE,
            )
        })?;
        self.sdma.fence_seq += 1;
        let seq = self.sdma.fence_seq;
        let mut packet = [0; 8];
        {
            let mut builder = crate::amdgpu_sdma::SdmaBuilder::new(
                &mut packet,
                crate::amdgpu_sdma::SdmaGeneration::V6,
            );
            builder
                .fence(self.sdma.fence_phys(), seq)
                .map_err(Error::SdmaPkt)?;
            builder.trap(seq).map_err(Error::SdmaPkt)?;
            builder.nop().map_err(Error::SdmaPkt)?;
            builder.nop().map_err(Error::SdmaPkt)?;
        }
        let rptr = self.sdma.rptr_observed();
        let bar2 = self.doorbells.region();
        self.authority
            .invoke(Op(|| {
                // SAFETY: owned, initialized SDMA0 queue and BAR2; no overlap.
                unsafe {
                    self.sdma
                        .ring
                        .submit(&packet, rptr)
                        .map_err(|e| Error::Queues(e.into()))?;
                    self.sdma.ring.ring_doorbell(&bar2);
                }
                Ok(())
            }))
            .map_err(|_| Error::Revoked)??;
        let deadline = narf_time::Deadline::after_ms(INTERRUPT_TEST_DEADLINE_MS);
        let mut poll_cap =
            crate::fixture_poll_budget::FixturePollCap::for_deadline_ms(INTERRUPT_TEST_DEADLINE_MS);
        let mut trap = false;
        loop {
            let batch = self.ih.drain().map_err(Error::Interrupts)?;
            if batch.lost {
                return Err(Error::Invalid);
            }
            for event in batch.events() {
                if cp_fault(&event.vector) {
                    return Err(Error::Invalid);
                }
                trap |= event.ih_ring == 0
                    && event.vector.client == 0x0a
                    && event.vector.source == 49
                    && event.vector.ring == 0
                    && event.vector.vmid == 0
                    && event.vector.pasid == 0;
            }
            let done = self
                .authority
                .invoke(Op(|| self.sdma.fence_observed() == seq))
                .map_err(|_| Error::Revoked)?;
            if trap && done {
                return Ok(());
            }
            if poll_cap.tripped() || deadline.expired() {
                return Err(Error::Invalid);
            }
            narf_scheduler::yield_now().await;
        }
    }

    /// One NBIO sequence under this owner's PCI authority.
    fn nbio(
        &self,
        f: impl FnOnce(&mut NbioIo, nbio::Layout) -> Result<(), nbio::Error>,
    ) -> Result<(), Error> {
        let layout = nbio::Layout {
            aperture: self.banks.nbio,
            pcie: self.banks.nbio_pcie,
            port: self.banks.rsmu,
            sdma: self.banks.sdma_range,
            common_base: self.banks.nbio_common,
        };
        self.authority
            .invoke(Op(|| f(&mut NbioIo(self.gpu.regs), layout)))
            .map_err(|_| Error::Revoked)?
            .map_err(Error::Nbio)
    }

    fn step_doorbells(&mut self) -> Result<(), Error> {
        let bus = self.doorbells.bus_address();
        self.nbio(|io, layout| nbio::initialize(io, layout, bus))?;
        // CP doorbell range (`gfx_v11_0_cp_set_doorbell_range`).
        let seq = gfx::build_cp_set_doorbell_range(self.banks.gc0);
        self.apply_sequence(&seq)
    }

    async fn step_gfx_setup(&mut self) -> Result<(), Error> {
        let gc0 = self.banks.gc0;
        let gc1 = self.banks.gc1;
        self.access(|io| update(io, u64::from(gc0 + 0xda0 * 4), 0xff, 0xff))?;
        self.apply_sequence(&crate::amdgpu_gc11_boot::constants(gc0, gc1))?;
        self.csib.flush().map_err(|_| Error::Revoked)?;
        self.apply_sequence(
            &crate::amdgpu_gc11_boot::csib(gc1, self.csib.gpu_address(), self.csib_dwords)
                .ok_or(Error::Invalid)?,
        )?;
        // CP range setup precedes MES and every kernel queue map, including
        // the compute/MES doorbells (not just the GFX ring's window).
        self.apply_sequence(&gfx::build_cp_set_doorbell_range(gc0))?;
        // PSP autoload already started RLC. Install CSIB/SRM without restarting it.
        self.access(|io| {
            update(io, u64::from(gc1 + 0x4c80 * 4), 3, 3)?;
            update(io, u64::from(gc1 + 0x803 * 4), (1 << 28) | (1 << 26), 0)?;
            let live = read(io, u64::from(gc1 + 0x802 * 4))?;
            write(
                io,
                u64::from(gc1 + 0x802 * 4),
                gfx::cp_compute_enable_value(live, false, true, true),
            )
        })?;
        let mut settle = Gfx11Sequence::default();
        settle.delay(50);
        self.apply_sequence(&settle)?;
        let deadline = narf_time::Deadline::after_ms(100);
        let mut poll_cap = crate::fixture_poll_budget::FixturePollCap::for_deadline_ms(100);
        while self.access(|io| read(io, u64::from(gc0 + 0xf40 * 4)))? != 0 {
            if poll_cap.tripped() || deadline.expired() {
                return Err(Error::Invalid);
            }
            narf_scheduler::yield_now().await;
        }
        // Linux's asynchronous graphics path maps the MQD through MES.
        // Do not also activate the legacy CP_RB0 ring against that storage.
        self.gfx
            .as_ref()
            .ok_or(Error::Busy)?
            .write_mqd()
            .map_err(Error::Mqd)?;
        Ok(())
    }

    async fn step_kiq(&mut self) -> Result<(), Error> {
        let gc0 = self.banks.gc0;
        let gc1 = self.banks.gc1;
        // mes_v11_0_enable writes global CNTL with neutral selection,
        // then selects pipes only for their entry-point writes.
        let live_cntl = self.access(|io| {
            post_write(io, u64::from(gc1 + meshw::GRBM_GFX_CNTL * 4), 0)?;
            read(io, u64::from(gc1 + meshw::CP_MES_CNTL * 4))
        })?;
        let enable = meshw::build_mes_enable(gc1, live_cntl, self.mes_start, true, None)
            .ok_or(Error::Invalid)?;
        let enabled = self.apply_sequence(&enable);
        let restored =
            self.access(|io| post_write(io, u64::from(gc1 + meshw::GRBM_GFX_CNTL * 4), 0));
        enabled?;
        restored?;
        let (sched, kiq) = self.access(|io| {
            let version = u64::from(gc1 + meshw::CP_MES_GP3_LO * 4);
            let sched = with_grbm_selection(
                io,
                gc1,
                meshw::fw_version_select(meshw::MES_SCHED_PIPE),
                |io| read(io, version),
            )?;
            let kiq = with_grbm_selection(
                io,
                gc1,
                meshw::fw_version_select(meshw::MES_KIQ_PIPE),
                |io| read(io, version),
            )?;
            Ok((
                meshw::MesVersion::decode(sched),
                meshw::MesVersion::decode(kiq),
            ))
        })?;
        check_mes_versions(sched, kiq)?;
        let live_sched =
            self.access(|io| read(io, u64::from(gc1 + meshw::RLC_CP_SCHEDULERS * 4)))?;
        let want = crate::amdgpu_cp_rdna3::kiq_rlc_schedulers_value(live_sched);
        self.access(|io| post_write(io, u64::from(gc1 + meshw::RLC_CP_SCHEDULERS * 4), want))?;
        self.mes_kiq.write_mqd().map_err(Error::Mes)?;
        // Host-program only KIQ. Linux maps the scheduler's descriptor
        // through KIQ MAP_QUEUES rather than directly activating its HQD.
        let kiq_queue = &self.mes_kiq;
        let mut io = Mmio(self.gpu.regs);
        self.authority
            .invoke(Op(|| {
                with_grbm_selection(
                    &mut io,
                    gc1,
                    meshw::grbm_select(meshw::MES_ME_ID, meshw::MES_KIQ_PIPE, 0, 0),
                    |io| {
                        let vmid = read(io, u64::from(gc0 + meshw::CP_HQD_VMID * 4))?;
                        let doorbell =
                            read(io, u64::from(gc0 + meshw::CP_HQD_PQ_DOORBELL_CONTROL * 4))?;
                        let seq = kiq_queue.queue_init_sequence(
                            gc0,
                            gc1,
                            meshw::MES_KIQ_PIPE,
                            vmid,
                            doorbell,
                        );
                        for step in &seq.steps {
                            if let GfxStep::Write { addr, value } = step {
                                post_write(io, u64::from(*addr), *value)?;
                            }
                        }
                        Ok(())
                    },
                )
            }))
            .map_err(|_| Error::Revoked)??;
        self.mes_sched.write_mqd().map_err(Error::Mes)?;
        let scratch_dw = gfx::ring_test_scratch_dword(gc1 / 4).ok_or(Error::Invalid)?;
        let scratch = u64::from(scratch_dw) * 4;
        self.access(|io| write(io, scratch, gfx::RING_TEST_SEED))?;
        let bar2 = self.doorbells.region();
        // SAFETY: this owner retains both queues, descriptors and BAR2.
        // Only KIQ is active; scheduler mapping precedes every MES API.
        unsafe {
            self.mes_kiq.publish_scheduler_map_owned(
                &self.mes_sched,
                scratch_dw,
                &bar2,
                self.authority,
            )
        }
        .map_err(Error::Mes)?;
        let deadline = narf_time::Deadline::after_ms(100);
        let mut poll_cap = crate::fixture_poll_budget::FixturePollCap::for_deadline_ms(100);
        loop {
            let observed = self.access(|io| read(io, scratch))?;
            if observed == gfx::RING_TEST_EXPECT {
                break;
            }
            if observed != gfx::RING_TEST_SEED || poll_cap.tripped() || deadline.expired() {
                return Err(Error::KiqRing { observed });
            }
            narf_scheduler::yield_now().await;
        }
        // SET_HW_RSRC via the sched pipe. `MesQueue::submit` pairs the
        // packet with a status query automatically; the API-status dword is
        // at frame offset 50 (`amdgpu_mes::set_hw_rsrc::API_STATUS`, private
        // module — the literal is pinned by the MES tests).
        let mut res = self.mes_sched.hw_resources(&PHOENIX_TOPOLOGY);
        res.gc_base = hw_segments(&self.gpu, ip::HW_ID_GC, &[(11, 0, 1)]);
        res.mmhub_base = hw_segments(&self.gpu, ip::HW_ID_MMHUB, &[(3, 0, 1)]);
        res.osssys_base = hw_segments(
            &self.gpu,
            ip::HW_ID_OSSSYS,
            crate::amdgpu_ih_phoenix::PHOENIX_OSSSYS_VERSIONS,
        );
        let mut packet = mes::build_set_hw_resources(&res);
        let bar2 = self.doorbells.region();
        // SAFETY: the doorbell region is this GPU's BAR2; the sched queue
        // is the coordinator's own.
        unsafe {
            self.mes_sched
                .submit_owned(&mut packet, 50, &bar2, self.authority)
                .await
        }
        .map_err(Error::Mes)?;
        let hw_rsrc_1_completed = requires_mes_resource1(sched.version);
        if hw_rsrc_1_completed {
            let mut packet = prepare_mes_resource1(&mut self.mes_resource1, self.authority)?;
            // The reservation is already published, so rejection, timeout or
            // capability revocation cannot return its page to the allocator.
            // SAFETY: owned queue, pinned resource and permanent doorbells.
            unsafe {
                self.mes_sched
                    .submit_owned(
                        &mut packet,
                        mes::SET_HW_RESOURCES_1_API_STATUS,
                        &bar2,
                        self.authority,
                    )
                    .await
            }
            .map_err(Error::Mes)?;
        }
        self.mes_proof = Some(MesProof {
            sched_version: sched.version,
            kiq_version: kiq.version,
            legacy_queue_map: sched.enable_legacy_queue_map(),
            hw_rsrc_1_completed,
        });
        Ok(())
    }

    async fn step_compute_queues(&mut self) -> Result<(), Error> {
        // One kernel compute ring (MEC 1, pipe 0, queue 0) through MES
        // `map_legacy_queue` (ADD_QUEUE + `map_legacy_kq = 1`). NOT the
        // legacy `KiqScheduler` MAP_QUEUES packet, and NOT MES `add_queue`
        // (needs KFD process/gang contexts).
        self.compute
            .as_ref()
            .ok_or(Error::Busy)?
            .write_mqd()
            .map_err(Error::Compute)?;
        let args = self.compute.as_ref().ok_or(Error::Busy)?.map_legacy_args();
        let bar2 = self.doorbells.region();
        // SAFETY: the doorbell region is this GPU's BAR2; the sched queue
        // is the coordinator's own.
        unsafe {
            self.mes_sched
                .map_legacy_owned(&args, &bar2, self.authority)
                .await
        }
        .map_err(Error::Mes)?;
        Ok(())
    }

    async fn step_gfx_ring(&mut self) -> Result<(), Error> {
        // The GFX ring, same path as the compute ring.
        let args = self.gfx.as_ref().ok_or(Error::Busy)?.map_legacy_args(0, 0);
        let bar2 = self.doorbells.region();
        // SAFETY: the doorbell region is this GPU's BAR2; the sched queue
        // is the coordinator's own.
        unsafe {
            self.mes_sched
                .map_legacy_owned(&args, &bar2, self.authority)
                .await
        }
        .map_err(Error::Mes)?;
        let csb = crate::amdgpu_clearstate::build_preamble(self.banks.gc1 / 4, 0)
            .ok_or(Error::Invalid)?;
        let (scratch, packet) = boot_ib_test_packet(self.banks.gc1)?;
        self.access(|io| write(io, scratch, gfx::RING_TEST_SEED))?;
        self.authority
            .invoke(Op(|| {
                // SAFETY: MES mapped the owned GFX queue; current device authority.
                unsafe {
                    self.gfx
                        .as_mut()
                        .ok_or(Error::Busy)?
                        .start_gc11(&csb, &packet, &bar2)
                        .map_err(Error::Queues)
                }
            }))
            .map_err(|_| Error::Revoked)??;
        let deadline = narf_time::Deadline::after_ms(100);
        let mut poll_cap = crate::fixture_poll_budget::FixturePollCap::for_deadline_ms(100);
        loop {
            let observed = self.access(|io| read(io, scratch))?;
            if observed == gfx::RING_TEST_EXPECT {
                break;
            }
            if observed != gfx::RING_TEST_SEED || poll_cap.tripped() || deadline.expired() {
                return Err(Error::GfxRing { observed });
            }
            narf_scheduler::yield_now().await;
        }
        Ok(())
    }

    fn step_sdma_queues(&mut self) -> Result<(), Error> {
        // Queue 0 IS the production queue (one SDMA instance), programmed
        // by SdmaTest; this stage re-verifies RB_CNTL still enabled after
        // the intervening stages and records the queue.
        let sdma0 = self.banks.sdma0;
        let rb_cntl = self.access(|io| {
            read(
                io,
                u64::from(sdma0 + crate::amdgpu_sdma::SDMA6_QUEUE0_RB_CNTL_REL),
            )
        })?;
        if rb_cntl & crate::amdgpu_sdma::SDMA_RB_ENABLE == 0 {
            return Err(Error::Invalid);
        }
        Ok(())
    }

    async fn step_ib_tests(&mut self) -> Result<(), Error> {
        let (scratch_byte, packet) = boot_ib_test_packet(self.banks.gc1)?;
        // SAFETY: the IB buffer is this coordinator's, 4 KiB,
        // identity-mapped; the packet is 3 dwords.
        unsafe {
            for (i, dw) in packet.iter().enumerate() {
                core::ptr::write_volatile(self.ib_buf.cpu_mut_ptr_at::<u32>((i * 4) as u64), *dw);
            }
        }
        self.ib_buf.flush().map_err(|_| Error::Revoked)?;
        let bar2 = self.doorbells.region();
        // GFX ring test via IB.
        self.access(|io| write(io, scratch_byte, gfx::RING_TEST_SEED))?;
        // SAFETY: the GFX ring is the coordinator's own, bound in
        // step_gfx_setup and mapped in step_gfx_ring; the startup proof
        // completed before this first IB submission.
        let authority = self.authority;
        let fence = authority
            .invoke(Op(|| {
                // SAFETY: exclusive mapped queue, owned IB and live invocation.
                unsafe {
                    self.gfx.as_mut().ok_or(Error::Busy)?.submit_gc11_probe(
                        self.ib_buf.gpu_address(),
                        packet.len() as u32,
                        &bar2,
                    )
                }
                .map_err(Error::Queues)
            }))
            .map_err(|_| Error::Revoked)??;

        // The fence must complete AND the scratch register must hold
        // `RING_TEST_EXPECT`.
        let deadline = narf_time::Deadline::after_ms(IB_DEADLINE_MS);
        let mut poll_cap =
            crate::fixture_poll_budget::FixturePollCap::for_deadline_ms(IB_DEADLINE_MS);
        loop {
            if authority
                .invoke(Op(|| {
                    self.gfx.as_ref().is_some_and(|g| g.fence_completed(&fence))
                }))
                .map_err(|_| Error::Revoked)?
            {
                let v = self.access(|io| read(io, scratch_byte))?;
                if v == gfx::RING_TEST_EXPECT {
                    break;
                }
            }
            if poll_cap.tripped() || deadline.expired() {
                return Err(Error::Invalid);
            }
            narf_scheduler::yield_now().await;
        }
        let gfx_fence = fence.seq;
        // Compute ring test via IB (re-seed first — both rings write the
        // same scratch register).
        self.access(|io| write(io, scratch_byte, gfx::RING_TEST_SEED))?;
        // SAFETY: the compute ring is the coordinator's own, mapped
        // through MES in step_compute_queues; the GFX fence completed
        // above, so no submission overlaps.
        let cfence = authority
            .invoke(Op(|| {
                // SAFETY: exclusive mapped queue, owned IB and live invocation.
                unsafe {
                    self.compute.as_mut().ok_or(Error::Busy)?.submit_gc11_probe(
                        self.ib_buf.gpu_address(),
                        packet.len() as u32,
                        &bar2,
                    )
                }
                .map_err(Error::Queues)
            }))
            .map_err(|_| Error::Revoked)??;

        let deadline = narf_time::Deadline::after_ms(IB_DEADLINE_MS);
        let mut poll_cap =
            crate::fixture_poll_budget::FixturePollCap::for_deadline_ms(IB_DEADLINE_MS);
        loop {
            if authority
                .invoke(Op(|| {
                    self.compute
                        .as_ref()
                        .is_some_and(|g| g.fence_completed(&cfence))
                }))
                .map_err(|_| Error::Revoked)?
            {
                let v = self.access(|io| read(io, scratch_byte))?;
                if v == gfx::RING_TEST_EXPECT {
                    break;
                }
            }
            if poll_cap.tripped() || deadline.expired() {
                return Err(Error::Invalid);
            }
            narf_scheduler::yield_now().await;
        }
        let compute_fence = cfence.seq;
        // SDMA fence packet via queue 0.
        let dst = self.sdma.fence_phys();
        self.sdma.fence_seq += 1;
        let seq = self.sdma.fence_seq;
        let mut staging = [0u32; 8];
        let nwords = {
            let mut b = crate::amdgpu_sdma::SdmaBuilder::new(
                &mut staging,
                crate::amdgpu_sdma::SdmaGeneration::V6,
            );
            b.fence(dst, seq).map_err(Error::SdmaPkt)?;
            for _ in 0..4 {
                b.nop().map_err(Error::SdmaPkt)?;
            }
            b.bytes_written() / 4
        };
        let rptr = self.sdma.rptr_observed();
        authority
            .invoke(Op(|| {
                // SAFETY: exclusive SDMA0 and BAR2, initialized ring and current cap.
                unsafe {
                    self.sdma
                        .ring
                        .submit(&staging[..nwords], rptr)
                        .map_err(|e| Error::Queues(e.into()))?;
                    self.sdma.ring.ring_doorbell(&bar2);
                }
                Ok(())
            }))
            .map_err(|_| Error::Revoked)??;
        let deadline = narf_time::Deadline::after_ms(IB_DEADLINE_MS);
        let mut poll_cap =
            crate::fixture_poll_budget::FixturePollCap::for_deadline_ms(IB_DEADLINE_MS);
        loop {
            if authority
                .invoke(Op(|| self.sdma.fence_observed() == seq))
                .map_err(|_| Error::Revoked)?
            {
                break;
            }
            if poll_cap.tripped() || deadline.expired() {
                return Err(Error::Invalid);
            }
            narf_scheduler::yield_now().await;
        }
        self.queue_proof = Some(QueueProof {
            gfx_fence,
            compute_fence,
            sdma_fence: seq,
        });
        Ok(())
    }

    fn step_fence_interrupts(&mut self) -> Result<(), Error> {
        let gc0 = self.banks.gc0;
        let sdma0 = self.banks.sdma0;
        // EOP + fault interrupts on the GFX ring and the compute pipe.
        // Phoenix's IH is drain-based (no subscribe API), so fence waits
        // keep polling; these enables only shorten the waits.
        let ring0 = CP_INT_TIME_STAMP
            | CP_INT_GENERIC0
            | CP_INT_PRIV_REG
            | CP_INT_OPCODE_ERROR
            | CP_INT_PRIV_INSTR;
        let pipe0 = CP_INT_TIME_STAMP | CP_INT_GENERIC0 | CP_INT_PRIV_REG | CP_INT_OPCODE_ERROR;
        self.access(|io| {
            update(io, u64::from(gc0 + CP_INT_CNTL_RING0 * 4), ring0, ring0)?;
            update(io, u64::from(gc0 + CP_ME1_PIPE0_INT_CNTL * 4), pipe0, pipe0)?;
            update(
                io,
                u64::from(sdma0 + SDMA0_CNTL_REL),
                SDMA_TRAP_ENABLE,
                SDMA_TRAP_ENABLE,
            )
        })
    }

    fn step_read_topology(&mut self) -> Result<(), Error> {
        // SAFETY: same exclusive ownership as `new`; reads GC registers and
        // the NBIO strap.
        let topology =
            unsafe { topo11::read_phoenix(&self.gpu, &self.authority) }.map_err(Error::Topology)?;
        self.topology = Some(topology);
        Ok(())
    }

    /// `amdgpu_device_ip_late_init` once graphics serves clients: GC11 clock
    /// gating, RLC power gating on, then GFXOFF allowed [`gfxoff::DELAY_MS`]
    /// later (`gfx_v11_0_set_powergating_state(GATE)` on GC 11.0.1/11.0.4).
    /// Clients may already be submitting; their doorbells wake GFX. A
    /// clock-gating failure does not stop power gating (Linux logs a failed
    /// `set_cg_state` and goes on); it is returned once GATE is scheduled. A
    /// second GATE does nothing.
    pub(crate) async fn gate_gfx(&mut self) -> Result<(), Error> {
        if !self.queues_verified() {
            return Err(Error::Busy);
        }
        self.gate_system_clocks(true);
        // GFX is powered: the count is still 1 until the GATE below.
        let clocks = self.set_clock_gating(true).await;
        let mut hw = Self::gc_power(
            &mut self.smu,
            self.banks,
            self.authority,
            self.gpu.regs,
            self.cg_flags,
        );
        let allow = self.gfxoff.gate(&mut hw).await.map_err(Error::GfxOff)?;
        schedule(allow);
        clocks
    }
    /// `amdgpu_device_set_cg_state` for NBIO, HDP, MMHUB, ATHUB and IH. A
    /// failure only costs power, so it is logged and nothing else, as in Linux.
    fn gate_system_clocks(&self, gate: bool) {
        use crate::amdgpu_phoenix_gating::{set, Banks};
        use core::fmt::Write as _;
        let Some(banks) = Banks::resolve(&self.gpu) else {
            return;
        };
        let flags = self.cg_flags;
        if let Err(error) = self.nbio(|io, layout| set(io, layout, banks, flags, gate)) {
            let _ = writeln!(
                narf_console::Writer,
                "amdgpu: phoenix clock gating {gate}: {error:?}"
            );
        }
    }
    /// `gfx_v11_0_set_clockgating_state`. GFX must be powered. Repeating
    /// the current state does nothing.
    async fn set_clock_gating(&mut self, gate: bool) -> Result<(), Error> {
        let Some(gating) = self.gating.as_mut() else {
            return Ok(());
        };
        let done = match gating.state() {
            gc11::State::Gated => gate,
            gc11::State::Idle | gc11::State::Ungated => !gate,
            gc11::State::Failed => false,
        };
        if done {
            return Ok(());
        }
        // SAFETY: the coordinator owns GC; GFXOFF is disallowed for the call
        // (the count is 1 before GATE, and UNGATE ran first), RLC runs once
        // the rings are verified, and `amdgpu.cg_mask` admitted the flags.
        unsafe { gating.set_clockgating(gate) }
            .await
            .map_err(Error::ClockGating)
    }
    /// `amdgpu_device_ip_suspend_phase1`, before S3 and before a mode 2
    /// reset: `set_pg_state(UNGATE)` (GFXOFF disallowed, then RLC power
    /// gating off), then `set_cg_state(UNGATE)`. GFX is powered on `Ok`.
    pub(crate) async fn ungate_gfx(&mut self) -> Result<(), Error> {
        let mut hw = Self::gc_power(
            &mut self.smu,
            self.banks,
            self.authority,
            self.gpu.regs,
            self.cg_flags,
        );
        self.gfxoff.ungate(&mut hw).await.map_err(Error::GfxOff)?;
        let clocks = self.set_clock_gating(false).await;
        self.gate_system_clocks(false);
        clocks
    }
    /// `amdgpu_device_delay_enable_gfx_off` for an allow this coordinator
    /// scheduled; `Ok(false)` when it was cancelled or is from a lifetime
    /// before a re-arm.
    pub(crate) async fn delayed_gfx_off(&mut self, allow: gfxoff::Allow) -> Result<bool, Error> {
        let mut hw = Self::gc_power(
            &mut self.smu,
            self.banks,
            self.authority,
            self.gpu.regs,
            self.cg_flags,
        );
        self.gfxoff
            .delayed(allow, &mut hw)
            .await
            .map_err(Error::GfxOff)
    }
    /// `amdgpu_device_prepare`'s flush of the delayed GFXOFF allow.
    pub(crate) async fn flush_gfx_off(&mut self) -> Result<bool, Error> {
        let mut hw = Self::gc_power(
            &mut self.smu,
            self.banks,
            self.authority,
            self.gpu.regs,
            self.cg_flags,
        );
        self.gfxoff.flush(&mut hw).await.map_err(Error::GfxOff)
    }
    /// `amdgpu_ring_reset` for client ring `ring`, whose oldest job hung on
    /// `vmid`: reset its queue alone and prove it with a ring test. GFX stays
    /// out of GFXOFF meanwhile. The other rings go on.
    ///
    /// No job may be written to the ring until this returns. After an error the
    /// GPU needs a reset.
    pub(crate) async fn reset_client_ring(&mut self, ring: Ring, vmid: u8) -> Result<(), Error> {
        let client = self.client.clone().ok_or(Error::Busy)?;
        let queue = client.legacy_queue(ring).ok_or(Error::Invalid)?;
        let sched_version = self.mes_proof.ok_or(Error::Busy)?.sched_version;
        let mut power = Self::gc_power(
            &mut self.smu,
            self.banks,
            self.authority,
            self.gpu.regs,
            self.cg_flags,
        );
        self.gfxoff.hold(&mut power).await.map_err(Error::GfxOff)?;
        let mut hw = ring_reset::Hardware {
            ring,
            queue,
            client: &client,
            scheduler: &mut self.mes_sched,
            hung: &self.mes_hung,
            gating: self.gating.as_mut(),
            bar2: self.doorbells.region(),
            authority: self.authority,
            regs: self.gpu.regs,
            banks: self.banks,
        };
        let result = match ring {
            Ring::Compute => ring_reset::reset_compute(&mut hw, &queue, sched_version).await,
            _ => ring_reset::reset_graphics(&mut hw, &queue, vmid).await,
        };
        schedule(self.gfxoff.release().map_err(Error::GfxOff)?);
        result
    }
    /// The engine half of Linux's s0ix suspend, after the display, in its
    /// reverse IP order:
    /// - `amdgpu_device_set_cg_state(UNGATE)`, which spares GFX and SDMA;
    /// - `ih_v6_0_hw_fini`;
    /// - `gmc_v11_0_hw_fini`: MMHUB's fault interrupts and GART off;
    /// - `soc21_common_hw_fini`: the doorbell apertures closed.
    ///
    /// GFX, SDMA, MES and the PSP are left alone: GFX stays in GFXOFF, and the
    /// queues, page tables and the TMR stay as they are. The SMU gets no
    /// message (`smu_disable_dpms` returns early for a GFX 11 APU in s0ix).
    /// Every step runs even if one before it failed, as Linux logs and goes
    /// on; the first error is returned.
    ///
    /// # Safety
    /// The rings are empty and held, the GFXOFF allow is delivered, and
    /// nothing uses the GPU until [`Self::resume_s0ix`].
    pub(crate) async unsafe fn suspend_s0ix(&mut self) -> Result<(), Error> {
        if !self.queues_verified() {
            return Err(Error::Busy);
        }
        self.gate_system_clocks(false);
        // SAFETY: forwarded; the held rings wait for no vector.
        let ih = unsafe { self.ih.suspend() }
            .await
            .map_err(Error::Interrupts);
        // SAFETY: forwarded; IH, the only MMHUB client that ran, is stopped.
        let mmhub = unsafe { self.gmc.suspend_mmhub() }.map_err(Error::MemoryHubs);
        let doorbells = self.nbio(nbio::disable_doorbells);
        ih.and(mmhub).and(doorbells)
    }
    /// The engine half of Linux's s0ix resume, before the display, in its IP
    /// order. All of it is in place, without a boot of any engine:
    /// - `soc21_common_hw_init`: NBIO, the HDP remap, the doorbell aperture;
    /// - `gmc_v11_0_hw_init`: MMHUB's GART on the same tables;
    /// - `ih_v6_0_hw_init` on the same ring;
    /// - `smu_resume`: PMFW answers and has the driver table again;
    /// - `soc21_common_late_init`: the self-ring aperture;
    /// - `amdgpu_device_set_cg_state(GATE)`, again without GFX and SDMA.
    ///
    /// It also undoes a suspend that failed half way: a block that was not
    /// stopped refuses with `Busy`, which is no error here.
    ///
    /// # Safety
    /// `suspend_s0ix` ran and nothing has used the GPU since.
    pub(crate) async unsafe fn resume_s0ix(&mut self) -> Result<(), Error> {
        let bus = self.doorbells.bus_address();
        self.nbio(nbio::initialize_common)?;
        // SAFETY: forwarded.
        match unsafe { self.gmc.resume_mmhub() }.await {
            Ok(()) | Err(gmc31::Error::Busy) => {}
            Err(error) => return Err(Error::MemoryHubs(error)),
        }
        self.nbio(nbio::prepare_ih)?;
        // SAFETY: MMHUB and the NBIO's IH control are up again.
        unsafe { self.ih.resume(&self.gmc) }.map_err(Error::Interrupts)?;
        self.smu.resume().await.map_err(Error::Smu)?;
        self.nbio(|io, layout| nbio::enable_selfring(io, layout, bus))?;
        self.gate_system_clocks(true);
        Ok(())
    }
    /// Quiesce for a mode 2 reset: disable the IH rings. No client queues
    /// exist yet (no submitter), so there is nothing else to park. The
    /// coordinator is spent after [`Self::mode2_reset`]; the platform must
    /// retire it (rebuild-only recovery — there is no `rearm`, because the
    /// rings' host write pointers live in contexts with no reset API).
    pub(crate) async fn quiesce_for_reset(&mut self) -> Result<(), Error> {
        self.withdraw_clients();
        // An s0ix resume that failed may have left them stopped.
        if self.ih.state() == ih::State::Prepared {
            return Ok(());
        }
        self.ih.disable().map_err(Error::Interrupts)
    }
    /// soc21_asic_reset -> smu_v13_0_4_mode2_reset: a synchronous
    /// GfxDeviceDriverReset(MODE2) exchange. Linux's Phoenix path does not
    /// use the Navi/Raphael PCI-config/scratch3 reset wrapper.
    pub(crate) async fn mode2_reset(&mut self) -> Result<(), Error> {
        self.reset_magic = Some(reset_magic(&self.csib));
        // SAFETY: exclusive ownership; the GPU is quiesced.
        unsafe { self.smu.mode2_reset().await }.map_err(Error::Smu)
    }
}

impl PhoenixColdBoot {
    /// `amdgpu_device_check_vram_lost` after [`Self::mode2_reset`]: whether
    /// VRAM has other contents than before. Mode 2 itself keeps them.
    pub(crate) fn vram_lost(&self) -> bool {
        self.reset_magic != Some(reset_magic(&self.csib))
    }
}

/// Deliver a delayed GFXOFF allow to the platform's Phoenix scheduler.
fn schedule(allow: Option<gfxoff::Allow>) {
    if let Some(allow) = allow {
        crate::amdgpu_platform::schedule_gfx_off_phoenix(allow);
    }
}

#[path = "amdgpu_phoenix_ring_reset.rs"]
mod ring_reset;

#[cfg(feature = "kernel-test")]
#[path = "amdgpu_phoenix_boot_tests.rs"]
mod tests;
