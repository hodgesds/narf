// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Production SDMA 5.2.2 gfx queues on both Navi22 engines (`sdma_v5_2_start`,
//! `sdma_v5_2_gfx_resume_instance`, ring/IB tests, doorbells through BAR2 and
//! the NBIF SDMA doorbell ranges). Any earlier SDMA owner (the cold-boot
//! SDMA0 proof) must be idle; its ring is stopped and halted first, the way
//! `sdma_v5_2_hw_fini` quiesces before `sdma_v5_2_start` reprograms.
use crate::{
    amdgpu::AmdGpu,
    amdgpu_cp_navi22::{
        checked, delay, doorbell, flush, pm4, regs::*, update, wait_fence, Doorbells, Error, Hw,
        Io, Kind, Layout, Mmio, Queue, IB, REG_TIMEOUT_MS, RPTR, SCRATCH, WPTR,
    },
    amdgpu_fence_navi22 as fence,
    amdgpu_vram::Pool,
};
use alloc::vec::Vec;
use narf_bus::BusDeviceCap;
use narf_capabilities::{Cap, Write};

/// `rb_bufsz = order_base_2(8192 / 4)`.
const RB_SIZE: u32 = 11; // linux: n/a (NARF 8 KiB ring; Linux derives it from ring_size)
/// `amdgpu_sdma_phase_quantum = 32`: VALUE 32, UNIT 0.
const PHASE_QUANTUM: u32 = 32 << 8; // linux: 32 << SDMA0_PHASE0_QUANTUM__VALUE__SHIFT@gc
const RB_ENABLE: u32 = 1; // linux: SDMA0_GFX_RB_CNTL__RB_ENABLE_MASK@gc
                          // linux: SDMA0_GFX_RB_CNTL__RPTR_WRITEBACK_ENABLE_MASK@gc
const RPTR_WRITEBACK_ENABLE: u32 = 1 << 12;
const AUTO_CTXSW_ENABLE: u32 = 1 << 18; // linux: SDMA0_CNTL__AUTO_CTXSW_ENABLE_MASK@gc

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum State {
    Prepared,
    Stopping,
    Resetting,
    Programming(u8),
    Running,
    Testing,
    Verified,
    Failed,
}
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Proof {
    /// An earlier idle ring was stopped before reprogramming (per engine).
    pub stopped: [bool; 4],
    pub ring: [bool; 4],
    pub ib_fence: [u32; 4],
}
#[derive(Debug)]
pub(crate) struct Engine<I: Io> {
    pub hw: Hw<I>,
    pub queues: Vec<Queue>,
    pub state: State,
    pub proof: Proof,
    /// NBIO 7.2's banks, whose single SDMA doorbell range is GDC0's; `None`
    /// on NBIO 2.3, which has one range per engine on segment 2.
    pub nbio_v7_2: Option<crate::amdgpu_nbio_v7_2::Banks>,
}
fn reg(l: Layout, instance: u32, r: Reg) -> u64 {
    l.sdma(instance, r)
}
impl<I: Io> Engine<I> {
    /// See `Sdma::rearm`.
    ///
    /// # Safety
    /// The GPU was reset (mode 2, or S3's power-off) since this owner last
    /// ran, so nothing can still reach its memory, and no future of its
    /// steps is alive.
    pub(crate) unsafe fn rearm(&mut self) {
        self.queues.iter_mut().for_each(Queue::rearm);
        self.state = State::Prepared;
        self.proof = Proof::default();
    }
    pub(crate) async fn start(&mut self) -> Result<(), Error> {
        if self.state != State::Prepared {
            return Err(Error::Busy);
        }
        self.state = State::Stopping;
        let result = self.start_inner().await;
        self.state = if result.is_ok() {
            State::Running
        } else {
            State::Failed
        };
        result
    }
    async fn start_inner(&mut self) -> Result<(), Error> {
        let count = self.queues.len();
        let queues = &mut self.queues;
        let stopped = self.hw.access(|io, l| {
            let reset = checked(io.read(l.reg(GRBM_SOFT_RESET)))?;
            // linux-lit: 23=GRBM_SOFT_RESET__SOFT_RESET_SDMA0__SHIFT@gc
            if reset & (((1u32 << count) - 1) << 23) != 0 {
                return Err(Error::Busy);
            }
            let mut stopped = [false; 4];
            for i in 0..count as u32 {
                let rb = checked(io.read(reg(l, i, SDMA0_GFX_RB_CNTL)))?;
                if rb & RB_ENABLE != 0 {
                    // Only an idle predecessor ring may be taken over.
                    let rptr =
                        [SDMA0_GFX_RB_RPTR, SDMA0_GFX_RB_RPTR_HI].map(|r| io.read(reg(l, i, r)));
                    let wptr =
                        [SDMA0_GFX_RB_WPTR, SDMA0_GFX_RB_WPTR_HI].map(|r| io.read(reg(l, i, r)));
                    if rptr.contains(&u32::MAX) || rptr != wptr {
                        return Err(Error::Busy);
                    }
                    stopped[i as usize] = true;
                }
            }
            for q in queues {
                q.clear(io);
            }
            flush(io, l);
            Ok(stopped)
        })?;
        // Published before any engine is pointed at these rings.
        for q in &mut self.queues {
            q.memory.publish();
        }
        self.proof.stopped = stopped;
        self.hw.access(|io, l| {
            for i in 0..count as u32 {
                // sdma_v5_2_ctx_switch_enable(false) + sdma_v5_2_enable(false)
                update(io, reg(l, i, SDMA0_GFX_RB_CNTL), RB_ENABLE, 0)?;
                // linux-lit: 1=SDMA0_GFX_IB_CNTL__IB_ENABLE_MASK@gc
                update(io, reg(l, i, SDMA0_GFX_IB_CNTL), 1, 0)?;
                update(io, reg(l, i, SDMA0_CNTL), AUTO_CTXSW_ENABLE, 0)?;
                // linux-lit: 1=SDMA0_F32_CNTL__HALT_MASK@gc
                update(io, reg(l, i, SDMA0_F32_CNTL), 1, 1)?;
            }
            Ok(())
        })?;
        self.state = State::Resetting;
        for i in 0..self.queues.len() as u32 {
            // sdma_v5_2_soft_reset_engine
            let bit = 1 << (23 + i); // linux-lit: 23=GRBM_SOFT_RESET__SOFT_RESET_SDMA0__SHIFT@gc
            self.hw.access(|io, l| {
                update(io, l.reg(GRBM_SOFT_RESET), bit, bit)?;
                checked(io.read(l.reg(GRBM_SOFT_RESET)))?;
                Ok(())
            })?;
            delay(50).await; // linux: n/a (literal in sdma_v5_2.c:sdma_v5_2_soft_reset_engine)
            self.hw.access(|io, l| {
                update(io, l.reg(GRBM_SOFT_RESET), bit, 0)?;
                checked(io.read(l.reg(GRBM_SOFT_RESET)))?;
                Ok(())
            })?;
            delay(50).await; // linux: n/a (literal in sdma_v5_2.c:sdma_v5_2_soft_reset)
        }
        self.hw.access(|io, l| {
            for i in 0..count as u32 {
                // linux-lit: 1=SDMA0_F32_CNTL__HALT_MASK@gc
                update(io, reg(l, i, SDMA0_F32_CNTL), 1, 0)?; // enable(true)
            }
            for i in 0..count as u32 {
                // ctx_switch_enable(true) with the default phase quantum
                for r in [
                    SDMA0_PHASE0_QUANTUM,
                    SDMA0_PHASE1_QUANTUM,
                    SDMA0_PHASE2_QUANTUM,
                ] {
                    io.write(reg(l, i, r), PHASE_QUANTUM);
                }
                update(
                    io,
                    reg(l, i, SDMA0_CNTL),
                    AUTO_CTXSW_ENABLE,
                    AUTO_CTXSW_ENABLE,
                )?;
            }
            Ok(())
        })?;
        for i in 0..self.queues.len() as u32 {
            self.state = State::Programming(i as u8);
            self.resume_instance(i).await?;
            self.proof.ring[i as usize] = true;
        }
        Ok(())
    }
    /// `sdma_v5_2_gfx_resume_instance(adev, i, false)` and its ring test.
    async fn resume_instance(&mut self, i: u32) -> Result<(), Error> {
        let q = &mut self.queues[i as usize];
        let (base, rptr, wptr, index) =
            (q.address(0), q.address(RPTR), q.address(WPTR), q.doorbell);
        let nbio_v7_2 = self.nbio_v7_2;
        self.hw.access(|io, l| {
            let r = |reg_: Reg| reg(l, i, reg_);
            io.write(r(SDMA0_SEM_WAIT_FAIL_TIMER_CNTL), 0);
            // linux-lit: 0x3e=SDMA0_GFX_RB_CNTL__RB_SIZE_MASK@gc; 1=SDMA0_GFX_RB_CNTL__RB_SIZE__SHIFT@gc
            let mut rb = (checked(io.read(r(SDMA0_GFX_RB_CNTL)))? & !0x3e) | (RB_SIZE << 1);
            io.write(r(SDMA0_GFX_RB_CNTL), rb);
            for x in [
                SDMA0_GFX_RB_RPTR,
                SDMA0_GFX_RB_RPTR_HI,
                SDMA0_GFX_RB_WPTR,
                SDMA0_GFX_RB_WPTR_HI,
            ] {
                io.write(r(x), 0);
            }
            io.write(r(SDMA0_GFX_RB_WPTR_POLL_ADDR_LO), wptr as u32);
            io.write(r(SDMA0_GFX_RB_WPTR_POLL_ADDR_HI), (wptr >> 32) as u32);
            // linux-lit: 4=SDMA0_GFX_RB_WPTR_POLL_CNTL__F32_POLL_ENABLE_MASK@gc
            update(io, r(SDMA0_GFX_RB_WPTR_POLL_CNTL), 4, 4)?; // F32_POLL_ENABLE
            io.write(r(SDMA0_GFX_RB_RPTR_ADDR_HI), (rptr >> 32) as u32);
            // linux-lit: 3=~0xFFFFFFFC & 0xffffffff
            io.write(r(SDMA0_GFX_RB_RPTR_ADDR_LO), rptr as u32 & !3);
            rb |= RPTR_WRITEBACK_ENABLE;
            io.write(r(SDMA0_GFX_RB_BASE), (base >> 8) as u32);
            io.write(r(SDMA0_GFX_RB_BASE_HI), (base >> 40) as u32);
            // linux: n/a (literal in sdma_v5_2.c:sdma_v5_2_gfx_resume_instance)
            io.write(r(SDMA0_GFX_MINOR_PTR_UPDATE), 1);
            io.write(r(SDMA0_GFX_RB_WPTR), 0);
            io.write(r(SDMA0_GFX_RB_WPTR_HI), 0);
            // linux-lit: 28=SDMA0_GFX_DOORBELL__ENABLE__SHIFT@gc
            update(io, r(SDMA0_GFX_DOORBELL), 1 << 28, 1 << 28)?;
            // linux-lit: 0x0fff_fffc=SDMA0_GFX_DOORBELL_OFFSET__OFFSET_MASK@gc
            // linux-lit: 2=SDMA0_GFX_DOORBELL_OFFSET__OFFSET__SHIFT@gc
            update(io, r(SDMA0_GFX_DOORBELL_OFFSET), 0x0fff_fffc, index << 2)?;
            match nbio_v7_2 {
                None => {
                    // nbio_v2_3_sdma_doorbell_range: OFFSET[11:2], SIZE[20:16]
                    let range = l.nbio(
                        [
                            NBIO_SDMA0_DOORBELL_RANGE,
                            NBIO_SDMA1_DOORBELL_RANGE,
                            NBIO_SDMA2_DOORBELL_RANGE,
                            NBIO_SDMA3_DOORBELL_RANGE,
                        ][i as usize],
                    );
                    update(
                        io,
                        range,
                        // linux-lit: 0x001f_0ffc=BIF_SDMA0_DOORBELL_RANGE__OFFSET_MASK | BIF_SDMA0_DOORBELL_RANGE__SIZE_MASK
                        0x001f_0ffc,
                        // linux-lit: 2=BIF_SDMA0_DOORBELL_RANGE__OFFSET__SHIFT; 0xffc=BIF_SDMA0_DOORBELL_RANGE__OFFSET_MASK
                        // linux-lit: 16=BIF_SDMA0_DOORBELL_RANGE__SIZE__SHIFT
                        ((index << 2) & 0xffc) | (doorbell::SDMA_RANGE << 16),
                    )?;
                }
                // nbio_v7_2_sdma_doorbell_range: one GDC0 range, whatever the
                // instance, through the port pair. NBIO 7.2 parts have one SDMA.
                Some(banks) if i == 0 => crate::amdgpu_cp_navi22::port_update(
                    io,
                    banks,
                    crate::amdgpu_nbio_v7_2::GDC0_SDMA0_DOORBELL_RANGE,
                    |old| {
                        crate::amdgpu_nbio_v7_2::sdma_doorbell_range(
                            old,
                            Some((index, doorbell::SDMA_RANGE)),
                        )
                    },
                )?,
                Some(_) => return Err(Error::Unsupported),
            }
            io.write(r(SDMA0_GFX_MINOR_PTR_UPDATE), 0);
            // linux-lit: 0x22=SDMA0_CNTL__UTC_L1_ENABLE_MASK@gc | SDMA0_CNTL__MIDCMD_PREEMPT_ENABLE_MASK@gc
            update(io, r(SDMA0_CNTL), 0x22, 0x22)?; // UTC_L1_ENABLE | MIDCMD_PREEMPT
                                                    // linux-lit: 0xe3e=SDMA0_UTCL1_CNTL__RESP_MODE_MASK@gc | SDMA0_UTCL1_CNTL__REDO_DELAY_MASK@gc
                                                    // linux-lit: 9=SDMA0_UTCL1_CNTL__RESP_MODE__SHIFT@gc; 1=SDMA0_UTCL1_CNTL__REDO_DELAY__SHIFT@gc
            update(io, r(SDMA0_UTCL1_CNTL), 0xe3e, (3 << 9) | (9 << 1))?;
            // CACHE_READ_POLICY_L2__DEFAULT (2) << 12, WRITE (3) << 14, LLC_NOALLOC
            // linux-lit: 0xff0fff=0xFF0FFF
            let page = checked(io.read(r(SDMA0_UTCL1_PAGE)))? & 0xff0fff;
            // linux-lit: 0x2000=2 << 12; 0xc000=3 << 14; 24=SDMA0_UTCL1_PAGE__LLC_NOALLOC__SHIFT@gc
            io.write(r(SDMA0_UTCL1_PAGE), page | 0x2000 | 0xc000 | (1 << 24));
            update(io, r(SDMA0_F32_CNTL), 1, 0)?; // linux-lit: 1=SDMA0_F32_CNTL__HALT_MASK@gc
            io.write(r(SDMA0_GFX_RB_CNTL), rb | RB_ENABLE);
            // linux-lit: 1=SDMA0_GFX_IB_CNTL__IB_ENABLE_MASK@gc
            update(io, r(SDMA0_GFX_IB_CNTL), 1, 1)?;
            Ok(())
        })?;
        // sdma_v5_2_ring_test_ring: WRITE_LINEAR into writeback memory.
        let q = &mut self.queues[i as usize];
        let target = q.address(SCRATCH);
        self.hw.access(|io, l| {
            // linux: n/a (literal in sdma_v5_2.c:sdma_v5_2_ring_test_ring)
            q.write(io, SCRATCH, &[0xcafe_dead]);
            // linux: n/a (literal in sdma_v5_2.c:sdma_v5_2_ring_test_ring)
            q.emit(io, &pm4::sdma_write(target, 0xdead_beef))?;
            q.commit(io, l);
            Ok(())
        })?;
        let q = &self.queues[i as usize];
        self.hw
            .poll(q.engine, REG_TIMEOUT_MS, |io, l| {
                // linux: n/a (literal in sdma_v5_2.c:sdma_v5_2_ring_test_ring)
                Ok((q.read(io, l, SCRATCH) == 0xdead_beef).then_some(()))
            })
            .await
    }
    /// `sdma_v5_2_ring_test_ib` on both engines.
    pub(crate) async fn test_ib(&mut self) -> Result<(), Error> {
        if self.state != State::Running {
            return Err(Error::Busy);
        }
        self.state = State::Testing;
        let mut result = Ok(());
        for i in 0..self.queues.len() {
            result = self.test_ib_instance(i).await;
            if result.is_err() {
                break;
            }
        }
        self.state = if result.is_ok() {
            State::Verified
        } else {
            State::Failed
        };
        result
    }
    async fn test_ib_instance(&mut self, i: usize) -> Result<(), Error> {
        let q = &mut self.queues[i];
        let seq = q.next_seq();
        let (target, ib, fence) = (
            q.address(SCRATCH),
            q.address(IB),
            q.address(crate::amdgpu_cp_navi22::FENCE),
        );
        self.hw.access(|io, l| {
            // linux: n/a (literal in sdma_v5_2.c:sdma_v5_2_ring_test_ib)
            q.write(io, SCRATCH, &[0xcafe_dead]);
            // linux: n/a (literal in sdma_v5_2.c:sdma_v5_2_ring_test_ib)
            q.write(io, IB, &pm4::sdma_write(target, 0xdead_beef));
            // linux: n/a (NARF IB layout: 5-dword WRITE + 3 NOPs = 8 dwords)
            q.write(io, IB + 20, &[pm4::SDMA_NOP; 3]);
            // The 6-dword INDIRECT packet must end on an 8-dword boundary.
            // linux: n/a (literal in sdma_v5_2.c:sdma_v5_2_ring_emit_ib)
            let pad = (2u64.wrapping_sub(q.wptr)) & 7;
            for _ in 0..pad {
                q.emit(io, &[pm4::SDMA_NOP])?;
            }
            q.emit(io, &pm4::sdma_indirect(ib, 8))?; // linux: n/a (NARF IB size, 8 dwords)
            q.emit(io, &pm4::sdma_fence(fence, seq))?;
            q.commit(io, l);
            Ok(())
        })?;
        let q = &self.queues[i];
        wait_fence(&mut self.hw, q, seq).await?;
        self.hw.access(|io, l| match q.read(io, l, SCRATCH) {
            0xdead_beef => Ok(()), // linux: n/a (literal in sdma_v5_2.c:sdma_v5_2_ring_test_ib)
            _ => Err(Error::DataMismatch),
        })?;
        self.proof.ib_fence[i] = seq;
        Ok(())
    }
}

pub(crate) fn resolve_rdna2(gpu: &AmdGpu) -> Result<(Layout, usize), Error> {
    engines(gpu, Layout::resolve_rdna2(gpu)?)
}
/// Raphael's one SDMA 5.2.6 engine; a second is refused (NBIO 7.2 has one
/// SDMA doorbell range).
pub(crate) fn resolve_raphael(gpu: &AmdGpu) -> Result<(Layout, usize), Error> {
    let (layout, count) = engines(gpu, Layout::resolve_raphael(gpu)?)?;
    if count != 1 {
        return Err(Error::Unsupported);
    }
    Ok((layout, count))
}
/// Rembrandt's one SDMA 5.2.3 engine; a second is refused (NBIO 7.2 has one
/// SDMA doorbell range).
pub(crate) fn resolve_rembrandt(gpu: &AmdGpu) -> Result<(Layout, usize), Error> {
    let (layout, count) = engines(gpu, Layout::resolve_rembrandt(gpu)?)?;
    if count != 1 {
        return Err(Error::Unsupported);
    }
    Ok((layout, count))
}
/// The contiguous discovered SDMA engines of `layout`'s profile.
fn engines(gpu: &AmdGpu, mut layout: Layout) -> Result<(Layout, usize), Error> {
    use crate::amdgpu_discovery as ip;
    let mut mask = 0u8;
    for block in &gpu.ip_blocks {
        // Discovery instance numbers are local to a HWID. Navi22 exposes
        // SDMA0:0 and SDMA1:0, not two instances of SDMA0. Retain the latter
        // encoding too, but normalize both before checking duplicates/gaps.
        // Linux sdma_v5_2 assigns ring->me consecutively and addresses these
        // engines through the GC banks, independent of the discovery HWID.
        let engine = match block.hw_id {
            ip::HW_ID_SDMA0 => block.instance,
            ip::HW_ID_SDMA1 if block.instance == 0 => 1,
            ip::HW_ID_SDMA2 if block.instance == 0 => 2,
            ip::HW_ID_SDMA3 if block.instance == 0 => 3,
            ip::HW_ID_SDMA1 | ip::HW_ID_SDMA2 | ip::HW_ID_SDMA3 => {
                return Err(Error::Unsupported);
            }
            _ => continue,
        };
        if engine >= 4 || (block.major, block.minor, block.revision) != layout.profile.sdma_version
        {
            return Err(Error::Unsupported);
        }
        let bit = 1 << engine;
        if mask & bit != 0 {
            return Err(Error::Unsupported);
        }
        mask |= bit;
    }
    let count = mask.count_ones() as usize;
    if count == 0 || mask != (1 << count) - 1 {
        return Err(Error::Unsupported);
    }
    if count > 2 {
        layout.sdma_high = Some(
            crate::amdgpu_psp_ring::bank(
                gpu,
                ip::HW_ID_GC,
                &[layout.profile.gc_version],
                2,
                SDMA0_GFX_MINOR_PTR_UPDATE.1 + SDMA3_REG_OFFSET,
            )
            .map_err(|_| Error::Unsupported)?,
        );
        crate::amdgpu_psp_ring::bank(
            gpu,
            ip::HW_ID_NBIF,
            &[
                (2, 3, 0),
                (2, 3, 1),
                (2, 3, 2),
                (3, 3, 0),
                (3, 3, 1),
                (3, 3, 2),
                (3, 3, 3),
            ],
            2,
            NBIO_SDMA3_DOORBELL_RANGE,
        )
        .map_err(|_| Error::Unsupported)?;
    }
    Ok((layout, count))
}

/// Owner of the SDMA0 and SDMA1 gfx kernel queues.
#[derive(Debug)]
pub struct Sdma {
    engine: Engine<Mmio>,
}
impl Sdma {
    /// Return to Prepared on the same reservations (hw_init after a reset).
    ///
    /// # Safety
    /// The GPU was reset (mode 2, or S3's power-off) since this owner last
    /// ran, so nothing can still reach its memory, and no future of its
    /// steps is alive.
    pub(crate) unsafe fn rearm(&mut self) {
        // SAFETY: forwarded.
        unsafe { self.engine.rearm() }
    }
    /// Reserve both rings without device I/O.
    ///
    /// # Safety
    /// Caller exclusively owns both SDMA engines, GRBM soft reset, HDP, the
    /// NBIF SDMA doorbell ranges, BAR2 doorbells and the permanent VRAM pool.
    /// Any earlier SDMA owner must stay alive (its memory remains published).
    pub unsafe fn new(
        gpu: &AmdGpu,
        authority: Cap<BusDeviceCap, Write>,
        pool: &Pool,
        doorbells: Doorbells,
    ) -> Result<Self, Error> {
        Self::with_layout(gpu, authority, pool, doorbells, Layout::resolve(gpu)?, 2)
    }
    /// Reserve every discovered SDMA 5.2 engine (one to four).
    ///
    /// # Safety
    /// Same physical GPU, all SDMA engines/reset/doorbells and permanent pool
    /// ownership as `new`; no VF, concurrent queue owner or outstanding work.
    pub unsafe fn new_rdna2(
        gpu: &AmdGpu,
        authority: Cap<BusDeviceCap, Write>,
        pool: &Pool,
        doorbells: Doorbells,
    ) -> Result<Self, Error> {
        let (layout, count) = resolve_rdna2(gpu)?;
        Self::with_layout(gpu, authority, pool, doorbells, layout, count)
    }
    /// Reserve Raphael's single SDMA 5.2.6 queue, whose doorbell range is
    /// NBIO 7.2's GDC0 one.
    ///
    /// # Safety
    /// As `new_rdna2`, for Raphael.
    pub unsafe fn new_raphael(
        gpu: &AmdGpu,
        authority: Cap<BusDeviceCap, Write>,
        pool: &Pool,
        doorbells: Doorbells,
    ) -> Result<Self, Error> {
        let (layout, count) = resolve_raphael(gpu)?;
        Self::with_layout(gpu, authority, pool, doorbells, layout, count)
    }
    /// Reserve Rembrandt's single SDMA 5.2.3 queue, whose doorbell range is
    /// NBIO 7.2's GDC0 one.
    ///
    /// # Safety
    /// As `new_rdna2`, for Rembrandt.
    pub unsafe fn new_rembrandt(
        gpu: &AmdGpu,
        authority: Cap<BusDeviceCap, Write>,
        pool: &Pool,
        doorbells: Doorbells,
    ) -> Result<Self, Error> {
        let (layout, count) = resolve_rembrandt(gpu)?;
        Self::with_layout(gpu, authority, pool, doorbells, layout, count)
    }
    fn with_layout(
        gpu: &AmdGpu,
        authority: Cap<BusDeviceCap, Write>,
        pool: &Pool,
        doorbells: Doorbells,
        layout: Layout,
        count: usize,
    ) -> Result<Self, Error> {
        let mut queues = Vec::new();
        queues
            .try_reserve_exact(count)
            .map_err(|_| Error::Allocation)?;
        for i in 0..count {
            let index = [
                doorbell::SDMA0,
                doorbell::SDMA1,
                doorbell::SDMA2,
                doorbell::SDMA3,
            ][i];
            let engine = [
                fence::Engine::Sdma0,
                fence::Engine::Sdma1,
                fence::Engine::Sdma2,
                fence::Engine::Sdma3,
            ][i];
            queues.push(Queue::new(pool, Kind::Sdma, index, engine)?);
        }
        Ok(Self {
            engine: Engine {
                hw: Hw {
                    layout,
                    io: Mmio::new(gpu, doorbells),
                    authority,
                },
                queues,
                state: State::Prepared,
                proof: Proof::default(),
                nbio_v7_2: if layout.profile == &crate::amdgpu_rdna2::RAPHAEL
                    || layout.profile == &crate::amdgpu_rdna2::REMBRANDT
                {
                    Some(crate::amdgpu_nbio_v7_2::Banks::resolve(gpu).ok_or(Error::Unsupported)?)
                } else {
                    None
                },
            },
        })
    }
    pub fn instance_count(&self) -> u8 {
        self.engine.queues.len() as u8
    }
    /// # Safety
    /// Firmware is loaded, VMID0 is ready, gating is disabled, doorbell
    /// apertures are enabled and no SDMA work is outstanding.
    pub async unsafe fn start(&mut self) -> Result<(), Error> {
        self.engine.start().await
    }
    pub async fn test_ib(&mut self) -> Result<(), Error> {
        self.engine.test_ib().await
    }
    pub fn state(&self) -> State {
        self.engine.state
    }
    pub(crate) fn fence_map(&self, instance: usize) -> Option<narf_bus::MmioRegion> {
        self.engine.queues.get(instance).map(Queue::map)
    }
    /// Client IBs on SDMA `instance` (0 or 1); see `Gfx::submit`.
    pub fn submit(
        &mut self,
        instance: u8,
        state: &mut crate::amdgpu_navi22_submit::RingState,
        vm: crate::amdgpu_navi22_submit::VmRef,
        context: u64,
        ibs: &[crate::amdgpu_navi22_submit::Ib],
        user_fence: Option<(u64, u32)>,
    ) -> Result<u32, Error> {
        if self.engine.state != State::Verified || usize::from(instance) >= self.engine.queues.len()
        {
            return Err(Error::Busy);
        }
        let e = &mut self.engine;
        crate::amdgpu_navi22_submit::submit(
            &mut e.hw,
            &mut e.queues[usize::from(instance)],
            state,
            crate::amdgpu_navi22_submit::SubmitArgs {
                ring: crate::amdgpu_navi22_submit::Ring::Sdma(instance),
                vm,
                context,
                ibs,
                user_fence,
            },
        )
    }
    /// See `Gfx::fences`.
    pub(crate) fn submit_kernel(
        &mut self,
        ops: &[crate::amdgpu_navi22_submit::KernelOp],
    ) -> Result<u32, Error> {
        if self.engine.state != State::Verified {
            return Err(Error::Busy);
        }
        let e = &mut self.engine;
        let queue = e.queues.first_mut().ok_or(Error::Invalid)?;
        crate::amdgpu_navi22_submit::submit_kernel(&mut e.hw, queue, ops)
    }

    pub fn fences(&mut self, instance: u8) -> Result<(u32, u32), Error> {
        let e = &mut self.engine;
        let q = e.queues.get(usize::from(instance)).ok_or(Error::Invalid)?;
        Ok((
            crate::amdgpu_navi22_submit::completed(&mut e.hw, q)?,
            crate::amdgpu_navi22_submit::throttle_seq(q),
        ))
    }
    pub fn proof(&self) -> Proof {
        self.engine.proof
    }
    /// Fence progress of both engines (hang detection only).
    pub(crate) fn progress(&mut self) -> Result<Vec<crate::amdgpu_navi22_tdr::Progress>, Error> {
        if self.engine.state != State::Verified {
            return Err(Error::Busy);
        }
        let e = &mut self.engine;
        let mut samples = Vec::new();
        samples
            .try_reserve_exact(e.queues.len())
            .map_err(|_| Error::Allocation)?;
        for q in &e.queues {
            samples.push(crate::amdgpu_cp_navi22::progress(&mut e.hw, q)?);
        }
        Ok(samples)
    }
}

#[cfg(feature = "kernel-test")]
#[path = "amdgpu_sdma_navi22_queues_tests.rs"]
mod tests;
