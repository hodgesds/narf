// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Retained Navi31 SDMA 6.0.0 kernel rings (queue 0 of each discovered
//! instance) rung through the retained BAR2 doorbell page: the executable
//! half of [`crate::amdgpu_sdma_navi31`]'s fixture-pinned ring sequences.
//!
//! Order follows Linux: `soc21_common_hw_init`'s doorbell aperture and
//! `soc21_common_late_init`'s self-ring aperture, `sdma_v6_0_start`
//! (unhalt, context-empty interrupts), then per instance
//! `sdma_v6_0_gfx_resume_instance` (the builder's sequence, with the F32
//! write done as Linux's read-modify-write so live control bits survive)
//! and its ring test; `test_ib` is `sdma_v6_0_ring_test_ib`. The NBIO
//! SDMA doorbell range is claimed before queue 0's doorbell is enabled
//! rather than inside the resume sequence as Linux does; no doorbell is
//! rung in between, so the claim still precedes every ring.
//!
//! Doorbell indices are `soc21_init_doorbell_index`'s NAVI10 assignment
//! (the same table the IH owner records): SDMA engine 0 is assignment
//! 0x100, engine 1 is 0x10a, each shifted to dword space (`<< 1`), and
//! the range size is `sdma_doorbell_range` (20) times the instance
//! count, claimed once for instance 0 as `sdma_v6_0_gfx_resume_instance`
//! does.
//!
//! The range register is the one constant that is not grounded for
//! every SOC21 NBIO: only NBIO 7.7.0's `GDC0_BIF_CSDMA_DOORBELL_RANGE`
//! (through the RSMU port pair, the Phoenix owner's grounded row) is in
//! tree. NBIO 4.3/6.3/7.10/7.11 range registers are not, so those
//! versions fail closed `Unsupported` at construction — never a guessed
//! register. The aperture/self-ring offsets are segment-2 constants
//! shared by NBIO 2.3/7.2/7.7 and are only reached on the 7.7.0 row.
//! Silicon-untested: no 7000-series card; fixture-validated only.
use crate::{
    amdgpu::AmdGpu,
    amdgpu_cp_navi22::{doorbell, pm4, Doorbells},
    amdgpu_discovery as ip,
    amdgpu_psp_ring::bank,
    amdgpu_rdna3::Rdna3Chip,
    amdgpu_sdma::{SDMA6_F32_CNTL_REL, SDMA_F32_HALT, SDMA_F32_TH1_RESET},
    amdgpu_sdma_navi31::{
        build_navi31_sdma6_ring_init, Navi31RingInit, Navi3Die, Sdma60,
        SDMA60_DOORBELL_RANGE_PER_INSTANCE,
    },
    amdgpu_vram::{Pool, Reservation},
};
use alloc::vec::Vec;
use core::sync::atomic::{fence as barrier, Ordering};
use narf_bus::{BusDeviceCap, MmioRegion};
use narf_capabilities::{Cap, CapError, CapOp, Write};

/// Queue storage: ring page pair, writeback page, IB page.
const RING_BYTES: u64 = 8192; // linux: n/a (NARF queue layout)
const RING_DW: u64 = RING_BYTES / 4;
const WB: u64 = 8192; // linux: n/a (NARF queue layout)
const RPTR: u64 = WB;
const WPTR: u64 = WB + 8;
const FENCE: u64 = WB + 16;
const SCRATCH: u64 = WB + 24;
const IB: u64 = 12288; // linux: n/a (NARF queue layout)
const QUEUE_BYTES: u64 = 16384; // linux: n/a (NARF queue layout)
/// `max(adev->usec_timeout / 100000, 1)` at the 100 ms default timeout.
const WATCHDOG_HANG_100MS: u32 = 1;
/// Ring-test poll bound (`adev->usec_timeout`, 100 ms).
const REG_TIMEOUT_MS: u64 = 100; // linux: AMDGPU_MAX_USEC_TIMEOUT / 1000
/// IB-test fence bound (`AMDGPU_IB_TEST_TIMEOUT`, 1 s).
// linux: n/a (AMDGPU_IB_TEST_TIMEOUT msecs_to_jiffies(1000), amdgpu_ib.c)
const FENCE_TIMEOUT_MS: u64 = 1000;

// NBIO segment 2 (nbio_7_7_0_offset.h; the same dwords as nbio_2_3 and
// nbio_7_2_0, checked in `amdgpu_nbio_v7_2`).
// linux-ctx: hdr=nbio seg=2
const DOORBELL_APER_EN: u32 = 0x00c0; // linux: regRCC_DEV0_EPF0_RCC_DOORBELL_APER_EN
const SELFRING_BASE_HIGH: u32 = 0x00f3; // linux: regBIF_BX_PF_DOORBELL_SELFRING_GPA_APER_BASE_HIGH
const SELFRING_BASE_LOW: u32 = 0x00f4; // linux: regBIF_BX_PF_DOORBELL_SELFRING_GPA_APER_BASE_LOW
const SELFRING_CNTL: u32 = 0x00f5; // linux: regBIF_BX_PF_DOORBELL_SELFRING_GPA_APER_CNTL
const REMAP_HDP_FLUSH: u32 = 0x012d; // linux: regBIF_BX0_REMAP_HDP_MEM_FLUSH_CNTL
const NBIO_MEMSIZE: u32 = 0x00c3; // linux: regRCC_DEV0_EPF0_RCC_CONFIG_MEMSIZE
/// `regGDC0_BIF_CSDMA_DOORBELL_RANGE` as a dword offset from NBIF
/// BASE_IDX 3's base, NBIO 7.7.0 only (the Phoenix owner's row: Linux
/// addresses it as `SOC15_REG_OFFSET(NBIO, 0, ...)` through the port
/// pair). Other SOC21 NBIO versions are refused, not extrapolated.
const CSDMA_DOORBELL_RANGE_FROM_SEG3: u32 = 0x4f_0afb;
/// The only NBIO version whose SDMA doorbell range register is grounded.
const GROUNDED_NBIO: (u8, u8, u8) = (7, 7, 0);
/// `regSDMA0_CNTL` (GC BASE_IDX 0) and its fields (`gc_11_0_0_offset.h`,
/// `sdma_v6_0.c`): TRAP_ENABLE bit 0, CTXEMPTY_INT_ENABLE bit 28.
const SDMA0_CNTL: u32 = 0x1c;
const SDMA_TRAP_ENABLE: u32 = 1; // linux: SDMA0_CNTL__TRAP_ENABLE_MASK
const SDMA_CTXEMPTY_INT_ENABLE: u32 = 1 << 28; // linux: SDMA0_CNTL__CTXEMPTY_INT_ENABLE_MASK

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    Unsupported,
    Invalid,
    Busy,
    Allocation,
    Revoked,
    DeviceGone,
    Timeout,
    DataMismatch,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum State {
    Prepared,
    Running,
    Verified,
    Failed,
}
/// What `start` + `test_ib` proved, per instance.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Proof {
    pub instances: u8,
    pub ring: [bool; 2],
    pub ib_fence: [u32; 2],
}

#[derive(Clone, Copy, Debug)]
struct Layout {
    gc: [u64; 2],
    /// NBIO segment 2 byte base.
    nbio: u64,
    /// RSMU port pair byte base (NBIF BASE_IDX 1).
    port: u64,
    /// `SOC15_REG_OFFSET(NBIO, 0, regGDC0_BIF_CSDMA_DOORBELL_RANGE)`, dwords.
    sdma_range: u32,
    instances: usize,
}
impl Layout {
    fn resolve(gpu: &AmdGpu) -> Result<Self, Error> {
        if Rdna3Chip::of(gpu) != Some(Rdna3Chip::Navi31) || gpu.regs.len < 0x7f004 {
            return Err(Error::Unsupported);
        }
        // Discovered SDMA instances, validated against the die's 6.0.0
        // revision by the sequence owner; count is never asserted.
        let mut versions = Vec::new();
        for (hw_id, instance) in [(ip::HW_ID_SDMA0, 0), (ip::HW_ID_SDMA1, 1)] {
            let mut blocks = gpu
                .ip_blocks
                .iter()
                .filter(|b| b.hw_id == hw_id && b.instance == 0);
            if let Some(block) = blocks.next() {
                if blocks.next().is_some() {
                    return Err(Error::Unsupported);
                }
                if versions.len() != instance {
                    return Err(Error::Unsupported);
                }
                versions.push((block.major, block.minor, block.revision));
            }
        }
        let owner =
            Sdma60::from_discovery(Navi3Die::Navi31, &versions).map_err(|_| Error::Unsupported)?;
        let instances = owner.instances();
        let reg = |id, versions: &[(u8, u8, u8)], index, last| {
            bank(gpu, id, versions, index, last).map_err(|_| Error::Unsupported)
        };
        // GC BASE_IDX 0 through instance 1's queue-0 doorbell offset
        // (0x600 instance stride + 0xab), BASE_IDX 1 through instance
        // 1's F32_CNTL (0x589a + 0x20).
        let gc = [
            reg(ip::HW_ID_GC, &[(11, 0, 0)], 0, 0x600 + 0xab)?,
            reg(ip::HW_ID_GC, &[(11, 0, 0)], 1, 0x589a + 0x20)?,
        ];
        // NBIO: only the grounded 7.7.0 row executes (module docs).
        let nbif = ip::find_ip(&gpu.ip_blocks, ip::HW_ID_NBIF, 0).ok_or(Error::Unsupported)?;
        if (nbif.major, nbif.minor, nbif.revision) != GROUNDED_NBIO || nbif.num_bases < 6 {
            return Err(Error::Unsupported);
        }
        let nbio = reg(ip::HW_ID_NBIF, &[GROUNDED_NBIO], 2, REMAP_HDP_FLUSH)?;
        let port = reg(ip::HW_ID_NBIF, &[GROUNDED_NBIO], 1, 1)?;
        let sdma_range = nbif.base_addrs[3]
            .checked_add(CSDMA_DOORBELL_RANGE_FROM_SEG3)
            .ok_or(Error::Invalid)?;
        Ok(Self {
            gc,
            nbio,
            port,
            sdma_range,
            instances,
        })
    }
    fn nbio(&self, reg: u32) -> u64 {
        self.nbio + u64::from(reg) * 4
    }
}

trait Io {
    fn read(&mut self, address: u64) -> u32;
    fn write(&mut self, address: u64, value: u32);
    fn read_memory(&mut self, map: MmioRegion, offset: u64) -> u32;
    fn write_memory(&mut self, map: MmioRegion, offset: u64, value: u32);
    /// 64-bit store to BAR2 dword `index` (`WDOORBELL64`).
    fn doorbell(&mut self, index: u32, value: u64);
    #[cfg(feature = "kernel-test")]
    fn wait_poll_limit(&self) -> Option<u32> {
        None
    }
}
#[derive(Debug)]
struct Mmio {
    regs: MmioRegion,
    doorbells: MmioRegion,
}
impl Io for Mmio {
    fn read(&mut self, address: u64) -> u32 {
        // SAFETY: Layout bounds every GC/NBIO bank inside BAR5 and the
        // exclusive owner only calls this inside live PCI authority.
        unsafe { self.regs.read32(address) }
    }
    fn write(&mut self, address: u64, value: u32) {
        // SAFETY: same bounded exclusive register mapping and authority.
        unsafe { self.regs.write32(address, value) };
    }
    fn read_memory(&mut self, map: MmioRegion, offset: u64) -> u32 {
        // SAFETY: offsets are bounded by the owner's permanent reservation.
        unsafe { map.read32(offset) }
    }
    fn write_memory(&mut self, map: MmioRegion, offset: u64, value: u32) {
        // SAFETY: same retained reservation and dword-aligned bounded offset.
        unsafe { map.write32(offset, value) };
    }
    fn doorbell(&mut self, index: u32, value: u64) {
        let offset = u64::from(index) * 4;
        if offset + 8 <= self.doorbells.len {
            barrier(Ordering::SeqCst);
            // SAFETY: bounded inside the permanent UC doorbell page.
            unsafe { narf_arch::mmio::write64(self.doorbells.virt + offset, value) };
            barrier(Ordering::SeqCst);
        }
    }
}
struct Op<F>(F);
impl<F: FnOnce() -> T, T> CapOp<BusDeviceCap, Write> for Op<F> {
    type Output = T;
    fn execute(self, _: &Cap<BusDeviceCap, Write>) -> Result<T, CapError> {
        Ok((self.0)())
    }
}
fn checked(value: u32) -> Result<u32, Error> {
    if value == u32::MAX {
        Err(Error::DeviceGone)
    } else {
        Ok(value)
    }
}
fn update<I: Io>(io: &mut I, address: u64, mask: u32, value: u32) -> Result<(), Error> {
    let old = checked(io.read(address))?;
    io.write(address, (old & !mask) | (value & mask));
    Ok(())
}
/// HDP flush before an engine fetches CPU-written ring memory, and
/// before the CPU samples engine writes (`amdgpu_hdp_generic_flush`:
/// the MMIO-hole write plus the MEMSIZE drain read, as the IH owner).
fn flush<I: Io>(io: &mut I, l: Layout) {
    barrier(Ordering::SeqCst);
    // linux: n/a (MMIO_REG_HOLE_OFFSET = 0x80000 - PAGE_SIZE, nbio_v2_3.c)
    io.write(0x7f000, 0);
    io.read(l.nbio(NBIO_MEMSIZE));
    barrier(Ordering::SeqCst);
}

#[derive(Debug)]
struct Queue {
    memory: Reservation,
    doorbell: u32,
    /// Monotonic dword write pointer (`ring->wptr`).
    wptr: u64,
    seq: u32,
}
impl Queue {
    fn new(pool: &Pool, doorbell: u32) -> Result<Self, Error> {
        Ok(Self {
            memory: pool.reserve(QUEUE_BYTES).map_err(|_| Error::Allocation)?,
            doorbell,
            wptr: 0,
            seq: 0,
        })
    }
    fn address(&self, offset: u64) -> u64 {
        self.memory.address() + offset
    }
    fn map(&self) -> MmioRegion {
        self.memory.mapping()
    }
    fn clear<I: Io>(&mut self, io: &mut I) {
        let map = self.map();
        for offset in (0..QUEUE_BYTES).step_by(4) {
            io.write_memory(map, offset, 0);
        }
        // linux: n/a (literal in sdma_v6_0.c:sdma_v6_0_ring_test_ring)
        io.write_memory(map, SCRATCH, 0xcafe_dead);
        self.wptr = 0;
    }
    fn write<I: Io>(&self, io: &mut I, offset: u64, words: &[u32]) {
        let map = self.map();
        for (i, &word) in words.iter().enumerate() {
            io.write_memory(map, offset + i as u64 * 4, word);
        }
    }
    fn emit<I: Io>(&mut self, io: &mut I, words: &[u32]) -> Result<(), Error> {
        if words.len() as u64 + 16 > RING_DW {
            return Err(Error::Invalid);
        }
        let map = self.map();
        for &word in words {
            io.write_memory(map, (self.wptr % RING_DW) * 4, word);
            self.wptr += 1;
        }
        Ok(())
    }
    /// Pad to the SDMA 16-dword alignment, publish the shadow wptr,
    /// flush HDP and ring the BAR2 doorbell (`sdma_v6_0_ring_set_wptr`:
    /// the doorbell value is the byte wptr).
    fn commit<I: Io>(&mut self, io: &mut I, l: Layout) {
        let pad = (16 - (self.wptr & 15)) & 15;
        let map = self.map();
        for _ in 0..pad {
            io.write_memory(map, (self.wptr % RING_DW) * 4, pm4::SDMA_NOP);
            self.wptr += 1;
        }
        let wptr = self.wptr << 2;
        self.write(io, WPTR, &[wptr as u32, (wptr >> 32) as u32]);
        flush(io, l);
        io.doorbell(self.doorbell, wptr);
    }
    fn read<I: Io>(&self, io: &mut I, l: Layout, offset: u64) -> u32 {
        flush(io, l);
        io.read_memory(self.map(), offset)
    }
    fn next_seq(&mut self) -> u32 {
        self.seq = self.seq.wrapping_add(1).max(1);
        self.seq
    }
}

#[derive(Debug)]
struct Engine<I: Io> {
    io: I,
    authority: Cap<BusDeviceCap, Write>,
    layout: Layout,
    doorbell_bus: u64,
    queues: Vec<Queue>,
    state: State,
    proof: Proof,
}
fn access<I: Io, T>(
    io: &mut I,
    authority: Cap<BusDeviceCap, Write>,
    layout: Layout,
    f: impl FnOnce(&mut I, Layout) -> Result<T, Error>,
) -> Result<T, Error> {
    authority
        .invoke(Op(|| f(io, layout)))
        .map_err(|_| Error::Revoked)?
}
async fn poll<I: Io, T>(
    io: &mut I,
    authority: Cap<BusDeviceCap, Write>,
    layout: Layout,
    timeout_ms: u64,
    mut f: impl FnMut(&mut I, Layout) -> Result<Option<T>, Error>,
) -> Result<T, Error> {
    let deadline = narf_time::Deadline::after_ms(timeout_ms);
    #[cfg(feature = "kernel-test")]
    let mut polls = io.wait_poll_limit();
    loop {
        if let Some(value) = access(io, authority, layout, |io, l| f(io, l))? {
            return Ok(value);
        }
        #[cfg(feature = "kernel-test")]
        if let Some(left) = &mut polls {
            if *left == 0 {
                return Err(Error::Timeout);
            }
            *left -= 1;
        }
        if deadline.expired() {
            return Err(Error::Timeout);
        }
        narf_scheduler::yield_now().await;
    }
}
impl<I: Io> Engine<I> {
    async fn start(&mut self) -> Result<(), Error> {
        if self.state != State::Prepared {
            return Err(Error::Busy);
        }
        let result = self.start_inner().await;
        self.state = if result.is_ok() {
            State::Running
        } else {
            State::Failed
        };
        result
    }
    async fn start_inner(&mut self) -> Result<(), Error> {
        let bus = self.doorbell_bus;
        let instances = self.layout.instances;
        // Published before any engine is pointed at these rings.
        access(&mut self.io, self.authority, self.layout, |io, l| {
            for q in &mut self.queues {
                q.clear(io);
            }
            flush(io, l);
            Ok(())
        })?;
        for q in &mut self.queues {
            q.memory.publish();
        }
        access(&mut self.io, self.authority, self.layout, |io, l| {
            // The HDP remap must already point at the MMIO hole (the IH
            // stage verified it); without it the flush below is a write
            // to an unrelated register.
            if checked(io.read(l.nbio(REMAP_HDP_FLUSH)))? != 0x7f000 {
                return Err(Error::Invalid);
            }
            // soc21_common_hw_init / _late_init: doorbell aperture, then
            // the self-ring aperture at the BAR2 bus address.
            // linux-lit: 1=RCC_DEV0_EPF0_RCC_DOORBELL_APER_EN__BIF_DOORBELL_APER_EN_MASK
            update(io, l.nbio(DOORBELL_APER_EN), 1, 1)?;
            io.write(l.nbio(SELFRING_BASE_LOW), bus as u32);
            io.write(l.nbio(SELFRING_BASE_HIGH), (bus >> 32) as u32);
            // linux-lit: 0b11=BIF_BX_PF_DOORBELL_SELFRING_GPA_APER_CNTL__DOORBELL_SELFRING_GPA_APER_EN_MASK | BIF_BX_PF_DOORBELL_SELFRING_GPA_APER_CNTL__DOORBELL_SELFRING_GPA_APER_MODE_MASK
            io.write(l.nbio(SELFRING_CNTL), 0b11);
            // nbio sdma_doorbell_range, claimed once for instance 0 with
            // size 20 * num_instances (module docs for the ordering).
            claim_sdma_range(io, l, instances)?;
            // sdma_v6_0_start: unhalt each F32, then context-empty
            // interrupts, before any ring is programmed.
            for i in 0..instances as u32 {
                update(io, f32_cntl(l, i), SDMA_F32_HALT, 0)?;
                update(
                    io,
                    l.gc[0] + u64::from(SDMA0_CNTL + i * 0x600) * 4,
                    SDMA_CTXEMPTY_INT_ENABLE,
                    SDMA_CTXEMPTY_INT_ENABLE,
                )?;
            }
            Ok(())
        })?;
        for i in 0..instances {
            self.resume_instance(i).await?;
            self.proof.ring[i] = true;
        }
        self.proof.instances = instances as u8;
        Ok(())
    }
    /// `sdma_v6_0_gfx_resume_instance(adev, i, false)` and its ring test.
    async fn resume_instance(&mut self, i: usize) -> Result<(), Error> {
        let q = &self.queues[i];
        let layout = self.layout;
        let seq = build_navi31_sdma6_ring_init(Navi31RingInit {
            gc_base: u32::try_from(layout.gc[0]).map_err(|_| Error::Invalid)?,
            gc_base_idx1: u32::try_from(layout.gc[1]).map_err(|_| Error::Invalid)?,
            instance: i as u32,
            queue: 0,
            ring_phys: q.address(0),
            ring_size_dw: RING_DW as u32,
            doorbell_index: q.doorbell,
            use_doorbell: true,
            rptr_writeback_phys: q.address(RPTR),
            wptr_poll_phys: q.address(WPTR),
            watchdog_hang_100ms: WATCHDOG_HANG_100MS,
            restore_wptr_bytes: None,
        })
        .map_err(|_| Error::Invalid)?;
        let f32 = f32_cntl(layout, i as u32);
        access(&mut self.io, self.authority, self.layout, |io, _l| {
            for w in &seq.writes {
                if u64::from(w.addr) == f32 {
                    // Linux read-modify-writes F32_CNTL; the builder's
                    // absolute cold-start value would erase live bits
                    // PSP firmware left there.
                    update(io, f32, SDMA_F32_HALT | SDMA_F32_TH1_RESET, 0)?;
                } else {
                    io.write(u64::from(w.addr), w.value);
                }
                checked(io.read(u64::from(w.addr)))?;
            }
            Ok(())
        })?;
        // sdma_v6_0_ring_test_ring: WRITE_LINEAR into writeback memory,
        // rung through BAR2.
        let q = &mut self.queues[i];
        let target = q.address(SCRATCH);
        access(&mut self.io, self.authority, self.layout, |io, l| {
            q.write(io, SCRATCH, &[0xcafe_dead]);
            q.emit(io, &pm4::sdma_write(target, 0xdead_beef))?;
            q.commit(io, l);
            Ok(())
        })?;
        let q = &self.queues[i];
        poll(
            &mut self.io,
            self.authority,
            self.layout,
            REG_TIMEOUT_MS,
            |io, l| Ok((q.read(io, l, SCRATCH) == 0xdead_beef).then_some(())),
        )
        .await
    }
    /// `sdma_v6_0_ring_test_ib` on every instance.
    async fn test_ib(&mut self) -> Result<(), Error> {
        if self.state != State::Running {
            return Err(Error::Busy);
        }
        let result = self.test_ib_inner().await;
        self.state = if result.is_ok() {
            State::Verified
        } else {
            State::Failed
        };
        result
    }
    async fn test_ib_inner(&mut self) -> Result<(), Error> {
        for i in 0..self.queues.len() {
            // Trap delivery for the fence packet's SDMA_OP_TRAP, as the
            // Phoenix owner enables before its fence submission.
            let cntl = self.layout.gc[0] + u64::from(SDMA0_CNTL + i as u32 * 0x600) * 4;
            access(&mut self.io, self.authority, self.layout, |io, _l| {
                update(io, cntl, SDMA_TRAP_ENABLE, SDMA_TRAP_ENABLE)
            })?;
            let q = &mut self.queues[i];
            let seq = q.next_seq();
            let (target, ib, fence) = (q.address(SCRATCH), q.address(IB), q.address(FENCE));
            access(&mut self.io, self.authority, self.layout, |io, l| {
                q.write(io, SCRATCH, &[0xcafe_dead]);
                q.write(io, IB, &pm4::sdma_write(target, 0xdead_beef));
                // linux: n/a (NARF IB layout: 5-dword WRITE + 3 NOPs = 8 dwords)
                q.write(io, IB + 20, &[pm4::SDMA_NOP; 3]);
                // The 6-dword INDIRECT packet must end on an 8-dword boundary.
                let pad = (2u64.wrapping_sub(q.wptr)) & 7;
                for _ in 0..pad {
                    q.emit(io, &[pm4::SDMA_NOP])?;
                }
                q.emit(io, &pm4::sdma_indirect(ib, 8))?;
                q.emit(io, &pm4::sdma_fence(fence, seq))?;
                q.commit(io, l);
                Ok(())
            })?;
            let q = &self.queues[i];
            poll(
                &mut self.io,
                self.authority,
                self.layout,
                FENCE_TIMEOUT_MS,
                |io, l| {
                    let value = q.read(io, l, FENCE);
                    Ok((value.wrapping_sub(seq) as i32 >= 0 && value != 0).then_some(()))
                },
            )
            .await?;
            let q = &self.queues[i];
            access(&mut self.io, self.authority, self.layout, |io, l| {
                match q.read(io, l, SCRATCH) {
                    0xdead_beef => Ok(()),
                    _ => Err(Error::DataMismatch),
                }
            })?;
            self.proof.ib_fence[i] = seq;
        }
        Ok(())
    }
}
fn f32_cntl(l: Layout, instance: u32) -> u64 {
    l.gc[1] + u64::from(SDMA6_F32_CNTL_REL) + u64::from(instance * 0x20) * 4
}
/// `nbio_v7_7_sdma_doorbell_range` through the RSMU port pair
/// (`RREG32_PCIE_PORT`/`WREG32_PCIE_PORT`): selector saved and restored
/// even on failure, OFFSET/SIZE fields as `GDC0_BIF_CSDMA_DOORBELL_RANGE`
/// shares them with the 7.2 GDC0 ranges (OFFSET shift 2, SIZE shift 16).
fn claim_sdma_range<I: Io>(io: &mut I, l: Layout, instances: usize) -> Result<(), Error> {
    let address = l.sdma_range.checked_mul(4).ok_or(Error::Invalid)?;
    let (index, data) = (l.port, l.port + 4);
    crate::amdgpu_smn::with_latch(|| {
        let previous = checked(io.read(index))?;
        let result = (|| {
            io.write(index, address);
            checked(io.read(index))?;
            let old = checked(io.read(data))?;
            // linux-lit: 0x00ff0ffc=GDC0_BIF_CSDMA_DOORBELL_RANGE__OFFSET_MASK | GDC0_BIF_CSDMA_DOORBELL_RANGE__SIZE_MASK
            let wanted = (old & !0x00ff_0ffc)
                | (doorbell::SDMA0 << 2)
                | (SDMA60_DOORBELL_RANGE_PER_INSTANCE * instances as u32) << 16;
            io.write(index, address);
            checked(io.read(index))?;
            io.write(data, wanted);
            if checked(io.read(data))? & 0x00ff_0ffc != wanted & 0x00ff_0ffc {
                return Err(Error::DataMismatch);
            }
            Ok(())
        })();
        io.write(index, previous);
        let restored = checked(io.read(index)).map(|v| v == previous);
        result?;
        match restored {
            Ok(true) => Ok(()),
            Ok(false) => Err(Error::DataMismatch),
            Err(e) => Err(e),
        }
    })
}

/// Owner of the Navi31 SDMA kernel rings and the retained BAR2 doorbell
/// page they ring through.
#[derive(Debug)]
pub struct Sdma {
    engine: Engine<Mmio>,
}
impl Sdma {
    /// Reserve every discovered instance's queue-0 ring without device
    /// I/O. Fails closed `Unsupported` on any NBIO whose SDMA doorbell
    /// range register is not grounded (module docs).
    ///
    /// # Safety
    /// Caller exclusively owns this Navi31 GPU's SDMA engines, NBIF
    /// doorbell apertures/range, BAR2 doorbells and the permanent VRAM
    /// pool; SDMA firmware is PSP-loaded before `start`, VMID0 is ready,
    /// and no SDMA work is outstanding.
    pub unsafe fn new(
        gpu: &AmdGpu,
        authority: Cap<BusDeviceCap, Write>,
        pool: &Pool,
        doorbells: Doorbells,
    ) -> Result<Self, Error> {
        let layout = Layout::resolve(gpu)?;
        let mut queues = Vec::new();
        queues
            .try_reserve_exact(layout.instances)
            .map_err(|_| Error::Allocation)?;
        for i in 0..layout.instances {
            queues.push(Queue::new(pool, [doorbell::SDMA0, doorbell::SDMA1][i])?);
        }
        Ok(Self {
            engine: Engine {
                io: Mmio {
                    regs: gpu.regs,
                    doorbells: doorbells.region(),
                },
                authority,
                layout,
                doorbell_bus: doorbells.bus_address(),
                queues,
                state: State::Prepared,
                proof: Proof::default(),
            },
        })
    }
    /// Program the apertures/range and every instance's kernel ring,
    /// proving each with the ring test rung through BAR2.
    ///
    /// # Safety
    /// As `new`: firmware loaded, VMID0 ready, no outstanding work.
    pub async unsafe fn start(&mut self) -> Result<(), Error> {
        self.engine.start().await
    }
    pub async fn test_ib(&mut self) -> Result<(), Error> {
        self.engine.test_ib().await
    }
    pub fn state(&self) -> State {
        self.engine.state
    }
    pub fn proof(&self) -> Proof {
        self.engine.proof
    }
    pub fn instance_count(&self) -> u8 {
        self.engine.queues.len() as u8
    }
}

#[cfg(feature = "kernel-test")]
#[path = "amdgpu_sdma_navi31_queues_tests.rs"]
mod tests;
