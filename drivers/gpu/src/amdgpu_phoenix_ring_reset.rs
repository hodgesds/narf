// SPDX-License-Identifier: GPL-2.0-or-later AND MIT
// SPDX-FileCopyrightText: NARF contributors
// Copyright 2014 Advanced Micro Devices, Inc.
// Copyright 2008 Red Hat Inc.
// Copyright 2009 Jerome Glisse.
// Copyright 2019 Advanced Micro Devices, Inc.
// Linux sources for this file, read at a79543c10b20 (after v7.4):
// - drivers/gpu/drm/amd/amdgpu/amdgpu_gfx.c (MIT)
// - drivers/gpu/drm/amd/amdgpu/amdgpu_mes.c (MIT)
// - drivers/gpu/drm/amd/amdgpu/gfx_v11_0.c (MIT)
// - drivers/gpu/drm/amd/amdgpu/mes_v11_0.c (MIT)
//   https://github.com/torvalds/linux/blob/a79543c10b20/drivers/gpu/drm/amd/amdgpu/
// Modified for NARF. Attribution added 2026-12-24.
// License texts are in the repository LICENSES directory.

//! Reset of one Phoenix client queue whose job hung, so the GPU goes on.
//!
//! `gfx_v11_0_sw_init` gives GC 11.0.1 and 11.0.4 `AMDGPU_RESET_TYPE_PER_QUEUE`
//! for both ring types, and no pipe reset for graphics. What is left of
//! `gfx_v11_0_reset_kgq` and `gfx_v11_0_reset_kcq` there:
//! - graphics ([`reset_graphics`]): one MES RESET. MES resets the queue and
//!   runs it again, with its ring where it was.
//! - compute ([`reset_compute`]): MES suspends every gang and is asked which
//!   queues hang if it could not. The driver then dequeues the queue by MMIO,
//!   with the MEC pipe's reset as the fallback, has MES forget and map it
//!   again with a fresh descriptor and ring, and MES resumes the gangs.
//!
//! Either way the ring test proves the queue. The submitter saves and repeats
//! the jobs around this (`amdgpu_ring_reset_helper_begin` and `_end`).
//!
//! Each MES command waits 2100 ms at most and each register 100 ms, as in
//! Linux. MES gets no command after one that it did not answer, since the
//! answer could still arrive (`MesQueue::submit_owned`). Linux tries on.
//! The whole-GPU reset follows then.

use super::*;
use crate::amdgpu_gfx11_submit::{Ring, RingBackend};
use crate::amdgpu_mes::{MesCommand, MesError, MesMapLegacyQueueArgs, MesQueueType};
use crate::amdgpu_phoenix_client::Backend;
use core::future::Future;

/// `amdgpu_mes_suspend_resume_all_supported` for GC 11: the scheduler version
/// from which MES suspends and resumes all gangs with one command.
const SUSPEND_ALL_VERSION: u32 = 0x63;
/// `adev->usec_timeout` (AMDGPU_MAX_USEC_TIMEOUT).
const REGISTER_TIMEOUT_MS: u64 = 100; // linux: AMDGPU_MAX_USEC_TIMEOUT / 1000
/// `ring->me` of the first MEC.
const MEC1: u32 = 1; // linux: n/a (mec0 is me1)

const CP_HQD_DEQUEUE_REQUEST: u32 = 0x1fc1; // linux-lit: 0x1fc1=regCP_HQD_DEQUEUE_REQUEST@gc1100
const SPI_COMPUTE_QUEUE_RESET: u32 = 0x1f73; // linux-lit: 0x1f73=regSPI_COMPUTE_QUEUE_RESET@gc1100
/// The request that `mes_v11_0_reset_queue_mmio` writes: reset the waves.
const DEQUEUE_RESET: u32 = 0x2; // linux: n/a (literal 0x2 in mes_v11_0_reset_queue_mmio)
const MEC_ME1_PIPE0_RESET: u32 = 1 << 16; // linux: CP_MEC_CNTL__MEC_ME1_PIPE0_RESET_MASK@gc1100

/// What the reset of one queue acts on.
pub(super) trait QueueReset {
    /// `mes_v11_0_submit_pkt_and_poll_completion`.
    fn mes(&mut self, command: MesCommand) -> impl Future<Output = Result<(), MesError>> + Send;
    /// The buffer for the doorbells of hung queues, naming none.
    fn hung_list(&mut self) -> Result<u64, Error>;
    /// `mes_v11_0_reset_queue_mmio` for the compute queue.
    fn dequeue(&mut self) -> impl Future<Output = Result<(), Error>> + Send;
    /// `mes_v11_0_reset_compute_pipe_mmio`.
    fn reset_pipe(&mut self) -> impl Future<Output = Result<(), Error>> + Send;
    /// Make the queue's ring accept packets again.
    fn restore(&mut self) -> Result<(), Error>;
    /// `gfx_v11_0_ring_test_ring`.
    fn test_ring(&mut self) -> impl Future<Output = Result<(), Error>> + Send;
}

/// `gfx_v11_0_reset_kgq`, whose hung job ran on `vmid`.
pub(super) async fn reset_graphics(
    hw: &mut (impl QueueReset + Send),
    queue: &MesMapLegacyQueueArgs,
    vmid: u8,
) -> Result<(), Error> {
    hw.mes(mes::reset_legacy_gfx(queue, vmid))
        .await
        .map_err(Error::Mes)?;
    hw.restore()?;
    hw.test_ring().await
}

/// `gfx_v11_0_reset_kcq` (`amdgpu_gfx_reset_mes_compute`).
pub(super) async fn reset_compute(
    hw: &mut (impl QueueReset + Send),
    queue: &MesMapLegacyQueueArgs,
    sched_version: u32,
) -> Result<(), Error> {
    let suspend = sched_version >= SUSPEND_ALL_VERSION;
    let replaced = replace_compute(hw, queue, sched_version, suspend).await;
    if suspend {
        // On every path. As in Linux, the ring test judges a failure.
        let _ = hw.mes(mes::resume_all_gangs()).await;
    }
    replaced?;
    hw.test_ring().await
}

async fn replace_compute(
    hw: &mut (impl QueueReset + Send),
    queue: &MesMapLegacyQueueArgs,
    sched_version: u32,
    suspend: bool,
) -> Result<(), Error> {
    if suspend {
        match hw.mes(mes::suspend_all_gangs()).await {
            Ok(()) => {}
            // A queue does not stop. The list is not read: Linux resets the
            // other queues on it, and this one is the only compute queue.
            Err(MesError::Rejected) => {
                let list = hw.hung_list()?;
                hw.mes(mes::detect_hung_queues(MesQueueType::Compute, list))
                    .await
                    .map_err(Error::Mes)?;
            }
            Err(error) => return Err(Error::Mes(error)),
        }
    }
    if hw.dequeue().await.is_err() {
        hw.reset_pipe().await?;
    }
    hw.mes(mes::unmap_reset_queue(queue, sched_version))
        .await
        .map_err(Error::Mes)?;
    hw.restore()?;
    hw.mes(mes::map_legacy_queue(queue))
        .await
        .map_err(Error::Mes)
}

/// The compute half of `mes_v11_0_reset_queue_mmio`: dequeue the HQD that
/// `selection` names and wait until it is inactive.
async fn dequeue_hqd(
    io: &mut (impl RegisterIo + Send),
    authority: Cap<BusDeviceCap, Write>,
    banks: Banks,
    selection: u32,
) -> Result<(), Error> {
    let gc0 = |register: u32| u64::from(banks.gc0 + register * 4);
    authority
        .invoke(Op(|| {
            with_grbm_selection(io, banks.gc1, selection, |io| {
                io.write(gc0(CP_HQD_DEQUEUE_REQUEST), DEQUEUE_RESET)?;
                io.write(gc0(SPI_COMPUTE_QUEUE_RESET), 1)
            })
        }))
        .map_err(|_| Error::Revoked)??;
    let deadline = narf_time::Deadline::after_ms(REGISTER_TIMEOUT_MS);
    let mut poll_cap =
        crate::fixture_poll_budget::FixturePollCap::for_deadline_ms(REGISTER_TIMEOUT_MS);
    loop {
        let active = authority
            .invoke(Op(|| {
                with_grbm_selection(io, banks.gc1, selection, |io| {
                    io.read(gc0(meshw::CP_HQD_ACTIVE))
                })
            }))
            .map_err(|_| Error::Revoked)??;
        if active & 1 == 0 {
            return Ok(());
        }
        if poll_cap.tripped() || deadline.expired() {
            return Err(Error::Busy);
        }
        narf_scheduler::yield_now().await;
    }
}

/// `mes_v11_0_reset_compute_pipe_mmio` for MEC 1 pipe 0, whose firmware is not
/// RS64 here (`PhoenixColdBoot::step_gfx_setup`): every HQD of the pipe is
/// cleared while the pipe is held in reset.
fn reset_mec_pipe(io: &mut impl RegisterIo, banks: Banks) -> Result<(), Error> {
    let gc0 = |register: u32| u64::from(banks.gc0 + register * 4);
    let control = u64::from(banks.gc1 + gfx::GFX11_CP_MEC_CNTL * 4);
    let live = io.read(control)?;
    io.write(control, live | MEC_ME1_PIPE0_RESET)?;
    let mut cleared = Ok(());
    for queue in 0..PHOENIX_TOPOLOGY.num_queue_per_pipe_compute {
        let selection = meshw::grbm_select(MEC1, 0, queue, 0);
        cleared = cleared.and(with_grbm_selection(io, banks.gc1, selection, |io| {
            io.write(gc0(meshw::CP_HQD_ACTIVE), 0)?;
            io.write(gc0(CP_HQD_DEQUEUE_REQUEST), 0)
        }));
    }
    io.write(control, live & !MEC_ME1_PIPE0_RESET)?;
    io.read(control)?;
    cleared
}

/// The coordinator's owners behind one queue reset.
pub(super) struct Hardware<'a> {
    pub(super) ring: Ring,
    pub(super) queue: MesMapLegacyQueueArgs,
    pub(super) client: &'a Backend,
    pub(super) scheduler: &'a mut MesQueue,
    pub(super) hung: &'a Memory,
    pub(super) gating: Option<&'a mut gc11::Gating>,
    pub(super) bar2: MmioRegion,
    pub(super) authority: Cap<BusDeviceCap, Write>,
    pub(super) regs: MmioRegion,
    pub(super) banks: Banks,
}
impl Hardware<'_> {
    /// `amdgpu_gfx_rlc_enter_safe_mode` around the compute MMIO resets.
    async fn enter_safe_mode(&mut self) -> Result<(), Error> {
        let gating = self.gating.as_mut().ok_or(Error::Unsupported)?;
        // SAFETY: the coordinator owns GC and holds GFX out of GFXOFF.
        unsafe { gating.enter_safe_mode() }
            .await
            .map_err(Error::ClockGating)
    }
    fn exit_safe_mode(&mut self) -> Result<(), Error> {
        let gating = self.gating.as_mut().ok_or(Error::Unsupported)?;
        gating.exit_safe_mode().map_err(Error::ClockGating)
    }
}
impl QueueReset for Hardware<'_> {
    async fn mes(&mut self, mut command: MesCommand) -> Result<(), MesError> {
        // SAFETY: the coordinator owns the scheduler's queue, its doorbell
        // map and every address in the command.
        unsafe {
            self.scheduler
                .submit_owned(
                    &mut command.words,
                    command.api_status,
                    &self.bar2,
                    self.authority,
                )
                .await
        }
    }
    fn hung_list(&mut self) -> Result<u64, Error> {
        let hung = self.hung;
        self.authority
            .invoke(Op(|| {
                for at in (0..hung.len() as u64).step_by(4) {
                    // SAFETY: bounded stores to the coordinator's own page.
                    // AMDGPU_MES_INVALID_DB_OFFSET is all ones.
                    unsafe { core::ptr::write_volatile(hung.cpu_mut_ptr_at::<u32>(at), u32::MAX) };
                }
                hung.flush().map_err(|_| Error::Revoked)
            }))
            .map_err(|_| Error::Revoked)??;
        Ok(hung.gpu_address())
    }
    async fn dequeue(&mut self) -> Result<(), Error> {
        self.enter_safe_mode().await?;
        let selection = meshw::grbm_select(MEC1, self.queue.pipe_id, self.queue.queue_id, 0);
        let result = dequeue_hqd(&mut Mmio(self.regs), self.authority, self.banks, selection).await;
        self.exit_safe_mode()?;
        result
    }
    async fn reset_pipe(&mut self) -> Result<(), Error> {
        self.enter_safe_mode().await?;
        let result = self
            .authority
            .invoke(Op(|| reset_mec_pipe(&mut Mmio(self.regs), self.banks)))
            .map_err(|_| Error::Revoked);
        self.exit_safe_mode()?;
        result?
    }
    fn restore(&mut self) -> Result<(), Error> {
        // SAFETY: called after the queue's reset, for compute also after MES
        // unmapped it.
        unsafe { self.client.restore(self.ring) }.map_err(|_| Error::Revoked)
    }
    async fn test_ring(&mut self) -> Result<(), Error> {
        let (scratch, packet) = boot_ib_test_packet(self.banks.gc1)?;
        let mut io = Mmio(self.regs);
        self.authority
            .invoke(Op(|| post_write(&mut io, scratch, gfx::RING_TEST_SEED)))
            .map_err(|_| Error::Revoked)??;
        self.client
            .emit(self.ring, &packet)
            .map_err(|_| Error::Busy)?;
        let deadline = narf_time::Deadline::after_ms(REGISTER_TIMEOUT_MS);
        loop {
            let observed = self
                .authority
                .invoke(Op(|| read(&mut io, scratch)))
                .map_err(|_| Error::Revoked)??;
            if observed == gfx::RING_TEST_EXPECT {
                return Ok(());
            }
            if deadline.expired() {
                return Err(Error::GfxRing { observed });
            }
            narf_scheduler::yield_now().await;
        }
    }
}

#[cfg(feature = "kernel-test")]
#[path = "amdgpu_phoenix_ring_reset_tests.rs"]
mod tests;
