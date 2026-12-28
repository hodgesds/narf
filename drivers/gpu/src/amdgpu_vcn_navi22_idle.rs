// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! VCN3 and JPEG 3.0 begin-use / delayed idle work, serialized by the
//! platform owner. Keep the PSP image, VCPU context, writebacks and logical
//! sequences across idle; reset only ring pointers when restoring the
//! hardware.
//!
//! JPEG has its own idle work, as in Linux (`amdgpu_jpeg_idle_work_handler`,
//! `JPEG_IDLE_TIMEOUT` one second after the ring's last use): with its ring's
//! fences signalled it is gated (`jpeg_v3_0_set_powergating_state(GATE)`:
//! `jpeg_v3_0_stop`, then `amdgpu_dpm_enable_jpeg(false)`), and
//! `amdgpu_jpeg_ring_begin_use` ungates it (`amdgpu_dpm_enable_jpeg(true)`,
//! then `jpeg_v3_0_start`). VCN and JPEG gate independently.
use super::*;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

const IDLE_NS: u64 = 1_000_000_000; // Linux VCN_IDLE_TIMEOUT and JPEG_IDLE_TIMEOUT
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Phase {
    Awake,
    Quiescing,
    Asleep,
    Waking,
    Failed,
}
/// The JPEG block's power state (`adev->jpeg.cur_state`) and the last use
/// its idle work counts from.
#[derive(Debug)]
pub(crate) struct JpegRuntime {
    /// `Awake` is `AMD_PG_STATE_UNGATE`, `Asleep` `AMD_PG_STATE_GATE`;
    /// `Quiescing`/`Waking` mark a transition in flight.
    pub phase: Phase,
    last_use: Option<u64>,
}
#[derive(Debug)]
pub(crate) struct Runtime {
    pub phase: Phase,
    last_use: Option<u64>,
    images: [Option<u64>; 2],
    /// `adev->gfx.config.gb_addr_config`: GB_ADDR_CONFIG as sampled at
    /// boot, before GFXOFF can be allowed. Every runtime start
    /// (`vcn_v3_0_start`, `jpeg_v3_0_start`) programs this copy; GC
    /// registers are not read while GFX may be off.
    gb: Option<u32>,
    gated: bool,
    pub jpeg: JpegRuntime,
}
impl Runtime {
    pub(super) fn gated(&self) -> bool {
        self.phase == Phase::Asleep && self.gated
    }
    pub const fn new() -> Self {
        Self {
            phase: Phase::Awake,
            last_use: None,
            images: [None; 2],
            gb: None,
            gated: false,
            jpeg: JpegRuntime {
                phase: Phase::Awake,
                last_use: None,
            },
        }
    }
    pub(super) fn initialized(&mut self, images: [Option<u64>; 2], gb: u32) {
        self.images = images;
        self.gb = Some(gb);
    }
    /// Cache the boot sample of GB_ADDR_CONFIG for a JPEG started without
    /// a VCN start (every VCN instance harvested or refused).
    pub(super) fn cache_gb_addr_config(&mut self, gb: u32) {
        self.gb = Some(gb);
    }
    /// The cached GB_ADDR_CONFIG; `Invalid` before any boot sample.
    pub(super) fn gb_addr_config(&self) -> Result<u32, Error> {
        self.gb.ok_or(Error::Invalid)
    }
    pub(super) fn gb_addr_config_cached(&self) -> bool {
        self.gb.is_some()
    }
}
pub(crate) trait Control: SramLoader {
    /// False means MM_DPM_PG is disabled; no SMU power message was sent.
    async fn power(&mut self, instances: [bool; 2], on: bool) -> Result<bool, Error>;
    /// `amdgpu_dpm_enable_jpeg`: PowerUpJpeg/PowerDownJpeg. False means no
    /// SMU power message was sent (MM_DPM_PG disabled, or no SMU owner).
    async fn power_jpeg(&mut self, on: bool) -> Result<bool, Error>;
}
pub(crate) struct Owned<'a> {
    pub smu: Option<&'a mut crate::amdgpu_smu_navi22::Smu>,
    pub psp: &'a mut crate::amdgpu_psp_ring::Psp,
}
impl SramLoader for Owned<'_> {
    async fn load_sram(&mut self, instance: usize, words: &[u32]) -> Result<(), Error> {
        self.psp.load_sram(instance, words).await
    }
}
impl Control for Owned<'_> {
    async fn power(&mut self, instances: [bool; 2], on: bool) -> Result<bool, Error> {
        match self.smu.as_mut() {
            Some(smu) => smu.set_vcn_power(instances, on).await.map_err(Error::Power),
            None => Ok(false),
        }
    }
    async fn power_jpeg(&mut self, on: bool) -> Result<bool, Error> {
        match self.smu.as_mut() {
            Some(smu) => smu.set_jpeg_power(on).await.map_err(Error::Power),
            None => Ok(false),
        }
    }
}
impl<I: Io> Engine<I> {
    fn unpause_idle(&mut self, i: usize) -> Result<(), Error> {
        if self.mode == StartMode::Dpg && self.paused[i] {
            self.hw.access(|io, l| {
                let at = l.reg(i, DPG_PAUSE);
                let value = checked(io.read(at))? & !DPG_PAUSE_ACK;
                io.write(at, value & !DPG_PAUSE_REQ);
                Ok(())
            })?;
            self.paused[i] = false;
        }
        Ok(())
    }
    /// The VCN idle work, then the JPEG one. `Ok(true)`: VCN was gated. A
    /// JPEG that cannot gate is withdrawn alone ([`Self::idle_jpeg`]).
    pub(crate) async fn idle(&mut self, pm: &mut impl Control, now: u64) -> Result<bool, Error> {
        let result = self.idle_inner(pm, now).await;
        if result.is_err() {
            self.runtime.phase = Phase::Failed;
            self.state = State::Failed;
            return result;
        }
        self.idle_jpeg(pm, now).await;
        result
    }
    /// `amdgpu_jpeg_idle_work_handler`: one second after the JPEG ring's
    /// last use, with no fence outstanding on it, gate JPEG
    /// (`jpeg_v3_0_stop`, then `amdgpu_dpm_enable_jpeg(false)`); while one
    /// is outstanding, look again a timeout later. Linux ignores the gate's
    /// result; a JPEG left half gated is withdrawn from clients here
    /// (`JpegState::Failed`) and VCN keeps running. `true`: JPEG was gated.
    pub(crate) async fn idle_jpeg(&mut self, pm: &mut impl Control, now: u64) -> bool {
        if self.jpeg_state != JpegState::Verified {
            return false;
        }
        let result = self.idle_jpeg_inner(pm, now).await;
        match result {
            Ok(gated) => gated,
            Err(error) => {
                self.runtime.jpeg.phase = Phase::Failed;
                self.jpeg_state = JpegState::Failed;
                use core::fmt::Write;
                let _ = writeln!(
                    narf_console::PriorityWriter::<3>,
                    "amdgpu: JPEG idle gate failed: {error:?}; JPEG closed, VCN continues"
                );
                false
            }
        }
    }
    async fn idle_jpeg_inner(&mut self, pm: &mut impl Control, now: u64) -> Result<bool, Error> {
        match self.runtime.jpeg.phase {
            Phase::Asleep => return Ok(false),
            Phase::Awake => {}
            _ => return Err(Error::DeviceGone),
        }
        let last = *self.runtime.jpeg.last_use.get_or_insert(now);
        if now.saturating_sub(last) < IDLE_NS {
            return Ok(false);
        }
        // `amdgpu_fence_count_emitted` on the JPEG ring.
        let jpeg = self.jpeg.as_ref().ok_or(Error::Invalid)?;
        let (map, seq) = (jpeg.memory.mapping(), jpeg.ring.seq);
        let done = self.hw.access(|io, l| {
            invalidate(io, l);
            checked(io.read(l.liveness()))?;
            let done = fence::signaled(io.read_memory(map, JPEG_FENCE), seq);
            checked(io.read(l.liveness()))?;
            Ok(done)
        })?;
        if !done {
            return Ok(false);
        }
        self.runtime.jpeg.phase = Phase::Quiescing;
        self.jpeg_stop_hw().await?;
        pm.power_jpeg(false).await?;
        self.runtime.jpeg.phase = Phase::Asleep;
        Ok(true)
    }
    async fn idle_inner(&mut self, pm: &mut impl Control, now: u64) -> Result<bool, Error> {
        match self.runtime.phase {
            Phase::Asleep => return Ok(false),
            Phase::Awake => {}
            _ => return Err(Error::DeviceGone),
        }
        if !matches!(self.state, State::Running | State::Verified) {
            return Ok(false);
        }
        let last = *self.runtime.last_use.get_or_insert(now);
        if now.saturating_sub(last) < IDLE_NS {
            return Ok(false);
        }
        // `amdgpu_fence_count_emitted` over the rings that are ready.
        let counted: [[bool; 3]; 2] =
            core::array::from_fn(|i| core::array::from_fn(|slot| self.ring_counted(i, slot)));
        let instances = &self.vcn;
        let enc_count = self.enc_count;
        let (all_done, enc_done) = self.hw.access(|io, l| {
            invalidate(io, l);
            checked(io.read(l.liveness()))?;
            let mut all = true;
            let mut enc = [true; 2];
            for (i, inst) in instances.iter().enumerate() {
                let Some(inst) = inst else {
                    continue;
                };
                let map = inst.memory.mapping();
                if counted[i][0] {
                    all &= fence::signaled(io.read_memory(map, FENCE[0]), inst.dec.seq);
                }
                for j in 0..enc_count {
                    if counted[i][j + 1] {
                        enc[i] &=
                            fence::signaled(io.read_memory(map, FENCE[j + 1]), inst.enc[j].seq);
                    }
                }
                all &= enc[i];
            }
            checked(io.read(l.liveness()))?;
            Ok((all, enc))
        })?;
        self.runtime.phase = Phase::Quiescing;
        for (i, done) in enc_done.into_iter().enumerate() {
            if done {
                self.unpause_idle(i)?;
            }
        }
        if !all_done {
            self.runtime.phase = Phase::Awake;
            return Ok(false);
        }
        let started = narf_time::monotonic_ns();
        {
            use core::fmt::Write;
            let _ = writeln!(
                narf_console::PriorityWriter::<7>,
                "amdgpu: navi22 VCN idle gate: stopping the engines and powering them off"
            );
        }
        let result = match self.stop_instances().await {
            Ok(()) => {
                pm.power([self.vcn[0].is_some(), self.vcn[1].is_some()], false)
                    .await
            }
            Err(error) => Err(error),
        };
        note_gate(GateTrace {
            elapsed_ns: narf_time::monotonic_ns().saturating_sub(started),
            result,
        });
        self.runtime.gated = result?;
        self.runtime.phase = Phase::Asleep;
        MEDIA_ASLEEP.store(true, Ordering::Release);
        Ok(true)
    }
    /// When the idle work should look again. Linux queues `idle_work`
    /// VCN_IDLE_TIMEOUT after a ring's last use and re-queues it one timeout
    /// later while fences remain emitted: the rest of the timeout after a
    /// recent use, a full timeout while busy, and `None` once gated or
    /// unusable, until the next `begin_use`.
    /// JPEG's idle work is folded in: the sooner of the two.
    pub(crate) fn idle_recheck(&self, now: u64) -> Option<u64> {
        let next = |last: Option<u64>| {
            let since = last.map_or(0, |last| now.saturating_sub(last));
            if since < IDLE_NS {
                IDLE_NS - since
            } else {
                IDLE_NS
            }
        };
        let vcn = (self.runtime.phase == Phase::Awake
            && matches!(self.state, State::Running | State::Verified))
        .then(|| next(self.runtime.last_use));
        let jpeg = (self.runtime.jpeg.phase == Phase::Awake
            && self.jpeg_state == JpegState::Verified)
            .then(|| next(self.runtime.jpeg.last_use));
        match (vcn, jpeg) {
            (Some(vcn), Some(jpeg)) => Some(vcn.min(jpeg)),
            (vcn, jpeg) => vcn.or(jpeg),
        }
    }
    pub(crate) async fn begin_use(
        &mut self,
        pm: &mut impl Control,
        ring: MediaRing,
        now: u64,
    ) -> Result<(), Error> {
        if !self.client_ready(ring) {
            return Err(Error::Invalid);
        }
        if ring == MediaRing::Jpeg {
            let result = self.begin_jpeg(pm, now).await;
            if result.is_err() {
                self.runtime.jpeg.phase = Phase::Failed;
                self.jpeg_state = JpegState::Failed;
            }
            return result;
        }
        let result = self.begin_inner(pm, ring, now).await;
        if result.is_err() {
            self.runtime.phase = Phase::Failed;
            self.state = State::Failed;
        }
        result
    }
    /// `amdgpu_jpeg_ring_begin_use`: the JPEG idle work runs again from
    /// this use on, and a gated JPEG is ungated (`amdgpu_dpm_enable_jpeg(true)`,
    /// then `jpeg_v3_0_start`).
    async fn begin_jpeg(&mut self, pm: &mut impl Control, now: u64) -> Result<(), Error> {
        let asleep = match self.runtime.jpeg.phase {
            Phase::Asleep => true,
            Phase::Awake => false,
            _ => return Err(Error::DeviceGone),
        };
        self.runtime.jpeg.last_use = Some(now);
        wake_idle_work();
        if asleep {
            self.runtime.jpeg.phase = Phase::Waking;
            pm.power_jpeg(true).await?;
            self.jpeg_start_hw().await?;
            self.runtime.jpeg.phase = Phase::Awake;
        }
        Ok(())
    }
    async fn begin_inner(
        &mut self,
        pm: &mut impl Control,
        ring: MediaRing,
        now: u64,
    ) -> Result<(), Error> {
        if !matches!(self.state, State::Running | State::Verified) {
            return Err(Error::Busy);
        }
        let asleep = match self.runtime.phase {
            Phase::Asleep => true,
            Phase::Awake => false,
            _ => return Err(Error::DeviceGone),
        };
        self.runtime.last_use = Some(now);
        self.runtime.phase = Phase::Waking;
        // The idle work runs again from the next use on (Linux
        // `amdgpu_vcn_ring_begin_use` cancels it, `end_use` re-queues it).
        wake_idle_work();
        if asleep {
            if self.runtime.gated
                && !pm
                    .power([self.vcn[0].is_some(), self.vcn[1].is_some()], true)
                    .await?
            {
                return Err(Error::PowerGated);
            }
            let images = self.runtime.images;
            for (i, image) in images.into_iter().enumerate() {
                if self.vcn[i].is_none() {
                    continue;
                }
                let gb = self.runtime.gb_addr_config()?;
                match self.mode {
                    StartMode::Dpg => self.start_instance_dpg(i, gb, pm).await?,
                    StartMode::Static => {
                        self.start_instance(i, image.ok_or(Error::Invalid)?, gb)
                            .await?
                    }
                }
            }
            self.runtime.gated = false;
        }
        if matches!(ring, MediaRing::Enc(_)) && self.mode == StartMode::Dpg {
            self.pause_dpg(0).await?;
        }
        self.runtime.phase = Phase::Awake;
        Ok(())
    }
}

/// One client ring's outstanding work an engine reset force-completes:
/// (ring, last completed sequence, last emitted sequence).
pub(crate) type Cancelled = (MediaRing, u32, u32);
impl<I: Io> Engine<I> {
    /// `amdgpu_vcn_ring_reset` -> `amdgpu_vcn_reset_engine` for VCN
    /// instance `i` after a job on one of its rings timed out (VCN 3.0's
    /// `AMDGPU_RESET_TYPE_PER_QUEUE`). The caller holds the media owner, so
    /// no job reaches the instance meanwhile (`drm_sched_wqueue_stop`).
    /// `vcn_v3_0_reset`, the decode and encode ring tests, then
    /// `amdgpu_fence_driver_force_completion` on each of the instance's
    /// rings: `cancel` first receives every client ring's outstanding
    /// sequences, which end with `-ECANCELED`, and the fences are written
    /// afterwards. A failure leaves the engine failed and forces nothing.
    pub(crate) async fn reset_instance(
        &mut self,
        pm: &mut impl Control,
        i: usize,
        cancel: impl FnOnce(&[Cancelled]),
    ) -> Result<(), Error> {
        if self.state != State::Verified
            || self.runtime.phase != Phase::Awake
            || self.vcn.get(i).is_none_or(Option::is_none)
        {
            return Err(Error::Busy);
        }
        // Like the idle work: a cancelled reset is never replayed.
        self.runtime.phase = Phase::Quiescing;
        let result = self.reset_inner(pm, i, cancel).await;
        if result.is_ok() {
            self.runtime.phase = Phase::Awake;
        } else {
            self.runtime.phase = Phase::Failed;
            self.state = State::Failed;
        }
        result
    }
    async fn reset_inner(
        &mut self,
        pm: &mut impl Control,
        i: usize,
        cancel: impl FnOnce(&[Cancelled]),
    ) -> Result<(), Error> {
        let only = [i == 0, i == 1];
        // vcn_v3_0_reset: vcn_v3_0_stop, whose amdgpu_dpm_enable_vcn(false)
        // sends PowerDownVcn while MM_DPM_PG runs.
        match self.mode {
            StartMode::Dpg => self.stop_dpg(i).await?,
            StartMode::Static => self.stop_static(i).await?,
        }
        pm.power(only, false).await?;
        let mgcg = self.cg.vcn;
        self.hw
            .access(|io, l| enable_clock_gating(io, l, i, mgcg))?;
        if self.mode == StartMode::Dpg {
            // vcn_v3_0_enable_static_power_gating (AMD_PG_SUPPORT_VCN, the
            // DPG configuration): every tile but UVDJ off.
            let engine = self.vcn[i].as_ref().ok_or(Error::Invalid)?.engine;
            self.hw.access(|io, l| {
                update(
                    io,
                    l.reg(i, POWER_STATUS),
                    POWER_STATUS_MASK,
                    POWER_TILES_OFF,
                )?;
                io.write(l.reg(i, PGFSM_CONFIG), PGFSM_ALL_OFF);
                Ok(())
            })?;
            let status = self.hw.layout.reg(i, PGFSM_STATUS);
            self.hw
                .wait_reg(engine, status, PGFSM_ALL_OFF, PGFSM_STATUS_MASK)
                .await?;
        }
        // vcn_v3_0_start: amdgpu_dpm_enable_vcn(true) (PowerUpVcn), then
        // the DPG or static start with the cached images and tiling.
        pm.power(only, true).await?;
        let gb = self.runtime.gb_addr_config()?;
        match self.mode {
            StartMode::Dpg => self.start_instance_dpg(i, gb, pm).await?,
            StartMode::Static => {
                let image = self.runtime.images[i].ok_or(Error::Invalid)?;
                self.start_instance(i, image, gb).await?
            }
        }
        // amdgpu_ring_test_ring: decode, then each encode ring, whose
        // begin_use pauses DPG and so programs the encode rings.
        self.test_dec_ring(i).await?;
        if self.mode == StartMode::Dpg && self.enc_count > 0 {
            self.pause_dpg(i).await?;
        }
        for j in 0..self.enc_count {
            self.test_enc_ring(i, j).await?;
        }
        self.force_completion(i, cancel)
    }
    /// `amdgpu_fence_driver_force_completion` on each ring of instance `i`:
    /// the client rings' outstanding sequences go to `cancel` before every
    /// ring's fence is written with its last emitted sequence.
    fn force_completion(
        &mut self,
        i: usize,
        cancel: impl FnOnce(&[Cancelled]),
    ) -> Result<(), Error> {
        let rings = 1 + self.enc_count;
        let instance = self.vcn[i].as_ref().ok_or(Error::Invalid)?;
        let map = instance.memory.mapping();
        let emitted = [instance.dec.seq, instance.enc[0].seq, instance.enc[1].seq];
        let mut done = [0u32; 3];
        self.hw.access(|io, l| {
            invalidate(io, l);
            checked(io.read(l.liveness()))?;
            for (slot, value) in done.iter_mut().enumerate().take(rings) {
                *value = io.read_memory(map, FENCE[slot]);
            }
            Ok(())
        })?;
        // Client rings live on instance 0 only.
        let mut cancelled = alloc::vec::Vec::new();
        if i == 0 {
            let client = [MediaRing::Dec, MediaRing::Enc(0), MediaRing::Enc(1)];
            for (slot, &ring) in client.iter().enumerate().take(rings) {
                if self.client_ready(ring) && !fence::signaled(done[slot], emitted[slot]) {
                    cancelled.push((ring, done[slot], emitted[slot]));
                }
            }
        }
        cancel(&cancelled);
        self.hw.access(|io, l| {
            for (slot, &seq) in emitted.iter().enumerate().take(rings) {
                io.write_memory(map, FENCE[slot], seq);
            }
            flush(io, l);
            Ok(())
        })
    }
}

/// One idle gate attempt that reached the engine stop and PMFW power-off
/// (`vcn_v3_0_stop` + `amdgpu_dpm_enable_vcn(false)`): how long it took and
/// how it ended (`Ok(gated)`: whether PMFW gated the engines).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct GateTrace {
    pub elapsed_ns: u64,
    pub result: Result<bool, Error>,
}

/// A gate attempt slower than this is reported above debug level.
const GATE_SLOW_NS: u64 = 100_000_000;

static LAST_GATE: narf_lib::sync::SharedRegistryLock<Option<GateTrace>> =
    narf_lib::sync::SharedRegistryLock::new(None);

/// The most recent gate attempt (read by the kernel tests).
#[cfg(feature = "kernel-test")]
pub(crate) fn last_gate() -> Option<GateTrace> {
    *LAST_GATE.lock()
}

/// Console level of a gate attempt's report: debug, unless it failed (err)
/// or took longer than [`GATE_SLOW_NS`] (warning).
pub(crate) fn gate_level(trace: &GateTrace) -> u32 {
    if trace.result.is_err() {
        3
    } else if trace.elapsed_ns > GATE_SLOW_NS {
        4
    } else {
        7
    }
}

/// Record and report the end of a gate attempt.
fn note_gate(trace: GateTrace) {
    use core::fmt::Write;
    *LAST_GATE.lock() = Some(trace);
    let (ms, us) = (
        trace.elapsed_ns / 1_000_000,
        trace.elapsed_ns / 1_000 % 1_000,
    );
    let _ = match (gate_level(&trace), trace.result) {
        (_, Err(error)) => writeln!(
            narf_console::PriorityWriter::<3>,
            "amdgpu: navi22 VCN idle gate failed after {ms}.{us:03} ms: {error:?}"
        ),
        (4, Ok(gated)) => writeln!(
            narf_console::PriorityWriter::<4>,
            "amdgpu: navi22 VCN idle gate took {ms}.{us:03} ms (power gated: {gated})"
        ),
        (_, Ok(gated)) => writeln!(
            narf_console::PriorityWriter::<7>,
            "amdgpu: navi22 VCN idle gate done in {ms}.{us:03} ms (power gated: {gated})"
        ),
    };
}

static EPOCH: AtomicU64 = AtomicU64::new(0);
/// The media engines are gated: the idle work has nothing to do until the
/// next `begin_use`, so its task parks instead of polling.
static MEDIA_ASLEEP: AtomicBool = AtomicBool::new(false);
static IDLE_WAKER: narf_lib::sync::SharedRegistryLock<Option<core::task::Waker>> =
    narf_lib::sync::SharedRegistryLock::new(None);

fn wake_idle_work() {
    MEDIA_ASLEEP.store(false, Ordering::Release);
    let waker = IDLE_WAKER.lock().take();
    if let Some(w) = waker {
        w.wake();
    }
}

/// Resolves when the media is in use again or the idle work stopped.
fn media_in_use(epoch: u64) -> impl core::future::Future<Output = ()> {
    core::future::poll_fn(move |cx| {
        let done =
            || !MEDIA_ASLEEP.load(Ordering::Acquire) || EPOCH.load(Ordering::Acquire) != epoch;
        if done() {
            return core::task::Poll::Ready(());
        }
        *IDLE_WAKER.lock() = Some(cx.waker().clone());
        if done() {
            return core::task::Poll::Ready(());
        }
        core::task::Poll::Pending
    })
}

pub(crate) fn stop() {
    EPOCH.fetch_add(1, Ordering::AcqRel);
    let waker = IDLE_WAKER.lock().take();
    if let Some(w) = waker {
        w.wake();
    }
}
/// The idle work failed (the engine is already `Failed`); its task ends.
/// Linux's `amdgpu_vcn_idle_work_handler` ignores `set_pg_state`'s result:
/// a VCN that cannot gate is a video failure, never the GPU's. Video is
/// withdrawn from clients (`AMDGPU_INFO` stops offering the rings) and
/// graphics keeps running. A GPU that really stopped answering is found by
/// the paths that own graphics: the hang detector's HDP read-back and the
/// submitter's fence sampling.
pub(crate) fn gate_failed(error: &crate::amdgpu_navi22_boot::Error) {
    crate::amdgpu_vcn_navi22_cs::unregister();
    use core::fmt::Write;
    let _ = writeln!(
        narf_console::Writer,
        "amdgpu: navi22 VCN idle failed: {error:?}; video closed, graphics continue"
    );
}
pub(crate) fn start() {
    let epoch = EPOCH.fetch_add(1, Ordering::AcqRel).wrapping_add(1);
    MEDIA_ASLEEP.store(false, Ordering::Release);
    // DRIVER_2: media idle gating on this GPU under the client
    // owner lock; scalar epoch/asleep state, no client buffers.
    narf_scheduler::spawn_in_domain(
        async move {
            // Linux queues `idle_work` VCN_IDLE_TIMEOUT after a ring's last use.
            let mut delay = IDLE_NS;
            loop {
                // Gated or unusable media: no idle work until the next use
                // (Linux queues `idle_work` from `ring_end_use` only).
                if MEDIA_ASLEEP.load(Ordering::Acquire) {
                    media_in_use(epoch).await;
                    delay = IDLE_NS;
                }
                narf_time::SleepUntil::new(narf_time::Deadline::after_ns(delay).as_instant()).await;
                if EPOCH.load(Ordering::Acquire) != epoch {
                    return;
                }
                let mut owner = crate::amdgpu_rdna2_client::lock().await;
                if EPOCH.load(Ordering::Acquire) != epoch {
                    return;
                }
                let Some(mut boot) = owner.media() else {
                    return;
                };
                if let Err(error) = boot.idle_media(narf_time::monotonic_ns()).await {
                    gate_failed(&error);
                    return;
                }
                match boot.media_idle_recheck(narf_time::monotonic_ns()) {
                    Some(ns) => delay = ns,
                    // Parked under the owner, which `begin_use` also holds, so its
                    // `wake_idle_work` cannot fall between this and the park.
                    None => MEDIA_ASLEEP.store(true, Ordering::Release),
                }
            }
        },
        narf_lib::id::DomainId::DRIVER_2,
    );
}
