// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Owned FIFO for fixed-mode Intel KMS. User memory and descriptor lookup are
//! confined to admission; only retained buffers, fences and copied state cross
//! the worker boundary. Linux drm_atomic_helper_setup_commit/commit_tail model.
use super::*;
use narf_filesystem::{DrmFence, InstallFdError};
use narf_lib::tcb_arena::TcbArc;
use narf_lib::{mutex::Mutex, sync::IrqSafeSpinLock};

const MAX_COMMITS: usize = 32;
static QUEUES: IrqSafeSpinLock<crate::tcb_map::TcbMap<u32, narf_lib::tcb_arena::TcbArc<Queue>>> =
    IrqSafeSpinLock::new(crate::tcb_map::TcbMap::new());

pub(super) fn for_card(index: u32, mode: ModeState) -> narf_lib::tcb_arena::TcbArc<Queue> {
    let mut queues = QUEUES.lock();
    if let Some(queue) = queues.get(&index) {
        return queue.clone();
    }
    let queue = narf_lib::tcb_arena::TcbArc::new(Queue::new(mode));
    queues.insert(index, queue.clone());
    queue
}

pub(super) struct Completion {
    result: IrqSafeSpinLock<Option<Result<FlipStamp, FsError>>>,
}
impl Completion {
    fn new() -> Self {
        Self {
            result: IrqSafeSpinLock::new(None),
        }
    }
    fn finish(&self, result: Result<FlipStamp, FsError>) {
        let mut state = self.result.lock();
        if state.is_none() {
            *state = Some(result);
        }
    }
    pub(super) fn result(&self) -> Option<Result<FlipStamp, FsError>> {
        *self.result.lock()
    }
    pub(super) async fn result_async(&self) -> Result<FlipStamp, FsError> {
        loop {
            if let Some(result) = self.result() {
                return result;
            }
            narf_time::SleepUntil::new(narf_time::Deadline::after_us(100).as_instant()).await;
        }
    }
}
impl DrmFence for Completion {
    fn is_signalled(&self) -> bool {
        let _instance_scope =
            narf_filesystem::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_2);
        self.result().is_some()
    }
    fn status(&self) -> i32 {
        let _instance_scope =
            narf_filesystem::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_2);
        match self.result() {
            None => 0,
            Some(Ok(_)) => 1,
            Some(Err(FsError::TimedOut)) => -110,
            Some(Err(FsError::NoDevice)) => -19,
            // Cancellation, stale state and hardware failure never masquerade
            // as successful presentation to SYNC_IOC_FILE_INFO.
            Some(Err(_)) => -5,
        }
    }
    fn wait(&self, timeout_ms: u64) -> bool {
        let deadline =
            narf_time::monotonic_ns().saturating_add(timeout_ms.saturating_mul(1_000_000));
        loop {
            // poll_timeout_us: expiry is sampled before the condition, so a
            // fence signalled by the deadline is never reported unsignalled.
            let expired = narf_time::monotonic_ns() >= deadline;
            if self.is_signalled() {
                return true;
            }
            if expired {
                return false;
            }
            narf_scheduler::sleep_pumps::run();
            core::hint::spin_loop();
        }
    }
    // No shared ordered dma_fence context: a failed predecessor must not let
    // dma_resv/unwrap discard another still-live commit's error or dependency.
    fn driver_name(&self) -> &str {
        "intel-gpu"
    }
    fn timeline_name(&self) -> &str {
        "primary"
    }
    fn timestamp_ns(&self) -> Option<u64> {
        let _instance_scope =
            narf_filesystem::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_2);
        self.result().and_then(Result::ok).map(|stamp| stamp.ns)
    }
}

struct BlobPin {
    mode: ModeState,
    id: u32,
}
impl Drop for BlobPin {
    fn drop(&mut self) {
        self.mode.lock().intel_release_blob(self.id);
    }
}

pub(super) struct Job {
    plan: Plan,
    open: u64,
    epoch: u64,
    dependencies: narf_lib::tcb_arena::TcbVec<TcbArc<dyn DrmFence>>,
    reservation: Option<FlipEventReservation>,
    owner: Option<Events>,
    completion: TcbArc<Completion>,
    predecessor: Option<TcbArc<Completion>>,
    _dumb: Option<DumbPin>,
    _blobs: narf_lib::tcb_arena::TcbVec<BlobPin>,
}
impl Drop for Job {
    fn drop(&mut self) {
        // A worker's task cancellation cannot strand an exported fd forever.
        // Any armed surface remains retained by the display owner itself.
        self.completion.finish(Err(FsError::Busy));
    }
}
struct Projection {
    owner: u64,
    crtc: Crtc,
    color: (u32, u32, u32),
    completion: TcbArc<Completion>,
}
struct State {
    jobs: narf_lib::tcb_arena::TcbDeque<Job>,
    running: bool,
    projected: Option<Projection>,
}
pub(super) struct Queue {
    mode: ModeState,
    admission: Mutex<()>,
    state: IrqSafeSpinLock<State>,
}
#[derive(Debug)]
pub(super) enum SubmitError {
    Io(FsError),
    NoDescriptor,
}
impl From<FsError> for SubmitError {
    fn from(error: FsError) -> Self {
        Self::Io(error)
    }
}
pub(super) type Submitted = Option<(TcbArc<Completion>, bool, bool)>;
impl Queue {
    pub(super) fn new(mode: ModeState) -> Self {
        Self {
            mode,
            admission: Mutex::new(()),
            state: IrqSafeSpinLock::new(State {
                jobs: narf_lib::tcb_arena::TcbDeque::new(),
                running: false,
                projected: None,
            }),
        }
    }
    pub(super) fn is_master(&self, open: u64) -> bool {
        self.mode.lock().is_master(open)
    }
    /// `drm_framebuffer_lookup` for DIRTYFB admission.
    pub(super) fn has_framebuffer(&self, id: u32) -> bool {
        self.mode.lock().framebuffer(id).is_ok()
    }
    pub(super) fn check_legacy_gamma(&self, crtc: u32, size: usize) -> Result<(), FsError> {
        legacy_gamma_store(&self.mode, crtc, size).map(|_| ())
    }
    pub(super) async fn submit(
        &self,
        open: u64,
        mut request: Request,
        geometry: Geometry,
        epoch: u64,
        context: &dyn IoctlContext,
        events: Option<&Events>,
    ) -> Result<Submitted, SubmitError> {
        let _admission = self.admission.lock().await;
        // The internal blob has no user reference. Pin it across staging and
        // queue admission; the admitted color job takes its own independent
        // pin before this temporary reference is released on every exit.
        let _legacy_blob = if let Request::LegacyGamma { crtc, store, blob } = &mut request {
            self.check_legacy_gamma(*crtc, crate::drm::card::LEGACY_GAMMA_SIZE)?;
            if store.len() != 3 * crate::drm::card::LEGACY_GAMMA_SIZE {
                return Err(FsError::InvalidData.into());
            }
            let size = crate::drm::card::LEGACY_GAMMA_SIZE;
            let mut bytes = Vec::new();
            bytes
                .try_reserve_exact(size * 8)
                .map_err(|_| FsError::OutOfMemory)?;
            for i in 0..size {
                for value in [store[i], store[size + i], store[2 * size + i], 0] {
                    bytes.extend_from_slice(&value.to_le_bytes());
                }
            }
            let mut card = self.mode.lock();
            *blob = card
                .create_property_blob(bytes)
                .map_err(|_| FsError::OutOfMemory)?;
            if !card.intel_retain_blob(*blob) {
                return Err(FsError::NotFound.into());
            }
            card.destroy_property_blob(*blob);
            Some(BlobPin {
                mode: self.mode.clone(),
                id: *blob,
            })
        } else {
            None
        };
        let (previous, previous_ctm, predecessor) = {
            let state = self.state.lock();
            match &state.projected {
                Some(projection)
                    if projection.owner == open
                        && !matches!(projection.completion.result(), Some(Err(_))) =>
                {
                    (
                        Some(projection.crtc.clone()),
                        Some(projection.color),
                        Some(projection.completion.clone()),
                    )
                }
                _ => (None, None, None),
            }
        };
        let mut plan = {
            let card = self.mode.lock();
            if matches!(request, Request::SetMaster) {
                if card.has_master() && !card.is_master(open) {
                    return Err(FsError::Busy.into());
                }
            } else if !card.is_master(open) {
                return Err(FsError::PermissionDenied.into());
            }
            Plan::stage_from(&card, request, geometry, previous, previous_ctm)?
        };
        let mut dependencies = if let Some(fd) = plan.fence.take() {
            context.sync_file_fences(fd).ok_or(FsError::InvalidData)?
        } else {
            Vec::new()
        };
        if plan.test {
            return Ok(None);
        }
        let mut blobs = Vec::new();
        if matches!(plan.action, Action::Color { .. }) {
            // Pin both resulting properties, including an unchanged CTM/LUT
            // inherited from a queued predecessor. Users may destroy blobs as
            // soon as admission returns; every pending job owns its own pins.
            for id in [plan.next_ctm, plan.next_gamma, plan.next_degamma]
                .into_iter()
                .filter(|&id| id != 0)
            {
                if !self.mode.lock().intel_retain_blob(id) {
                    return Err(FsError::NotFound.into());
                }
                blobs.push(BlobPin {
                    mode: self.mode.clone(),
                    id,
                });
            }
        }
        dependencies.extend(plan_dependencies(&plan, &self.mode)?);
        let dumb = if let Some(fb) = plan.framebuffer.as_ref().filter(|fb| fb.intel.is_none()) {
            let pin = DumbPin::take(&self.mode, &mut self.mode.lock(), fb.gem_handle);
            Some(pin.ok_or(FsError::NotFound)?)
        } else {
            None
        };
        let reservation = if plan.event {
            Some(
                FlipEventReservation::reserve(events.ok_or(FsError::InvalidData)?)
                    .map_err(|_| FsError::OutOfMemory)?,
            )
        } else {
            None
        };
        // Admission is serialized. Reserve capacity before exporting any fd;
        // only the worker removes entries while the foreground copies out.
        {
            let state = self.state.lock();
            if state.jobs.len() + usize::from(state.running) >= MAX_COMMITS {
                return Err(FsError::WouldBlock.into());
            }
            // The queue is bounded by MAX_COMMITS above; the
            // arena deque grows like `Vec` (panic on OOM).
        }
        let completion = TcbArc::new(Completion::new());
        if let Some(ptr) = plan.out.take() {
            context.write(ptr, &(-1i32).to_le_bytes())?;
            match context.install_sync_file(
                vec![completion.clone() as TcbArc<dyn DrmFence>],
                &mut |fd| context.write(ptr, &fd.to_le_bytes()),
            ) {
                Ok(_) => {}
                Err(InstallFdError::NoDescriptor) => return Err(SubmitError::NoDescriptor),
                Err(InstallFdError::Report(error)) => {
                    // Installation may fail after a successful report copy.
                    // The ioctl fails and no descriptor owns this number.
                    let _ = context.write(ptr, &(-1i32).to_le_bytes());
                    return Err(error.into());
                }
            }
        }
        let nonblock = plan.nonblock;
        let mut state = self.state.lock();
        state.projected = Some(Projection {
            owner: open,
            crtc: plan.next.clone(),
            color: (plan.next_ctm, plan.next_gamma, plan.next_degamma),
            completion: completion.clone(),
        });
        state.jobs.push_back(Job {
            plan,
            open,
            epoch,
            dependencies: dependencies.into_iter().collect(),
            reservation,
            owner: events.cloned(),
            completion: completion.clone(),
            predecessor,
            _dumb: dumb,
            _blobs: blobs.into_iter().collect(),
        });
        let start = !state.running;
        state.running = true;
        Ok(Some((completion, start, nonblock)))
    }

    pub(super) async fn run<W: Worker>(&self, worker: &mut W) {
        let mut guard = RunGuard {
            queue: self,
            armed: true,
        };
        loop {
            let next = {
                let mut state = self.state.lock();
                let next = state.jobs.pop_front();
                if next.is_none() {
                    guard.armed = false;
                    state.projected = None;
                    state.running = false;
                }
                next
            };
            let Some(mut job) = next else {
                return;
            };
            let result = async {
                if job
                    .predecessor
                    .as_ref()
                    .is_some_and(|f| matches!(f.result(), Some(Err(_))))
                {
                    return Err(FsError::Busy);
                }
                self.wait_dependencies(&job, worker).await?;
                worker
                    .process(
                        &self.mode,
                        job.open,
                        job.epoch,
                        &job.plan,
                        job.reservation.take(),
                    )
                    .await
            }
            .await;
            job.completion.finish(result);
        }
    }
    async fn wait_dependencies<W: Worker>(&self, job: &Job, worker: &W) -> Result<(), FsError> {
        let deadline = narf_time::monotonic_ns().saturating_add(15_000_000_000);
        loop {
            if worker.lost() || worker.epoch() != job.epoch {
                return Err(FsError::NoDevice);
            }
            if job
                .owner
                .as_ref()
                .is_some_and(|events| events.lock().is_closed())
            {
                return Err(FsError::Busy);
            }
            if !matches!(job.plan.action, Action::SetMaster)
                && !self.mode.lock().is_master(job.open)
            {
                return Err(FsError::PermissionDenied);
            }
            if job.dependencies.iter().all(|f| f.is_signalled()) {
                if job.dependencies.iter().any(|f| f.status() < 0) {
                    return Err(crate::intel_gpu_user::io_error());
                }
                return Ok(());
            }
            if narf_time::monotonic_ns() >= deadline {
                return Err(FsError::TimedOut);
            }
            narf_time::SleepUntil::new(narf_time::Deadline::after_us(100).as_instant()).await;
        }
    }
}
struct RunGuard<'a> {
    queue: &'a Queue,
    armed: bool,
}
impl Drop for RunGuard<'_> {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        let abandoned = {
            let mut state = self.queue.state.lock();
            state.running = false;
            state.projected = None;
            core::mem::take(&mut state.jobs)
        };
        // Drop reservations/pins outside the queue lock (pins take Card lock).
        drop(abandoned);
    }
}

pub(super) trait Worker {
    fn lost(&self) -> bool;
    fn epoch(&self) -> u64;
    fn process<'a>(
        &'a mut self,
        mode: &'a ModeState,
        open: u64,
        epoch: u64,
        plan: &'a Plan,
        reservation: Option<FlipEventReservation>,
    ) -> FsFuture<'a, FlipStamp>;
}
pub(super) struct DisplayWorker {
    pub(super) display: narf_lib::tcb_arena::TcbArc<crate::intel_gpu_kms::Display>,
    pub(super) mode: ModeState,
}
impl Worker for DisplayWorker {
    fn lost(&self) -> bool {
        self.display.reset_lost()
    }
    fn epoch(&self) -> u64 {
        self.display.epoch()
    }
    fn process<'a>(
        &'a mut self,
        _mode: &'a ModeState,
        open: u64,
        epoch: u64,
        plan: &'a Plan,
        reservation: Option<FlipEventReservation>,
    ) -> FsFuture<'a, FlipStamp> {
        alloc::boxed::Box::pin(async move {
            // A primary present may keep an active PSR2 selective update
            // running (the commit programs selective fetch); every other
            // transaction exits PSR first.
            let mut session = if matches!(plan.action, Action::Present) {
                self.display.selective_session().await?
            } else {
                self.display.session().await?
            };
            if self.display.reset_lost() || self.display.epoch() != epoch {
                return Err(FsError::NoDevice);
            }
            // Saved geometry may change only during verified owner recovery.
            if session.console_geometry().width != plan.geometry.width
                || session.console_geometry().height != plan.geometry.height
            {
                return Err(FsError::Busy);
            }
            execute_plan(&mut session, &self.mode, open, plan, reservation).await
        })
    }
}
