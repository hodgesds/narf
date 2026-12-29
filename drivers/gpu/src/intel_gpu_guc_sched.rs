// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.
// Modified 2026-12-26: separate Intel CPU backing from requester DMA addresses.

//! Owned GuC scheduling for kernel GGTT/PPGTT and nonsecure userspace work.
//!
//! Linux reference: ~/git/linux b90c984d615e8ce2af96f5b1411a962d83fed2ad,
//! MIT xe_guc_submit.c, xe_lrc.c, xe_guc_ads.c and their ABI headers.
//! Scheduling acknowledgments are not job completion. The completion fence
//! signals at the GPU breadcrumb, as in Linux xe (the ring's post-sync seqno
//! store is the fence) and i915 (HWSP breadcrumb seqno): the batch and its
//! flush have passed once every lane's breadcrumb is observed. Retirement
//! additionally requires the exact saved ring head after deregistration and
//! the final TLB ACK; state capture, backing reclamation and the user
//! context's busy gate all stay at retirement, so signalling early admits no
//! reuse of the context, its saved state or its tables.

use crate::intel_gpu_error::{Capture, ContextInfo, ContextPhase, Contexts, Reason, Report};
use crate::{
    intel_gpu_aux::MmioWindow,
    intel_gpu_context::{ContextError, ContextSeed},
    intel_gpu_engine::{Engine, EngineSet, BREADCRUMB, REGS},
    intel_gpu_exec::ResidentBatch,
    intel_gpu_fence::{CompletionFence, JobError},
    intel_gpu_gt::GtPlatform,
    intel_gpu_guc::GuCMessage,
    intel_gpu_guc_boot::BootAllocator,
    intel_gpu_guc_transport::{TransportError, XeLpgTransport},
    intel_gpu_rcs::{GpuBacking, SubmitError},
};
use alloc::vec::Vec;
use core::{
    mem::ManuallyDrop,
    sync::atomic::{fence, Ordering},
};

const TIMEOUT: u64 = 5_000_000_000;
#[path = "intel_gpu_job_timeout.rs"]
mod job_timeout;
#[path = "intel_gpu_parallel.rs"]
mod parallel;
const MAX_CONTEXTS: usize = 64;
pub use crate::intel_gpu_slpc::SlpcState;
use crate::intel_gpu_slpc::{FrequencyRange, Limits, PowerProfile, Slpc, SlpcError, Status};

/// Firmware context identities are reusable after deregistration. Request
/// stamps are independent, so a prior TLB ACK/breadcrumb cannot complete a
/// new incarnation. The final TLB ACK is our reclamation/reuse barrier.
struct Identities {
    used: u64,
    next_id: u16,
    next_stamp: u32,
}
impl Identities {
    const fn new() -> Self {
        Self {
            used: 0,
            next_id: 1,
            next_stamp: 1,
        }
    }
    fn candidate(&self, live: impl Fn(u32) -> bool) -> Result<(u16, u32), SchedulingError> {
        self.candidate_width(1, live)
    }
    fn candidate_width(
        &self,
        width: u16,
        live: impl Fn(u32) -> bool,
    ) -> Result<(u16, u32), SchedulingError> {
        let id = (0..64)
            .map(|n| (self.next_id - 1 + n) % 64 + 1)
            .find(|id| {
                (1..=4).contains(&width)
                    && *id + width - 1 <= 64
                    && (0..width).all(|lane| self.used & (1u64 << (*id + lane - 1)) == 0)
            })
            .ok_or(SchedulingError::Full)?;
        let mut stamp = self.next_stamp;
        while live(stamp) {
            stamp = ((stamp + 1) & 0x7fffffff).max(1);
        }
        Ok((id, stamp))
    }
    fn claim(&mut self, id: u16, stamp: u32) {
        self.used |= 1u64 << (id - 1);
        self.next_id = id % 64 + 1;
        self.next_stamp = ((stamp + 1) & 0x7fffffff).max(1);
    }
    fn retire(&mut self, id: u16) {
        self.used &= !(1u64 << (id - 1));
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum SchedulingError {
    State,
    Busy,
    Full,
    Allocation(SubmitError),
    Address,
    Cache,
    Residency(narf_filesystem::FsError),
    Output(narf_filesystem::InstallFdError),
    Defaults(ContextError),
    Protocol,
    Timeout,
    Transport(TransportError),
    Slpc(SlpcError),
}

/// `SchedulingError::Protocol`, naming the rejecting site and any offending
/// values on the console. A protocol error always loses the GT, so this runs
/// on the fatal path alone and perturbs nothing that is still scheduling.
macro_rules! protocol {
    () => {
        $crate::intel_gpu_guc_sched::SchedulingError::protocol(file!(), line!(), format_args!(""))
    };
    ($($arg:tt)+) => {
        $crate::intel_gpu_guc_sched::SchedulingError::protocol(
            file!(),
            line!(),
            format_args!($($arg)+),
        )
    };
}
pub(crate) use protocol;

impl SchedulingError {
    #[cold]
    pub(crate) fn protocol(file: &str, line: u32, detail: core::fmt::Arguments<'_>) -> Self {
        use core::fmt::Write as _;
        let _ = writeln!(
            narf_console::Writer,
            "intel-guc: protocol violation at {file}:{line} {detail}"
        );
        Self::Protocol
    }
}

#[derive(Copy, Clone, Debug)]
pub(crate) struct EngineAds {
    pub golden: u32,
    pub bytes: u32,
    pub hwsp: u32,
}

/// Indexed by `Engine::index`; exactly the scheduler's engines are present.
#[derive(Copy, Clone, Debug)]
pub(crate) struct SchedulingAds {
    pub engines: [Option<EngineAds>; Engine::COUNT],
    pub reset_policy: Option<crate::intel_gpu_reset_policy::ResetPolicy>,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum Phase {
    Invalidate,
    Invalidating,
    Register,
    Policy,
    Enable,
    Enabling,
    Dispatch,
    Running,
    Disable,
    Disabling,
    Deregister,
    Deregistering,
    RetireInvalidate,
    RetireInvalidating,
}

/// Engines prime in `Engine::ALL` order; one engine's golden image is
/// published before the next engine's seed is admitted.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum Defaults {
    Empty,
    Seed(Engine, u16),
    Switch(Engine, u16),
    Next(Engine),
    Ready,
}

struct Context<B: GpuBacking> {
    /// Class-compatible template; virtual scheduling does not pin this engine.
    engine: Engine,
    placements: EngineSet,
    id: u16,
    stamp: u32,
    image: B,
    ring: B,
    phase: Phase,
    deadline: u64,
    runtime: job_timeout::Runtime,
    fence: narf_lib::tcb_arena::TcbArc<CompletionFence>,
    resident: Option<ResidentBatch>,
    user: Option<crate::intel_gpu_user::UserJob>,
    tail: u32,
    /// The GPU runtime budget expired: the user job is being taken off
    /// the engine (Linux guc_exec_queue_timedout_job).
    timed_out: bool,
    /// GuC reset the engine under this context (CONTEXT_RESET_NOTIFICATION).
    reset: bool,
    /// Long-running context explicitly killed on queue teardown (`ban`).
    killed: bool,
    primary_finished: bool,
    parallel: Option<parallel::Group<B>>,
    /// The SCHEDULING_PRIORITY GuC last accepted for this registration:
    /// none until the Policy request is queued.
    sent_priority: Option<u32>,
}

impl<B: GpuBacking> Context<B> {
    fn backings(&self) -> impl Iterator<Item = &B> {
        [&self.image, &self.ring]
            .into_iter()
            .chain(self.parallel.iter().flat_map(|group| group.backings()))
    }
    fn width(&self) -> usize {
        self.parallel.as_ref().map_or(1, parallel::Group::width)
    }
    fn all_finished(&self) -> bool {
        self.image.read32(BREADCRUMB) == self.stamp
            && self.image.read32(REGS + 5 * 4) & 0x1ffffc == self.tail
            && self.parallel.as_ref().is_none_or(|group| {
                group.join_complete(self.stamp) == Ok(true)
                    && group.children.iter().all(|lane| {
                        lane.image.read32(BREADCRUMB) == self.stamp
                            && lane.image.read32(REGS + 5 * 4) & 0x1ffffc == lane.tail
                    })
            })
    }
    fn child_diagnostics(&self) -> impl Iterator<Item = ContextInfo> + '_ {
        let primary = self.diagnostic();
        self.parallel.iter().flat_map(move |group| {
            group.children.iter().enumerate().map(move |(index, lane)| {
                let mut info = primary;
                info.id = self.id + index as u16 + 1;
                info.engine =
                    job_timeout::observed_engine(&lane.image, self.stamp, lane.placements)
                        .ok()
                        .flatten();
                info.placements = lane.placements;
                info.timed_out = self.timed_out && group.timeout_lanes & (1 << (index + 1)) != 0;
                info.reset = self.reset && group.reset_lanes & (1 << (index + 1)) != 0;
                info.observed_runtime_ticks = lane.runtime.diagnostic_ticks();
                info
            })
        })
    }
    fn owns_engine(&self, engine: Engine) -> bool {
        self.placements.contains(engine)
            || self.parallel.as_ref().is_some_and(|group| {
                group
                    .children
                    .iter()
                    .any(|lane| lane.placements.contains(engine))
            })
    }
    fn diagnostic(&self) -> ContextInfo {
        let mut info = self.software_diagnostic();
        info.engine = job_timeout::observed_engine(&self.image, self.stamp, self.placements)
            .ok()
            .flatten();
        info
    }
    fn software_diagnostic(&self) -> ContextInfo {
        ContextInfo {
            engine: None,
            placements: self.placements,
            id: self.id,
            request_stamp: self.stamp,
            phase: match self.phase {
                Phase::Invalidate => ContextPhase::Invalidate,
                Phase::Invalidating => ContextPhase::Invalidating,
                Phase::Register => ContextPhase::Register,
                Phase::Policy => ContextPhase::Policy,
                Phase::Enable => ContextPhase::Enable,
                Phase::Enabling => ContextPhase::Enabling,
                Phase::Dispatch => ContextPhase::Enabling,
                Phase::Running => ContextPhase::Running,
                Phase::Disable => ContextPhase::Disable,
                Phase::Disabling => ContextPhase::Disabling,
                Phase::Deregister => ContextPhase::Deregister,
                Phase::Deregistering => ContextPhase::Deregistering,
                Phase::RetireInvalidate => ContextPhase::RetireInvalidate,
                Phase::RetireInvalidating => ContextPhase::RetireInvalidating,
            },
            timed_out: self.timed_out
                && self
                    .parallel
                    .as_ref()
                    .is_none_or(|g| g.timeout_lanes & 1 != 0),
            reset: self.reset
                && self
                    .parallel
                    .as_ref()
                    .is_none_or(|g| g.reset_lanes & 1 != 0),
            observed_runtime_ticks: self.runtime.diagnostic_ticks(),
        }
    }
}

struct EngineState<B: GpuBacking> {
    engine: Engine,
    hwsp: B,
    golden: B,
    /// GPU execution progress, independent of CT traffic and queue admission.
    last_progress: Option<u64>,
}

fn state_of<B: GpuBacking>(engines: &[EngineState<B>], engine: Engine) -> &EngineState<B> {
    engines
        .iter()
        .find(|state| state.engine == engine)
        .expect("scheduler engine")
}

struct Resources<A: BootAllocator> {
    allocator: A,
    engines: Vec<EngineState<A::Backing>>,
    contexts: Vec<Context<A::Backing>>,
    seed_image: Option<A::Backing>,
    seed_id: Option<u16>,
    defaults_completion: Option<narf_lib::tcb_arena::TcbArc<CompletionFence>>,
    /// SLPC shared data; GuC may reach it until a proven reset.
    slpc: Option<A::Backing>,
}

pub(crate) struct GuCScheduler<A: BootAllocator> {
    resources: ManuallyDrop<Resources<A>>,
    platform: GtPlatform,
    identities: Identities,
    published: bool,
    lost: bool,
    released: bool,
    defaults: Defaults,
    pristine: bool,
    epoch: u64,
    /// A user job ran under `epoch`; its identity can no longer change.
    user_submitted: bool,
    slpc: Slpc,
    pub(crate) huc: crate::intel_gpu_huc::Auth,
    engines: EngineSet,
    /// Default CCS state commands, captured with the render seed's fuses.
    disable_wmtp: bool,
    /// Captured only on an actual failure, before disable can provoke reset.
    pending_error: Option<Report>,
    reset_policy: Option<crate::intel_gpu_reset_policy::ResetPolicy>,
    /// The MTL/Arrow standalone media GT (GT1): VCS/VECS only, no RCS0.
    media_gt: bool,
    /// Shared-GGTT TLB invalidation of this GuC over this CT
    /// (xe_guc_tlb_inval.c::send_tlb_inval_ggtt with submission enabled).
    ggtt: crate::intel_gpu_ggtt_tlb::Inval,
    /// Opt-in GuC error capture: the preallocated manual node and the
    /// pending STATE_CAPTURE_NOTIFICATION (xe_guc_capture.c).
    error_capture: Option<ErrorCapture>,
    /// GPU page faults of a USM device under `narf.intel.svm=1`
    /// (`xe_guc_pagefault.c`); primary GT only.
    faults: Option<Faults>,
}

/// This GuC's end of the device's page-fault service: decoded faults go to
/// `usm`, and its resolutions come back to be written into the running jobs'
/// tables before the GuC is answered.
struct Faults {
    usm: narf_lib::tcb_arena::TcbArc<crate::intel_gpu_xe_usm::Usm>,
    /// The PPGTT invalidation the replies in it wait for.
    inval: Option<FaultInval>,
    /// `PAGE_FAULT_RES_DESC` replies due, in order (CT full keeps them).
    replies: alloc::collections::VecDeque<crate::intel_gpu_xe_usm::Reply>,
}

/// One `send_tlb_inval_ppgtt` covering jobs the fault service rebound.
struct FaultInval {
    seqno: u32,
    payload: Vec<u32>,
    /// Queued on the CT; its deadline (`tlb_inval_timeout_delay`).
    sent: Option<u64>,
    /// Released once TLB_INVALIDATION_DONE names `seqno`.
    replies: Vec<crate::intel_gpu_xe_usm::Reply>,
}

struct ErrorCapture {
    family: crate::intel_gpu_error::capture::Family,
    node: crate::intel_gpu_error::capture::Node,
    /// Context and engine of the last manual capture.
    manual: Option<(u16, Engine)>,
    notified: bool,
    nospace: u32,
}

/// The one register read the timeout capture admits: current GT forcewake
/// request, render wake and the GuC forcewake ACK, then the register itself.
fn forcewake_read(mmio: &impl MmioWindow, platform: GtPlatform, offset: u64) -> Option<u32> {
    let request = mmio.read32(0xa188);
    let render = mmio.read32(0xd84);
    let ack = mmio.read32(platform.guc_forcewake_ack()?);
    if request == u32::MAX
        || render == u32::MAX
        || ack == u32::MAX
        || request & 1 == 0
        || render & 1 == 0
        || ack & 1 == 0
    {
        return None;
    }
    // Access is proven by the forcewake request and acknowledgements just
    // read, which cannot be all-ones on a live function. The captured
    // register itself can be: RING_HWSTAM and RING_IMR are ~0 after
    // xe_hw_engine_enable_ring, so its value is reported as read, as
    // xe_engine_manual_capture does.
    Some(mmio.read32(offset))
}

impl<A: BootAllocator> GuCScheduler<A> {
    pub(crate) fn allocate(
        allocator: A,
        platform: GtPlatform,
        engines: EngineSet,
    ) -> Result<Self, SchedulingError> {
        if !engines.contains(Engine::Rcs0)
            || (!platform.is_xe2() && engines.contains(Engine::Bcs8))
            || (!platform.is_gen12() && engines.iter().any(|engine| engine.is_media()))
        {
            return Err(SchedulingError::State);
        }
        Self::allocate_engines(allocator, platform, engines, false)
    }

    /// Scheduler of the MTL/Arrow standalone media GuC. Linux builds its
    /// engine list from the media fuses (xe_hw_engine.c::read_media_fuses) and
    /// never reads HWCONFIG on GT1; every engine is a present VCS/VECS, plus
    /// GSCCS0 when GSC firmware is available (check_gsc_availability).
    pub(crate) fn allocate_media(
        allocator: A,
        platform: GtPlatform,
        engines: EngineSet,
    ) -> Result<Self, SchedulingError> {
        if !crate::intel_gpu_gt::media::profile_eligible(platform)
            || !engines.iter().any(|engine| engine.is_media())
            || engines
                .iter()
                .any(|engine| !engine.is_media() && !engine.is_gsc())
        {
            return Err(SchedulingError::State);
        }
        Self::allocate_engines(allocator, platform, engines, true)
    }

    fn allocate_engines(
        mut allocator: A,
        platform: GtPlatform,
        engines: EngineSet,
        media_gt: bool,
    ) -> Result<Self, SchedulingError> {
        let mut owned: Vec<A::Backing> = Vec::new();
        let release = |allocator: &mut A, owned: Vec<A::Backing>| {
            for backing in owned.into_iter().rev() {
                allocator.free(backing);
            }
        };
        for engine in engines.iter() {
            for pages in [1, engine.lrc_pages(platform)] {
                let backing = match allocator.alloc(pages) {
                    Ok(b) => b,
                    Err(e) => {
                        release(&mut allocator, owned);
                        return Err(SchedulingError::Allocation(e));
                    }
                };
                let error = if !valid(&backing) || backing.size_pages() != pages {
                    Some(SchedulingError::Address)
                } else if !backing.coherent_for_device() {
                    Some(SchedulingError::Cache)
                } else if owned.iter().any(|old| overlap(old, &backing)) {
                    Some(SchedulingError::Address)
                } else {
                    None
                };
                owned.push(backing);
                if let Some(error) = error {
                    release(&mut allocator, owned);
                    return Err(error);
                }
            }
        }
        for backing in &owned {
            backing.zero_fill();
            if allocator.sync_for_device(backing).is_err() {
                release(&mut allocator, owned);
                return Err(SchedulingError::Cache);
            }
        }
        let mut states = Vec::new();
        let mut owned = owned.into_iter();
        for engine in engines.iter() {
            let (hwsp, golden) = (owned.next().expect("HWS"), owned.next().expect("golden"));
            states.push(EngineState {
                engine,
                hwsp,
                golden,
                last_progress: None,
            });
        }
        Ok(Self {
            epoch: crate::intel_gpu_user::next_epoch(),
            resources: ManuallyDrop::new(Resources {
                allocator,
                engines: states,
                contexts: Vec::new(),
                seed_image: None,
                seed_id: None,
                defaults_completion: None,
                slpc: None,
            }),
            platform,
            identities: Identities::new(),
            published: false,
            lost: false,
            released: false,
            defaults: Defaults::Empty,
            pristine: true,
            user_submitted: false,
            slpc: Slpc::new(),
            huc: crate::intel_gpu_huc::Auth::new(),
            engines,
            disable_wmtp: false,
            pending_error: None,
            reset_policy: None,
            media_gt,
            ggtt: crate::intel_gpu_ggtt_tlb::Inval::new(),
            error_capture: None,
            faults: None,
        })
    }

    pub(crate) fn ads(&self) -> SchedulingAds {
        let mut engines = [None; Engine::COUNT];
        for state in &self.resources.engines {
            engines[state.engine.index()] = Some(EngineAds {
                golden: state.golden.ggtt_offset(),
                bytes: state.golden.size_pages() * 4096,
                hwsp: state.hwsp.ggtt_offset(),
            });
        }
        SchedulingAds {
            engines,
            reset_policy: self.reset_policy,
        }
    }

    /// Freeze the applied engine policy and nonterminated MCR steering before
    /// any context runs. The exact physical inventory also owns the ADS saves.
    pub(crate) fn set_reset_policy(
        &mut self,
        policy: crate::intel_gpu_reset_policy::ResetPolicy,
    ) -> Result<(), SchedulingError> {
        if !self.pristine || !self.resources.contexts.is_empty() || self.reset_policy.is_some() {
            return Err(SchedulingError::State);
        }
        if !policy.matches(self.platform, self.engines) {
            return Err(SchedulingError::Address);
        }
        self.reset_policy = Some(policy);
        Ok(())
    }

    pub(crate) fn engines(&self) -> EngineSet {
        self.engines
    }

    pub(crate) fn diagnostic_contexts(&self) -> Contexts {
        let mut contexts = Contexts::new(self.resources.contexts.iter().map(Context::width).sum());
        // Guilty/reset contexts precede innocent queued contexts if capped.
        for context in self
            .resources
            .contexts
            .iter()
            .filter(|c| c.timed_out || c.reset)
            .chain(
                self.resources
                    .contexts
                    .iter()
                    .filter(|c| !c.timed_out && !c.reset),
            )
            .take(crate::intel_gpu_error::MAX_CONTEXTS)
        {
            contexts.push(context.diagnostic());
            for child in context.child_diagnostics() {
                contexts.push(child);
            }
        }
        contexts
    }

    /// Allocation-free owned views; metadata here is host-only and never
    /// reads a restore receipt. The caller supplies the same sticky current
    /// authority to each bounded raw copy. Return the full retained lane
    /// count even if authority ends or the destination truncates the views.
    pub(crate) fn diagnostic_backings(
        &self,
        access: &mut dyn FnMut() -> bool,
        mut visit: impl FnMut(
            ContextInfo,
            u16,
            u8,
            &dyn GpuBacking,
            &dyn GpuBacking,
            Option<&dyn GpuBacking>,
            &mut dyn FnMut() -> bool,
        ),
    ) -> usize {
        let total = self.resources.contexts.iter().map(Context::width).sum();
        for guilty in [true, false] {
            for context in self
                .resources
                .contexts
                .iter()
                .filter(|context| (context.timed_out || context.reset) == guilty)
            {
                if !access() {
                    return total;
                }
                let primary = context.software_diagnostic();
                visit(
                    primary,
                    context.id,
                    0,
                    &context.image,
                    &context.ring,
                    context
                        .parallel
                        .as_ref()
                        .map(|group| &group.scratch as &dyn GpuBacking),
                    access,
                );
                if let Some(group) = &context.parallel {
                    for (index, lane) in group.children.iter().enumerate() {
                        if !access() {
                            return total;
                        }
                        let mut info = primary;
                        info.id = context.id + index as u16 + 1;
                        info.placements = lane.placements;
                        info.timed_out =
                            context.timed_out && group.timeout_lanes & (1 << (index + 1)) != 0;
                        info.reset = context.reset && group.reset_lanes & (1 << (index + 1)) != 0;
                        info.observed_runtime_ticks = lane.runtime.diagnostic_ticks();
                        visit(
                            info,
                            context.id,
                            index as u8 + 1,
                            &lane.image,
                            &lane.ring,
                            None,
                            access,
                        );
                    }
                }
            }
        }
        total
    }

    /// Source-live policy sampled once before any new raw diagnostic bundle.
    /// NARF conservatively protects the whole shared bundle if any retained
    /// compatibility context is protected; no namespace lookup or allocation.
    pub(crate) fn diagnostic_protected(&self) -> bool {
        self.resources.contexts.iter().any(|context| {
            context
                .user
                .as_ref()
                .is_some_and(|user| user.diagnostic_protected())
        })
    }

    /// Each retained submission owns one immutable VM, shared by its lanes.
    /// Count from host ownership even when capture stops on authority loss.
    pub(crate) fn diagnostic_vms(
        &self,
        access: &mut dyn FnMut() -> bool,
        mut visit: impl FnMut(u16, u32, &ResidentBatch, &mut dyn FnMut() -> bool),
    ) -> usize {
        let total = self
            .resources
            .contexts
            .iter()
            .filter(|context| context.resident.is_some())
            .count();
        for guilty in [true, false] {
            for context in self
                .resources
                .contexts
                .iter()
                .filter(|context| (context.timed_out || context.reset) == guilty)
            {
                if let Some(batch) = &context.resident {
                    if !access() {
                        return total;
                    }
                    visit(context.id, context.stamp, batch, access);
                }
            }
        }
        total
    }

    pub(crate) fn take_error_report(&mut self) -> Option<Report> {
        self.pending_error.take()
    }

    /// Opt-in GuC error capture, before any context exists. Allocation is
    /// fallible and optional: without it there is no manual fallback.
    pub(crate) fn enable_error_capture(
        &mut self,
        family: crate::intel_gpu_error::capture::Family,
        max_regs: usize,
    ) -> Result<(), SchedulingError> {
        if !self.pristine || !self.resources.contexts.is_empty() || self.error_capture.is_some() {
            return Err(SchedulingError::State);
        }
        let node = crate::intel_gpu_error::capture::Node::new(max_regs)
            .map_err(|_| SchedulingError::Allocation(SubmitError::OutOfMemory))?;
        self.error_capture = Some(ErrorCapture {
            family,
            node,
            manual: None,
            notified: false,
            nospace: 0,
        });
        Ok(())
    }

    /// A STATE_CAPTURE_NOTIFICATION arrived since the last call.
    pub(crate) fn take_capture_notification(&mut self) -> bool {
        self.error_capture
            .as_mut()
            .is_some_and(|capture| core::mem::take(&mut capture.notified))
    }

    /// G2H STATE_CAPTURE_NOTIFICATIONs that reported no space.
    pub(crate) fn capture_nospace(&self) -> u32 {
        self.error_capture
            .as_ref()
            .map_or(0, |capture| capture.nospace)
    }

    /// The manual node captured at `id`'s timeout, with its engine.
    pub(crate) fn manual_capture(
        &self,
        id: u16,
    ) -> Option<(&crate::intel_gpu_error::capture::Node, Engine)> {
        let capture = self.error_capture.as_ref()?;
        let (owner, engine) = capture.manual?;
        (owner == id).then_some((&capture.node, engine))
    }

    /// xe_guc_exec_queue_snapshot_capture and xe_sched_job_snapshot_capture
    /// facts of the first guilty context. All are host-owned except the
    /// parallel workqueue, read only from coherent memory under `access`.
    pub(crate) fn capture_queue(
        &self,
        access: &mut dyn FnMut() -> bool,
    ) -> Option<crate::intel_gpu_error::capture::Queue> {
        use crate::intel_gpu_error::capture::{Queue, Wq, QUEUE_LANES, WQ_ENTRIES};
        let context = self
            .resources
            .contexts
            .iter()
            .find(|context| context.timed_out || context.reset)?;
        let (priority, timeslice_us, low_latency) = context
            .user
            .as_ref()
            .map_or((3, 1000, false), |user| user.policy());
        let mut batches = [0; QUEUE_LANES];
        let mut batch_count = 0;
        if let Some(batch) = &context.resident {
            for address in batch.diagnostic_batches().take(QUEUE_LANES) {
                batches[batch_count] = address;
                batch_count += 1;
            }
        }
        let wq = context.parallel.as_ref().and_then(|group| {
            let scratch = &group.scratch;
            if !scratch.coherent_for_device() || scratch.size_pages() != 1 || !access() {
                return None;
            }
            fence(Ordering::Acquire);
            let mut wq = Wq {
                head: scratch.read32(0),
                tail: scratch.read32(4),
                status: scratch.read32(12),
                internal_tail: (group.width() as u32 + 3) * 4,
                entries: [0; WQ_ENTRIES],
                count: 0,
            };
            // guc_exec_queue_wq_snapshot_capture over NARF's 1 KiB queue.
            let mut at = wq.head;
            while at != wq.tail && at < 1024 && usize::from(wq.count) < WQ_ENTRIES {
                wq.entries[usize::from(wq.count)] = scratch.read32(1024 + u64::from(at & !3));
                wq.count += 1;
                at = (at + 4) % 1024;
            }
            access().then_some(wq)
        });
        Some(Queue {
            id: context.id,
            lrca: context.image.ggtt_offset(),
            engine: context.engine,
            placements: context.placements,
            logical_mask: self.engines.logical_mask(context.placements).unwrap_or(0),
            width: context.width() as u8,
            stamp: context.stamp,
            kernel: context.user.is_none(),
            priority,
            timeslice_us,
            low_latency,
            phase: context.software_diagnostic().phase,
            timed_out: context.timed_out,
            reset: context.reset,
            batches,
            batch_count: batch_count as u8,
            wq,
            process: context
                .user
                .as_ref()
                .and_then(crate::intel_gpu_user::UserJob::owner),
            snapshot_time: Some(crate::intel_gpu_error::wall_snapshot()),
        })
    }

    pub(crate) fn enable_engine(&mut self, mmio: &impl MmioWindow) -> Result<(), SchedulingError> {
        if self.published || self.lost {
            return Err(SchedulingError::State);
        }
        if self
            .engines
            .iter()
            .any(|e| mmio.read32(u64::from(e.base()) + 0x8c) == u32::MAX)
        {
            return Err(protocol!());
        }
        // xe_hw_engine_enable_ring: render-well and GT wake are held by GuCGt.
        self.published = true;
        for state in &self.resources.engines {
            crate::intel_gpu_engine::enable_ring(
                mmio,
                state.engine,
                self.platform,
                state.hwsp.ggtt_offset(),
            );
        }
        Ok(())
    }

    /// Execute only an owned kernel probe. No user commands, PPGTT, external
    /// addresses or arbitrary instructions enter this bring-up API.
    pub(crate) fn submit_probe(
        &mut self,
        now: u64,
    ) -> Result<(u16, narf_lib::tcb_arena::TcbArc<CompletionFence>), SchedulingError> {
        self.admit()?;
        if !self.engines.contains(Engine::Rcs0) {
            return Err(SchedulingError::State);
        }
        self.submit(now, Engine::Rcs0, None, None)
    }

    fn admit(&self) -> Result<(), SchedulingError> {
        if matches!(
            self.defaults,
            Defaults::Seed(..) | Defaults::Switch(..) | Defaults::Next(_)
        ) {
            return Err(SchedulingError::Busy);
        }
        Ok(())
    }

    pub(crate) fn defaults_ready(&self) -> bool {
        self.defaults == Defaults::Ready && !self.lost
    }

    pub(crate) fn user_epoch(&self) -> Option<u64> {
        (self.published && self.defaults_ready()).then_some(self.epoch)
    }

    pub(crate) fn slpc(&self) -> SlpcState {
        self.slpc.state()
    }

    pub(crate) fn slpc_status(&self) -> Option<Status> {
        self.slpc.status()
    }

    pub(crate) fn lift_mert_cap(&mut self, now: u64) -> Result<(), SchedulingError> {
        self.slpc.lift_mert_cap(now).map_err(SchedulingError::Slpc)
    }

    pub(crate) fn slpc_frequency_range(
        &mut self,
        range: FrequencyRange,
        now: u64,
    ) -> Result<(), SchedulingError> {
        self.slpc
            .set_range(range, now)
            .map_err(SchedulingError::Slpc)
    }

    pub(crate) fn slpc_power_profile(
        &mut self,
        profile: PowerProfile,
        now: u64,
    ) -> Result<(), SchedulingError> {
        self.slpc
            .set_profile(profile, now)
            .map_err(SchedulingError::Slpc)
    }

    /// xe_guc_pc_start: zero the 8 KiB shared data, publish its size and
    /// request SLPC_EVENT_RESET. Completion is observed in `poll`.
    pub(crate) fn begin_slpc<M: MmioWindow>(
        &mut self,
        ct: &mut XeLpgTransport<M, A>,
        limits: Limits,
        now: u64,
    ) -> Result<(), SchedulingError> {
        if !self.published || self.lost || self.slpc.state() != SlpcState::Off {
            return Err(SchedulingError::State);
        }
        // Validate the absolute deadline before exposing any allocation.
        now.checked_add(1_005_000_000)
            .ok_or(SchedulingError::Timeout)?;
        let r = &mut *self.resources;
        let shared = r.allocator.alloc(2).map_err(SchedulingError::Allocation)?;
        let clashes = r
            .engines
            .iter()
            .flat_map(|e| [&e.hwsp, &e.golden])
            .chain(r.seed_image.iter())
            .chain(r.contexts.iter().flat_map(|c| [&c.image, &c.ring]))
            .any(|old| overlap(old, &shared));
        if !valid(&shared) || shared.size_pages() != 2 || clashes {
            r.allocator.free(shared);
            return Err(SchedulingError::Address);
        }
        if !shared.coherent_for_device() {
            r.allocator.free(shared);
            return Err(SchedulingError::Cache);
        }
        shared.zero_fill();
        shared.write32(0, 8192);
        if r.allocator.sync_for_device(&shared).is_err() {
            r.allocator.free(shared);
            return Err(SchedulingError::Cache);
        }
        let address = shared.ggtt_offset();
        // GuC never saw the address if the request is refused.
        if let Err(error) = ct.send(
            crate::intel_gpu_slpc::RESET_FENCE,
            0x3003,
            0,
            &[2, address, 0],
            true,
        ) {
            r.allocator.free(shared);
            return Err(SchedulingError::Transport(error));
        }
        r.slpc = Some(shared);
        self.slpc
            .start(limits, now, self.platform, self.media_gt)
            .map_err(SchedulingError::Slpc)?;
        Ok(())
    }

    /// Hand RC6 back to the host before a stop (xe_guc_pc_gucrc_disable's
    /// H2G); true when SETUP_PC_GUCRC(GUCRC_HOST_CONTROL) was queued.
    pub(crate) fn release_gucrc<M: MmioWindow>(&mut self, ct: &mut XeLpgTransport<M, A>) -> bool {
        self.slpc.release_gucrc(ct)
    }

    fn progress_slpc<M: MmioWindow>(
        &mut self,
        ct: &mut XeLpgTransport<M, A>,
        now: u64,
    ) -> Result<(), SchedulingError> {
        let r = &mut *self.resources;
        if let Some(shared) = r.slpc.as_ref() {
            self.slpc
                .progress(ct, &mut r.allocator, shared, now)
                .map_err(SchedulingError::Transport)?;
        }
        Ok(())
    }

    /// No firmware context is registered, in flight or retiring.
    pub(crate) fn idle(&self) -> bool {
        self.defaults_ready() && self.retired()
    }

    /// Every submitted context has retired: disabled, deregistered, its
    /// retire invalidation acknowledged and its backing reclaimed. A job's
    /// fence signals earlier, at its breadcrumb, so a signalled fence does
    /// not imply this. Unlike [`Self::idle`], it holds before priming.
    pub(crate) fn retired(&self) -> bool {
        self.resources.contexts.is_empty()
    }

    /// Continue the user epoch of a previous scheduler that stopped cleanly
    /// while idle: every user context then holds a complete saved image, so
    /// it is not a lost context. Refused once this scheduler ran user work.
    pub(crate) fn adopt_epoch(&mut self, epoch: u64) -> Result<(), SchedulingError> {
        if self.user_submitted || epoch == 0 {
            return Err(SchedulingError::State);
        }
        self.epoch = epoch;
        Ok(())
    }

    pub(crate) fn submit_user(
        &mut self,
        now: u64,
        context: narf_lib::tcb_arena::TcbArc<crate::intel_gpu_user::UserContext>,
        batch: crate::intel_gpu_user::UserBatch,
        output: Option<&crate::intel_gpu_user::UserOutput<'_>>,
    ) -> Result<(u16, narf_lib::tcb_arena::TcbArc<CompletionFence>), SchedulingError> {
        if self.user_epoch().is_none() || batch.0.platform() != Some(self.platform) {
            return Err(SchedulingError::State);
        }
        let engine = context.engine();
        let placements = context.placements();
        // GSCCS0 is reserved for the kernel (xe_hw_engine_is_reserved).
        if engine.reserved() || placements.iter().any(Engine::reserved) {
            return Err(SchedulingError::State);
        }
        if context.parallel().map(|lanes| lanes.len() - 1) != batch.0.parallel().map(<[_]>::len) {
            return Err(SchedulingError::State);
        }
        if let Some(lanes) = context.parallel_placements() {
            let first = self
                .engines
                .logical_mask(lanes[0])
                .ok_or(SchedulingError::State)?;
            if lanes.iter().enumerate().any(|(index, lane)| {
                Some(first << index) != self.engines.logical_mask(*lane)
                    || lane.iter().any(|candidate| {
                        candidate.xe_class() != engine.xe_class()
                            || candidate.lrc_pages(self.platform) != engine.lrc_pages(self.platform)
                    })
            }) {
                return Err(SchedulingError::State);
            }
        }
        if self.engines.logical_mask(placements).is_none()
            || placements.iter().any(|candidate| {
                candidate.lrc_pages(self.platform) != engine.lrc_pages(self.platform)
            })
        {
            return Err(SchedulingError::State);
        }
        let claim = crate::intel_gpu_user::UserContext::claim(
            &context,
            self.epoch,
            engine.lrc_pages(self.platform),
        )
        .map_err(SchedulingError::Residency)?;
        self.user_submitted = true;
        self.submit_inner(now, engine, Some(batch.0), None, Some(claim), output)
    }

    pub(crate) fn can_prime(&self) -> bool {
        self.published
            && !self.lost
            && self.pristine
            && self.defaults == Defaults::Empty
            && self.resources.contexts.is_empty()
    }

    pub(crate) fn begin_defaults(
        &mut self,
        seed: ContextSeed,
        now: u64,
    ) -> Result<narf_lib::tcb_arena::TcbArc<CompletionFence>, SchedulingError> {
        if !self.can_prime() {
            return Err(SchedulingError::Busy);
        }
        if self.media_gt {
            return Err(SchedulingError::State);
        }
        self.disable_wmtp = seed.disable_wmtp;
        let (id, _) = self.submit(now, Engine::Rcs0, None, Some(seed.commands()))?;
        let completion = narf_lib::tcb_arena::TcbArc::new(CompletionFence::new());
        self.resources.defaults_completion = Some(completion.clone());
        self.defaults = Defaults::Seed(Engine::Rcs0, id);
        Ok(completion)
    }

    /// Record the media GT's default LRCs (xe_gt.c::xe_gt_record_default_lrcs
    /// on GT1): each present VCS/VECS runs its WA job, a different context
    /// then switches it out, and the retired image becomes the golden state,
    /// in `Engine::ALL` order. The media 13.00 WA job is empty (`media_seed`).
    pub(crate) fn begin_media_defaults(
        &mut self,
        now: u64,
    ) -> Result<narf_lib::tcb_arena::TcbArc<CompletionFence>, SchedulingError> {
        if !self.media_gt {
            return Err(SchedulingError::State);
        }
        if !self.can_prime() {
            return Err(SchedulingError::Busy);
        }
        let first = self.engines.iter().next().ok_or(SchedulingError::State)?;
        let seed = crate::intel_gpu_engine::media_seed(self.platform);
        let (id, _) = self.submit(now, first, None, Some(seed))?;
        let completion = narf_lib::tcb_arena::TcbArc::new(CompletionFence::new());
        self.resources.defaults_completion = Some(completion.clone());
        self.defaults = Defaults::Seed(first, id);
        Ok(completion)
    }

    /// One GSC kernel job on GSCCS0 (xe_gsc_submit.c::xe_gsc_pkt_submit_kernel
    /// and xe_gsc.c::emit_gsc_upload on `gsc->q`: EXEC_QUEUE_FLAG_KERNEL, no
    /// VM, GGTT addresses). Only the two GSC instruction shapes the GSC worker
    /// emits are admitted: an 8-dword GSC_HECI_CMD_PKT or a 4-dword
    /// GSC_FW_LOAD. As NARF does for every owned kernel job, the commands run
    /// inline in the context ring ahead of the MI_FLUSH_DW breadcrumb, where
    /// Linux places them in an xe_bb behind MI_BATCH_BUFFER_START (GGTT).
    pub(crate) fn submit_gsc(
        &mut self,
        now: u64,
        commands: &[u32],
    ) -> Result<(u16, narf_lib::tcb_arena::TcbArc<CompletionFence>), SchedulingError> {
        self.admit()?;
        if !self.media_gt || !self.engines.contains(Engine::Gsccs0) || !self.defaults_ready() {
            return Err(SchedulingError::State);
        }
        if !crate::intel_gpu_engine::gsc_job_valid(commands) {
            return Err(SchedulingError::Address);
        }
        let mut words = Vec::new();
        words
            .try_reserve_exact(commands.len())
            .map_err(|_| SchedulingError::Full)?;
        words.extend_from_slice(commands);
        self.submit(now, Engine::Gsccs0, None, Some(words))
    }

    /// One PXP GSC job on GSCCS0 (xe_pxp_submit.c::pxp_pkt_submit on
    /// `gsc_res.q`: EXEC_QUEUE_FLAG_KERNEL over the client's private PPGTT,
    /// XE_VM_FLAG_GSC). The batch is the client object's GSC_HECI_CMD_PKT,
    /// started from that PPGTT by __emit_job_gen12_simple, as Linux does for
    /// every GSCCS job.
    ///
    /// # Safety
    /// Same trusted resident-batch contract as `submit_resident`; the batch
    /// object is the kernel's private, unexported PXP client object.
    pub(crate) unsafe fn submit_pxp_gsc(
        &mut self,
        now: u64,
        batch: ResidentBatch,
    ) -> Result<(u16, narf_lib::tcb_arena::TcbArc<CompletionFence>), SchedulingError> {
        self.admit()?;
        if !self.media_gt || !self.engines.contains(Engine::Gsccs0) || !self.defaults_ready() {
            return Err(SchedulingError::State);
        }
        // SAFETY: the forwarded trusted-batch contract.
        unsafe { self.submit_resident_on(now, Engine::Gsccs0, batch) }
    }

    /// xe_pxp_submit_session_termination on the media GT's first VCS
    /// (`vcs_exec.q`, EXEC_QUEUE_FLAG_KERNEL, no VM). Only the exact
    /// termination stream of one session is admitted; it runs inline in the
    /// kernel context's ring ahead of the breadcrumb, where Linux places it in
    /// a GGTT batch. Both are privileged.
    pub(crate) fn submit_pxp_termination(
        &mut self,
        now: u64,
        engine: Engine,
        words: &[u32],
    ) -> Result<(u16, narf_lib::tcb_arena::TcbArc<CompletionFence>), SchedulingError> {
        self.admit()?;
        if !self.media_gt
            || !engine.is_decode()
            || !self.engines.contains(engine)
            || !self.defaults_ready()
        {
            return Err(SchedulingError::State);
        }
        if !crate::intel_gpu_gt::media::pxp::termination_valid(words) {
            return Err(SchedulingError::Address);
        }
        let mut copy = Vec::new();
        copy.try_reserve_exact(words.len())
            .map_err(|_| SchedulingError::Full)?;
        copy.extend_from_slice(words);
        self.submit(now, engine, None, Some(copy))
    }

    /// # Safety
    /// The batch and every nested command stream must be trusted kernel code.
    /// It must access only resident mappings, return with BB_END and leave
    /// global/transport/context/ring state and completion evidence untouched.
    /// No CPU, userspace mapping or peer may modify any leaf until the fence
    /// completes or full-engine reset is proven. This does not grant isolated
    /// user 3D execution; isolated user state and coordinated recovery remain gated.
    pub(crate) unsafe fn submit_resident(
        &mut self,
        now: u64,
        batch: ResidentBatch,
    ) -> Result<(u16, narf_lib::tcb_arena::TcbArc<CompletionFence>), SchedulingError> {
        // SAFETY: the unchanged trusted-batch contract is forwarded.
        unsafe { self.submit_resident_on(now, Engine::Rcs0, batch) }
    }

    /// # Safety
    /// Same trusted resident-batch contract as `submit_resident`.
    pub(crate) unsafe fn submit_resident_on(
        &mut self,
        now: u64,
        engine: Engine,
        batch: ResidentBatch,
    ) -> Result<(u16, narf_lib::tcb_arena::TcbArc<CompletionFence>), SchedulingError> {
        self.admit()?;
        if batch.platform() != Some(self.platform) || !self.engines.contains(engine) {
            return Err(SchedulingError::Address);
        }
        self.submit(now, engine, Some(batch), None)
    }

    /// Privileged ring-only kernel commands before the owned breadcrumb.
    ///
    /// # Safety
    /// `words` must be trusted source MI_LOAD_REGISTER_IMM groups whose
    /// registers cannot alter GGTT, page tables, rings, register access
    /// policy, another context's saved state, or completion evidence.
    /// Writes to the executing context's own live registers are permitted
    /// (OA per-context programming relies on this), but they program the
    /// kernel context that retires the job, not any bound user queue.
    pub(crate) unsafe fn submit_commands(
        &mut self,
        now: u64,
        engine: Engine,
        words: &[u32],
    ) -> Result<(u16, narf_lib::tcb_arena::TcbArc<CompletionFence>), SchedulingError> {
        self.admit()?;
        if words.is_empty() || !self.engines.contains(engine) {
            return Err(SchedulingError::Address);
        }
        self.submit(now, engine, None, Some(words.to_vec()))
    }

    /// Submit trusted LRI words on a bound user context, for per-context
    /// OA programming (see `intel_gpu_oa::per_context_job`).
    ///
    /// # Safety
    ///
    /// `words` must be trusted MI_LRI groups that cannot alter GGTT or
    /// PPGTT page tables, rings, access policy, another context's saved
    /// state, or completion evidence: they program the bound context's own
    /// live OA state (OACTXCONTROL, OAR/OAC_OACONTROL) plus its
    /// per-context saved RING_CONTEXT_CONTROL — the same contract as
    /// `submit_commands`, except the words run on `context`'s claimed
    /// context, not on a fresh kernel context. The caller must have
    /// validated the binding (the queue is alive and bound to this
    /// engine) before calling.
    ///
    /// The context must be width one: prefix-only submissions cannot
    /// serve parallel lanes (`parallel::prepare` needs a resident batch
    /// and a user claim for width > 1).
    pub(crate) unsafe fn submit_trusted_on_user_context(
        &mut self,
        now: u64,
        context: narf_lib::tcb_arena::TcbArc<crate::intel_gpu_user::UserContext>,
        words: &[u32],
    ) -> Result<(u16, narf_lib::tcb_arena::TcbArc<CompletionFence>), SchedulingError> {
        self.admit()?;
        if words.is_empty() {
            return Err(SchedulingError::Address);
        }
        let Some(epoch) = self.user_epoch() else {
            return Err(SchedulingError::State);
        };
        let engine = context.engine();
        let placements = context.placements();
        // GSCCS0 is reserved for the kernel (xe_hw_engine_is_reserved).
        if engine.reserved() || placements.iter().any(Engine::reserved) {
            return Err(SchedulingError::State);
        }
        if context.parallel().is_some() {
            return Err(SchedulingError::State);
        }
        if self.engines.logical_mask(placements).is_none()
            || placements.iter().any(|candidate| {
                candidate.lrc_pages(self.platform) != engine.lrc_pages(self.platform)
            })
        {
            return Err(SchedulingError::State);
        }
        let claim = crate::intel_gpu_user::UserContext::claim(
            &context,
            epoch,
            engine.lrc_pages(self.platform),
        )
        .map_err(SchedulingError::Residency)?;
        self.user_submitted = true;
        self.submit_inner(now, engine, None, Some(words.to_vec()), Some(claim), None)
    }

    fn submit(
        &mut self,
        now: u64,
        engine: Engine,
        resident: Option<ResidentBatch>,
        prefix: Option<Vec<u32>>,
    ) -> Result<(u16, narf_lib::tcb_arena::TcbArc<CompletionFence>), SchedulingError> {
        self.submit_inner(now, engine, resident, prefix, None, None)
    }

    /// Engines before the one being primed already publish golden state.
    fn golden_ready(&self, engine: Engine) -> bool {
        match self.defaults {
            Defaults::Ready => true,
            Defaults::Seed(next, _) | Defaults::Switch(next, _) | Defaults::Next(next) => {
                engine < next
            }
            Defaults::Empty => false,
        }
    }

    fn submit_inner(
        &mut self,
        now: u64,
        engine: Engine,
        mut resident: Option<ResidentBatch>,
        prefix: Option<Vec<u32>>,
        user: Option<crate::intel_gpu_user::ContextClaim>,
        output: Option<&crate::intel_gpu_user::UserOutput<'_>>,
    ) -> Result<(u16, narf_lib::tcb_arena::TcbArc<CompletionFence>), SchedulingError> {
        if !self.published || self.lost {
            return Err(SchedulingError::State);
        }
        if self.resources.contexts.len() == MAX_CONTEXTS {
            return Err(SchedulingError::Full);
        }
        let width = user
            .as_ref()
            .and_then(|claim| claim.parallel())
            .map_or(1, <[_]>::len);
        let placements = user
            .as_ref()
            .map_or(EngineSet::of(&[engine]), |claim| claim.placements());
        // Context stamps share the GuC's TLB-invalidation seqno space with the
        // in-flight shared-GGTT request.
        let live = |stamp| {
            self.resources.contexts.iter().any(|c| c.stamp == stamp)
                || self.ggtt.inflight_seqno() == Some(stamp)
                || self.fault_seqno() == Some(stamp)
        };
        let (id, stamp) = if width == 1 {
            self.identities.candidate(live)?
        } else {
            self.identities.candidate_width(width as u16, live)?
        };
        let deadline = now.checked_add(TIMEOUT).ok_or(SchedulingError::Timeout)?;
        let golden_ready = self.golden_ready(engine);
        if let Some(batch) = resident.as_mut() {
            batch
                .prepare_dma(self.resources.allocator.dma_device())
                .map_err(SchedulingError::Residency)?;
        }
        let r = &mut *self.resources;
        r.contexts
            .try_reserve(1)
            .map_err(|_| SchedulingError::Full)?;
        let pages = engine.lrc_pages(self.platform);
        let image = r
            .allocator
            .alloc(pages)
            .map_err(SchedulingError::Allocation)?;
        let ring = match r.allocator.alloc(2) {
            Ok(b) => b,
            Err(e) => {
                r.allocator.free(image);
                return Err(SchedulingError::Allocation(e));
            }
        };
        let invalid = !valid(&image)
            || !valid(&ring)
            || image.size_pages() != pages
            || ring.size_pages() != 2
            || !image.coherent_for_device()
            || !ring.coherent_for_device()
            || overlap(&image, &ring)
            || r.slpc
                .as_ref()
                .is_some_and(|old| overlap(old, &image) || overlap(old, &ring))
            || r.seed_image
                .as_ref()
                .is_some_and(|old| overlap(old, &image) || overlap(old, &ring))
            || r.engines
                .iter()
                .flat_map(|e| [&e.hwsp, &e.golden])
                .any(|old| overlap(old, &image) || overlap(old, &ring))
            || r.contexts
                .iter()
                .flat_map(Context::backings)
                .any(|old| overlap(old, &image) || overlap(old, &ring));
        if invalid {
            r.allocator.free(ring);
            r.allocator.free(image);
            return Err(SchedulingError::Address);
        }
        image.zero_fill();
        ring.zero_fill();
        if golden_ready {
            let golden = &state_of(&r.engines, engine).golden;
            image.copy_range_from(REGS, golden, REGS, u64::from(pages) * 4096 - REGS);
            if let Some(user) = &user {
                user.restore(&image);
            }
            image.write32(REGS + 3 * 4, 0x00090008);
            image.write32(REGS + 5 * 4, 0);
            image.write32(REGS + 9 * 4, ring.ggtt_offset());
            image.write32(REGS + 11 * 4, 0x1001);
            // Zero the second LRI group's value slots on restore. The
            // group header moved when #1821 grew the RCS first group: on
            // non-Gen12 render it sits at dword 0x23, not 0x21, so its
            // values start at 0x25. Zeroing 0x23 would clobber the header
            // itself (GuC HW test :1774). Other engines keep the fixed
            // 0x21 start, so their range is unchanged.
            let second = if engine == Engine::Rcs0 && !self.platform.is_gen12() {
                0x23
            } else {
                0x21
            };
            for slot in ((second + 2)..=(second + 18)).step_by(2) {
                image.write32(REGS + slot * 4, 0);
            }
        } else if engine != Engine::Rcs0 {
            crate::intel_gpu_engine::xcs_image(engine, &image, self.platform, ring.ggtt_offset());
        } else {
            context_image(&image, self.platform, ring.ggtt_offset());
        }
        // xe_lrc.c XE_LRC_CREATE_RUNALONE: the masked enable joins the
        // CTX_CONTEXT_CONTROL value after every restore above.
        if let Some(claim) = &user {
            let control = image.read32(REGS + 3 * 4);
            let wanted = run_alone_control(engine, claim.run_alone(), control);
            if wanted != control {
                image.write32(REGS + 3 * 4, wanted);
            }
        }
        // OACTXCONTROL image value (issue #1821): after the image is
        // built — and after any state restore above, which overwrites
        // the REGS page from the claim's snapshot — program the claim's
        // value into the image's OACTXCONTROL slot so the programming
        // survives a context switch. The slot is absent on engines
        // whose template does not carry it; the apply then no-ops.
        if let Some(claim) = &user {
            if let Some(value) = claim.oa_oactxcontrol() {
                crate::intel_gpu_engine::apply_oa_oactxcontrol(&image, engine.base(), value);
            }
        }
        let mutating = resident.is_some() || prefix.is_some();
        let mut words: Vec<u32> = if let Some(prefix) = prefix {
            let mut words = alloc::vec![0x04000001];
            words.extend_from_slice(&prefix);
            if engine.simple_ring() {
                crate::intel_gpu_engine::copy_completion(image.ggtt_offset(), stamp, &mut words);
            } else {
                render_completion(
                    self.platform,
                    engine.is_compute(),
                    image.ggtt_offset(),
                    stamp,
                    &mut words,
                );
            }
            words
        } else if let Some(batch) = &resident {
            let root = batch.space().root_descriptor();
            // xe_lrc.c::xe_lrc_set_ppgtt: PDP0 on DG2/MTL, PTBP on Xe2. The
            // slots are identical in the RCS and BCS register tables.
            image.write32(REGS + 0x31 * 4, (root >> 32) as u32);
            image.write32(REGS + 0x33 * 4, root as u32);
            // xe_lrc_init on a has_asid device: CTX_ASID (0x2e + 1) carries
            // the VM's ASID, which the GuC reports in a page fault.
            if batch.asid() != 0 {
                image.write32(REGS + 0x2f * 4, batch.asid());
            }
            if engine.is_media() {
                // The standalone media GT's AUX_INV sits at its GSI base.
                crate::intel_gpu_engine::media_ring_at(
                    engine,
                    if self.media_gt {
                        crate::intel_gpu_gt::media::GSI_OFFSET as u32
                    } else {
                        0
                    },
                    (!batch.skip_batch()).then_some(batch.address()),
                    batch.user_fence().filter(|_| width == 1),
                    image.ggtt_offset(),
                    stamp,
                )
            } else if engine.is_copy() || engine.is_gsc() {
                // ring_ops_gen12_gsc: emit_job_gen12_gsc is
                // __emit_job_gen12_simple, as for COPY.
                crate::intel_gpu_engine::copy_ring(
                    (!batch.skip_batch()).then_some(batch.address()),
                    batch.user_fence().filter(|_| width == 1),
                    image.ggtt_offset(),
                    stamp,
                )
            } else {
                let mut words = resident_ring(
                    self.platform,
                    engine.is_compute(),
                    (!batch.skip_batch()).then_some(batch.address()),
                    image.ggtt_offset(),
                    stamp,
                );
                if let Some((address, value)) = batch.user_fence().filter(|_| width == 1) {
                    // MIT xe_ring_ops.c::emit_store_imm_ppgtt_posted: qword
                    // PPGTT store after the render-cache flush, before the owned
                    // GGTT breadcrumb. ResidentBatch validated writable residency.
                    let before_breadcrumb = words
                        .windows(2)
                        .position(|v| v == crate::intel_gpu_oa::BREADCRUMB_MARKER)
                        .expect("owned completion stream");
                    words.splice(
                        before_breadcrumb..before_breadcrumb,
                        [
                            0x10200003,
                            address as u32,
                            (address >> 32) as u32,
                            value as u32,
                            (value >> 32) as u32,
                            0,
                        ],
                    );
                }
                // Per-batch OA query (issue #1774): one
                // MI_REPORT_PERF_COUNT per batch on a queue with a live
                // query-mode OAR/OAC stream, spliced before the owned
                // breadcrumb so it runs after the user's batch returns
                // to the ring. The sampler lives on the claimed
                // context; a parallel submit (width > 1) cannot carry
                // one (the OA open rejects width > 1 queues), so the
                // splice is skipped there rather than sampling only the
                // parent lane.
                if width == 1 {
                    if let Some(sampler) = user.as_ref().and_then(|claim| claim.query_sampler()) {
                        crate::intel_gpu_oa::splice_query(&mut words, &sampler);
                    }
                }
                words
            }
        } else {
            alloc::vec![
                0x04000001,
                0,
                0x10400002,
                image.ggtt_offset() + BREADCRUMB as u32,
                0,
                stamp,
                0x01000000,
                0,
            ]
        };
        if user.is_some() {
            if placements.iter().count() > 1 {
                job_timeout::setup_virtual(&image, engine, self.platform);
            } else {
                job_timeout::setup(&image, engine, self.platform);
            }
            job_timeout::prefix(image.ggtt_offset(), stamp, engine, &mut words);
        }
        if words.len() % 2 != 0 {
            words.push(0);
        }
        let command_limit = if self.platform.is_gen12() {
            1024
        } else {
            ring.size_pages() as usize * 1024
        };
        if words.len() > command_limit {
            r.allocator.free(ring);
            r.allocator.free(image);
            return Err(SchedulingError::Full);
        }
        let tail = words.len() as u32 * 4;
        for (i, word) in words.iter().copied().enumerate() {
            ring.write32(i as u64 * 4, word);
        }
        image.write32(REGS + 7 * 4, tail);
        if self.platform.is_gen12() {
            // Repatch after both golden and user state restoration: their
            // saved ring/WA pointers name earlier retired allocations.
            crate::intel_gpu_gt::gen12::restore_was(
                &image,
                &ring,
                engine == Engine::Rcs0,
                user.is_some(),
                placements.iter().count() > 1,
            );
        }
        let parallel = if width > 1 {
            match parallel::prepare(
                r,
                parallel::Spec {
                    platform: self.platform,
                    parent: [&image, &ring],
                    parent_tail: tail,
                    parent_words: &mut words,
                    id,
                    stamp,
                    resident: resident.as_ref().expect("parallel resident"),
                    user: user.as_ref().expect("parallel user"),
                },
            ) {
                Ok(group) => Some(group),
                Err(e) => {
                    r.allocator.free(ring);
                    r.allocator.free(image);
                    return Err(e);
                }
            }
        } else {
            None
        };
        let tail = image.read32(REGS + 7 * 4);
        let completion = narf_lib::tcb_arena::TcbArc::new(CompletionFence::new());
        if let Some(batch) = &mut resident {
            if let Err(error) = batch.reserve(&completion) {
                if let Some(group) = parallel {
                    group.free(&mut r.allocator);
                }
                r.allocator.free(ring);
                r.allocator.free(image);
                return Err(SchedulingError::Residency(error));
            }
        }
        if r.allocator.sync_for_device(&image).is_err()
            || r.allocator.sync_for_device(&ring).is_err()
            || resident
                .as_ref()
                .is_some_and(|batch| !batch.publish_for_device())
        {
            if let Some(group) = parallel {
                group.free(&mut r.allocator);
            }
            r.allocator.free(ring);
            r.allocator.free(image);
            drop(resident);
            completion.signal(Err(JobError::Reset));
            return Err(SchedulingError::Cache);
        }
        if let Some(output) = output {
            if let Err(error) = output.install(completion.clone()) {
                if let Some(group) = parallel {
                    group.free(&mut r.allocator);
                }
                r.allocator.free(ring);
                r.allocator.free(image);
                drop(resident);
                completion.signal(Err(JobError::Reset));
                return Err(SchedulingError::Output(error));
            }
        }
        r.contexts.push(Context {
            user: user.map(|claim| claim.publish(completion.clone())),
            engine,
            placements,
            id,
            stamp,
            image,
            ring,
            phase: Phase::Invalidate,
            deadline,
            runtime: job_timeout::Runtime::default(),
            fence: completion.clone(),
            resident,
            tail,
            timed_out: false,
            reset: false,
            killed: false,
            primary_finished: false,
            parallel,
            sent_priority: None,
        });
        if mutating {
            self.pristine = false;
        }
        for lane in 0..width {
            self.identities.claim(id + lane as u16, stamp);
        }
        Ok((id, completion))
    }

    pub(crate) fn poll<M: MmioWindow>(
        &mut self,
        ct: &mut XeLpgTransport<M, A>,
        now: u64,
    ) -> Result<(), SchedulingError> {
        if self.lost {
            return Err(SchedulingError::State);
        }
        let result = self.progress(ct, now);
        if result.is_err() {
            self.lost = true;
        }
        result
    }

    fn progress<M: MmioWindow>(
        &mut self,
        ct: &mut XeLpgTransport<M, A>,
        now: u64,
    ) -> Result<(), SchedulingError> {
        // Bound one poll even if firmware continuously emits events.
        for _ in 0..64 {
            let Some(message) = ct.receive().map_err(SchedulingError::Transport)? else {
                break;
            };
            if let Some(generation) = self.ggtt.done(&message) {
                let gt = self.tlb_gt();
                self.resources.allocator.ggtt_tlb_complete(gt, generation);
                continue;
            }
            if self.fault_inval_done(&message) {
                continue;
            }
            self.event(message, now)?;
        }
        // Ahead of every other H2G of this poll, so an update published
        // before it is invalidated before GuC sees later requests.
        self.service_ggtt_tlb(ct, now)?;
        self.service_faults(ct, now)?;
        self.progress_slpc(ct, now)?;
        self.huc
            .progress(ct, now)
            .map_err(SchedulingError::Transport)?;
        if let Defaults::Seed(engine, _) = self.defaults {
            if self.resources.seed_image.is_some() {
                let (id, _) = self.submit(now, engine, None, None)?;
                self.defaults = Defaults::Switch(engine, id);
            }
        } else if let Defaults::Next(engine) = self.defaults {
            // Linux records every class's default LRC; BCS's WA job is
            // emit_wa_job's BLIT_CCTL RMW and CCS's only the Xe2 WMTP level,
            // with no render 3D state.
            let seed = if engine.is_copy() {
                crate::intel_gpu_engine::copy_seed(engine, self.platform)
            } else if engine.is_media() || engine.is_gsc() {
                // No lrc_was, lrc_tunings or default LRC state entry matches
                // class OTHER on media 13.00 either: GSCCS0's WA job is empty.
                crate::intel_gpu_engine::media_seed(self.platform)
            } else {
                crate::intel_gpu_engine::compute_seed(engine, self.platform, self.disable_wmtp)
            };
            match self.submit(now, engine, None, Some(seed)) {
                Ok((id, _)) => self.defaults = Defaults::Seed(engine, id),
                Err(SchedulingError::Full) => {}
                Err(error) => return Err(error),
            }
        }
        let resources = &mut *self.resources;
        let diagnostic_total = resources.contexts.iter().map(Context::width).sum();
        for context in &mut resources.contexts {
            if context.phase == Phase::Running {
                resources
                    .allocator
                    .sync_for_cpu(&context.image)
                    .map_err(|_| SchedulingError::Cache)?;
                fence(Ordering::Acquire);
                let seq = context.image.read32(BREADCRUMB);
                if seq != 0 && seq != context.stamp {
                    return Err(protocol!(
                        "breadcrumb ctx={} engine={:?} seq={:#x} stamp={:#x}",
                        context.id,
                        context.engine,
                        seq,
                        context.stamp
                    ));
                }
                if seq != 0 && !context.primary_finished {
                    let physical = job_timeout::observed_engine(
                        &context.image,
                        context.stamp,
                        context.placements,
                    )?
                    .ok_or_else(|| protocol!())?;
                    resources
                        .engines
                        .iter_mut()
                        .find(|e| e.engine == physical)
                        .expect("scheduler engine")
                        .last_progress = Some(now);
                    context.primary_finished = true;
                }
                if let Some(group) = &mut context.parallel {
                    resources
                        .allocator
                        .sync_for_cpu(&group.scratch)
                        .map_err(|_| SchedulingError::Cache)?;
                    if !group.valid_wq() {
                        return Err(protocol!());
                    }
                    group.join_complete(context.stamp)?;
                    for lane in &mut group.children {
                        resources
                            .allocator
                            .sync_for_cpu(&lane.image)
                            .map_err(|_| SchedulingError::Cache)?;
                        fence(Ordering::Acquire);
                        let seq = lane.image.read32(BREADCRUMB);
                        if seq != 0 && seq != context.stamp {
                            return Err(protocol!());
                        }
                        if seq != 0 && !lane.finished {
                            let physical = job_timeout::observed_engine(
                                &lane.image,
                                context.stamp,
                                lane.placements,
                            )?
                            .ok_or_else(|| protocol!())?;
                            resources
                                .engines
                                .iter_mut()
                                .find(|e| e.engine == physical)
                                .expect("scheduler engine")
                                .last_progress = Some(now);
                            lane.finished = true;
                        }
                    }
                }
                if context.primary_finished
                    && context
                        .parallel
                        .as_ref()
                        .is_none_or(|g| g.children.iter().all(|lane| lane.finished))
                {
                    let joining = match &mut context.parallel {
                        Some(group) => group.waiting_for_join(now, context.stamp)?,
                        None => false,
                    };
                    if !joining {
                        // Fence at breadcrumb (Linux xe/i915): every lane's
                        // breadcrumb and the join are observed, so the job
                        // is complete even though disable, deregistration
                        // and the retire invalidation are still owed. A
                        // hung, reset or killed job never signals here; it
                        // keeps its Hang at retirement.
                        if breadcrumb_fence_ready(
                            context.primary_finished,
                            context.parallel.as_ref().is_none_or(|group| {
                                group.children.iter().all(|lane| lane.finished)
                            }),
                            joining,
                            context.timed_out || context.reset || context.killed,
                        ) {
                            context.fence.signal(Ok(()));
                        }
                        context.phase = Phase::Disable;
                        // Each LRC and any GPU join must finish. A payload
                        // breadcrumb never retires a child or pending join.
                        context.deadline =
                            now.checked_add(TIMEOUT).ok_or(SchedulingError::Timeout)?;
                    }
                } else if context
                    .user
                    .as_ref()
                    .is_some_and(|u| u.is_lr() && u.banned())
                    && !context.killed
                {
                    context.killed = true;
                    context.phase = Phase::Disable;
                    context.deadline = now.checked_add(TIMEOUT).ok_or(SchedulingError::Timeout)?;
                }
            }
            // A long-running job whose queue was destroyed while its context
            // was still being brought up must never be enabled: Linux
            // discards pending jobs on exec-queue kill
            // (xe_exec_queue_kill), so the batch must not run to completion
            // after the queue is dead. Only phases GuC already registered
            // (Policy and later) can be disabled; an Invalidate/Register
            // context is picked up here once its registration lands, still
            // before any enable is sent.
            if matches!(
                context.phase,
                Phase::Policy | Phase::Enable | Phase::Enabling | Phase::Dispatch
            ) && context
                .user
                .as_ref()
                .is_some_and(|u| u.is_lr() && u.banned())
                && !context.killed
            {
                context.killed = true;
                context.phase = Phase::Disable;
                context.deadline = now.checked_add(TIMEOUT).ok_or(SchedulingError::Timeout)?;
            }
            if now >= context.deadline {
                // Protocol transitions, kernel work and a second expiry
                // remain bounded by wall clock and require a full GT reset.
                if context.user.is_none()
                    || context.timed_out
                    || context.reset
                    || context.killed
                    || context.phase != Phase::Running
                {
                    return Err(SchedulingError::Timeout);
                }
                if context.user.as_ref().is_some_and(|u| u.is_lr()) {
                    context.deadline = now.checked_add(TIMEOUT).ok_or(SchedulingError::Timeout)?;
                } else {
                    let (mut expired, progressed) = if context.primary_finished {
                        (false, false)
                    } else if context.placements.iter().count() > 1 {
                        context.runtime.expired_on(
                            &context.image,
                            context.stamp,
                            context.placements,
                            self.platform,
                            ct.window(),
                        )?
                    } else {
                        context.runtime.expired(
                            &context.image,
                            context.stamp,
                            context.engine,
                            self.platform,
                            ct.window(),
                        )?
                    };
                    if progressed {
                        let physical = job_timeout::observed_engine(
                            &context.image,
                            context.stamp,
                            context.placements,
                        )?
                        .ok_or_else(|| protocol!())?;
                        resources
                            .engines
                            .iter_mut()
                            .find(|e| e.engine == physical)
                            .expect("scheduler engine")
                            .last_progress = Some(now);
                    }
                    if let Some(group) = &mut context.parallel {
                        if expired {
                            group.timeout_lanes |= 1;
                        }
                        for (index, lane) in group.children.iter_mut().enumerate() {
                            if lane.finished {
                                continue;
                            }
                            let (child_expired, child_progressed) = lane.runtime.expired_on(
                                &lane.image,
                                context.stamp,
                                lane.placements,
                                self.platform,
                                ct.window(),
                            )?;
                            if child_progressed {
                                let physical = job_timeout::observed_engine(
                                    &lane.image,
                                    context.stamp,
                                    lane.placements,
                                )?
                                .ok_or_else(|| protocol!())?;
                                resources
                                    .engines
                                    .iter_mut()
                                    .find(|e| e.engine == physical)
                                    .expect("scheduler engine")
                                    .last_progress = Some(now);
                            }
                            if child_expired {
                                group.timeout_lanes |= 1 << (index + 1);
                                expired = true;
                            }
                        }
                    }
                    context.deadline = now.checked_add(TIMEOUT).ok_or(SchedulingError::Timeout)?;
                    if expired {
                        // GuC preempts this context alone or resets its engine
                        // if it cannot preempt within the firmware policy bound.
                        context.timed_out = true;
                        if self.pending_error.is_none() {
                            let mut contexts = Contexts::new(diagnostic_total);
                            contexts.push(context.diagnostic());
                            for child in context.child_diagnostics() {
                                contexts.push(child);
                            }
                            self.pending_error = Some(Report::capture(
                                Capture {
                                    platform: self.platform,
                                    reason: Reason::Timeout,
                                    epoch: self.epoch,
                                    now_ns: now,
                                    state: crate::intel_gpu_guc_gt::GtState::SchedulingReady,
                                    engines: self.engines,
                                    process: context
                                        .user
                                        .as_ref()
                                        .and_then(crate::intel_gpu_user::UserJob::owner),
                                    snapshot_time: Some(crate::intel_gpu_error::wall_snapshot()),
                                },
                                contexts,
                                |offset| {
                                    // GuCGt checked awake before this poll; its PCI
                                    // owner retains D0/reset ownership throughout. The
                                    // authorized window rechecks current cap per read.
                                    forcewake_read(ct.window(), self.platform, offset)
                                },
                            ));
                            // guc_exec_queue_timedout_job: with no GuC capture for
                            // the queue, xe_engine_snapshot_capture_for_queue reads
                            // the first engine of its class and logical mask before
                            // scheduling is disabled.
                            if let (Some(capture), Some(engine)) =
                                (&mut self.error_capture, context.placements.iter().next())
                            {
                                let family = capture.family;
                                capture.node.capture_manual(family, engine, |offset| {
                                    forcewake_read(ct.window(), self.platform, offset)
                                });
                                capture.manual = Some((context.id, engine));
                            }
                        }
                        context.phase = Phase::Disable;
                    }
                }
            }
            let id = u32::from(context.id);
            // intel_guc_submission.c::guc_context_set_prio: GuC gets a
            // priority-only UPDATE_CONTEXT_POLICIES (__guc_context_set_prio)
            // only for a registered context whose priority changed; before
            // the Policy request the change is stored and that request
            // carries it. NARF's registration of a job ends with its
            // schedule disable, and a job GuC took off or reset is retiring.
            if let (Some(sent), Some(user), false) = (
                context.sent_priority,
                context.user.as_ref(),
                context.timed_out || context.reset || context.killed,
            ) {
                let priority = user.priority();
                if priority != sent
                    && matches!(
                        context.phase,
                        Phase::Enable | Phase::Enabling | Phase::Dispatch | Phase::Running
                    )
                {
                    // SCHEDULING_PRIORITY key 0x2003, one value.
                    match ct.send(context.id, 0x100b, 0, &[id, 0x20030001, priority], true) {
                        Ok(()) => context.sent_priority = Some(priority),
                        // CT full: the next poll compares again.
                        Err(TransportError::Ct(crate::intel_gpu_guc::GuCError::Full)) => {}
                        Err(error) => return Err(SchedulingError::Transport(error)),
                    }
                }
            }
            let mut policy_priority = None;
            let (action, payload, next): (u16, Vec<u32>, Phase) = match context.phase {
                Phase::Invalidate => (
                    0x7000,
                    alloc::vec![context.stamp, 0x80000003],
                    Phase::Invalidating,
                ),
                Phase::RetireInvalidate => (
                    0x7000,
                    alloc::vec![context.stamp | 0x80000000, 0x80000003],
                    Phase::RetireInvalidating,
                ),
                Phase::Register => {
                    let descriptor = context.image.ggtt_offset()
                        | if context.resident.is_some() {
                            0x119
                        } else {
                            0x19
                        };
                    let descriptor_high = if self.platform.is_gen12() {
                        context.engine.guc_class() << 29 | context.engine.physical_instance() << 16
                    } else {
                        0
                    };
                    let mask = self
                        .engines
                        .registration_mask(context.placements)
                        .expect("published placements");
                    if let Some(group) = &context.parallel {
                        let scratch = group.scratch.ggtt_offset();
                        let mut payload = alloc::vec![
                            1,
                            id,
                            context.engine.guc_class(),
                            mask,
                            scratch,
                            0,
                            scratch + 1024,
                            0,
                            1024,
                            group.width() as u32,
                            descriptor,
                            0,
                        ];
                        for lane in &group.children {
                            payload.extend_from_slice(&[lane.image.ggtt_offset() | 0x119, 0]);
                        }
                        (0x4601, payload, Phase::Policy)
                    } else {
                        (
                            0x4502,
                            alloc::vec![
                                1,
                                id,
                                context.engine.guc_class(),
                                mask,
                                0,
                                0,
                                0,
                                0,
                                0,
                                descriptor,
                                descriptor_high,
                            ],
                            Phase::Policy,
                        )
                    }
                }
                Phase::Policy => (
                    0x100b,
                    {
                        let (priority, timeslice, low_latency) = context
                            .user
                            .as_ref()
                            .map_or((3, 1000, false), |user| user.policy());
                        // OA NO_PREEMPT (issue #1774): while the override
                        // is live the preempt timeout is 0, matching the
                        // timeslice 0 the override holds on the context;
                        // otherwise the engine-class default. An i915
                        // HOLD_PREEMPTION pin carries the same hold on the
                        // batch itself (intel_context_set_nopreempt).
                        let no_preempt =
                            context.user.as_ref().is_some_and(|job| job.oa_no_preempt())
                                || context
                                    .resident
                                    .as_ref()
                                    .is_some_and(|batch| batch.no_preempt());
                        policy_priority = Some(priority);
                        // xe_guc_submit.c init_policies + guc_klvs_abi.h:
                        // SLPM_GT_FREQUENCY key 0x2005, one value, COMPUTE
                        // strategy bit 28. This fast request is ordered before
                        // ENABLE's acknowledgement; there is no policy ACK.
                        // It changes no owner-wide SLPC limit or power profile.
                        alloc::vec![
                            id,
                            0x20030001,
                            priority,
                            0x20010001,
                            timeslice,
                            0x20020001,
                            if no_preempt {
                                0
                            } else {
                                preemption_timeout_us(context.engine)
                            },
                            0x20050001,
                            if low_latency { 1 << 28 } else { 0 },
                        ]
                    },
                    Phase::Enable,
                ),
                Phase::Enable => (0x1001, alloc::vec![id, 1], Phase::Enabling),
                // Parallel queues need the additional SCHED_CONTEXT after
                // ENABLE; only ENABLE produces a scheduling-mode reply.
                Phase::Dispatch => (0x1000, alloc::vec![id], Phase::Running),
                Phase::Disable => (0x1001, alloc::vec![id, 0], Phase::Disabling),
                Phase::Deregister => (0x4503, alloc::vec![id], Phase::Deregistering),
                _ => continue,
            };
            match ct.send(context.id, action, 0, &payload, true) {
                Ok(()) => {
                    context.phase = next;
                    if policy_priority.is_some() {
                        context.sent_priority = policy_priority;
                    }
                    if next == Phase::Running {
                        context.fence.mark_submitted();
                        context.deadline =
                            now.checked_add(TIMEOUT).ok_or(SchedulingError::Timeout)?;
                        if context.user.is_some() {
                            for engine in &mut resources.engines {
                                if context.owns_engine(engine.engine) {
                                    engine.last_progress.get_or_insert(now);
                                }
                            }
                        }
                    }
                }
                Err(TransportError::Ct(crate::intel_gpu_guc::GuCError::Full)) => {}
                Err(error) => return Err(SchedulingError::Transport(error)),
            }
        }
        for context in resources.contexts.iter().filter(|context| {
            context.user.as_ref().is_some_and(|user| !user.is_lr())
                && context.phase == Phase::Running
        }) {
            // A queued virtual context or gang may wait for an allowed
            // engine executing other work. Only a lack of GPU progress on
            // every unfinished lane/placement justifies the global fallback.
            // Finished lanes cannot mask the remaining lane's stall. Active
            // per-lane runtime budgets above remain independent.
            let newest = context
                .placements
                .iter()
                .filter(|_| !context.primary_finished)
                .chain(
                    context
                        .parallel
                        .iter()
                        .flat_map(|g| g.children.iter())
                        .filter(|lane| !lane.finished)
                        .flat_map(|lane| lane.placements.iter()),
                )
                .filter_map(|engine| state_of(&resources.engines, engine).last_progress)
                .max();
            if newest.is_some_and(|last| now.saturating_sub(last) >= 3 * TIMEOUT) {
                return Err(SchedulingError::Timeout);
            }
        }
        for engine in &mut resources.engines {
            if !resources.contexts.iter().any(|context| {
                context.owns_engine(engine.engine)
                    && context.user.as_ref().is_some_and(|user| !user.is_lr())
                    && context.phase == Phase::Running
            }) {
                engine.last_progress = None;
            }
        }
        Ok(())
    }

    /// Route this GuC's GPU page faults to `usm`'s service
    /// (`xe_pagefault_init`), its queue sized for `total_eus`. The primary
    /// GT of a USM device only; the standalone media GT keeps none.
    pub(crate) fn set_usm(
        &mut self,
        usm: narf_lib::tcb_arena::TcbArc<crate::intel_gpu_xe_usm::Usm>,
        total_eus: usize,
    ) -> Result<(), SchedulingError> {
        if self.media_gt || !crate::intel_gpu_xe_vm::svm::has_usm(self.platform) {
            return Err(SchedulingError::State);
        }
        usm.size_queue(total_eus)
            .map_err(SchedulingError::Residency)?;
        self.faults = Some(Faults {
            usm,
            inval: None,
            replies: alloc::collections::VecDeque::new(),
        });
        Ok(())
    }

    /// The seqno of the fault service's PPGTT invalidation in flight.
    fn fault_seqno(&self) -> Option<u32> {
        self.faults
            .as_ref()
            .and_then(|faults| faults.inval.as_ref())
            .filter(|inval| inval.sent.is_some())
            .map(|inval| inval.seqno)
    }

    /// TLB_INVALIDATION_DONE for the fault service's invalidation: its
    /// replies are now due.
    fn fault_inval_done(&mut self, message: &GuCMessage) -> bool {
        let Some(seqno) = self.fault_seqno() else {
            return false;
        };
        if message.kind != 1
            || message.auxiliary != crate::intel_gpu_ggtt_tlb::DONE
            || message.payload != [seqno]
        {
            return false;
        }
        let faults = self.faults.as_mut().expect("fault service");
        let inval = faults.inval.take().expect("in-flight invalidation");
        faults.replies.extend(inval.replies);
        true
    }

    /// The GT owner's half of the page-fault service. Due replies go first
    /// (`guc_ack_fault`: fire-and-forget fast requests). Then each
    /// resolution is written into the tables of every job this GuC holds for
    /// its ASID (`ResidentBatch::fault_map`); if any leaf changed, the tables
    /// are published, one page-selective PPGTT invalidation covers the
    /// mapped range (`send_tlb_inval_ppgtt`) and the replies wait for its
    /// DONE, as Linux acks only after the rebind fence. A resolution that
    /// changed nothing is answered at once. One invalidation is in flight at
    /// a time; one past `tlb_inval_timeout_delay` loses the GT.
    fn service_faults<M: MmioWindow>(
        &mut self,
        ct: &mut XeLpgTransport<M, A>,
        now: u64,
    ) -> Result<(), SchedulingError> {
        use crate::intel_gpu_xe_vm::svm::guc::ACTION_PAGE_FAULT_RES_DESC;
        if self.faults.is_none() {
            return Ok(());
        }
        let candidate = {
            let contexts = &self.resources.contexts;
            let ggtt = self.ggtt.inflight_seqno();
            self.ggtt
                .candidate(|stamp| contexts.iter().any(|c| c.stamp == stamp) || ggtt == Some(stamp))
        };
        let resources = &mut *self.resources;
        let faults = self.faults.as_mut().expect("fault service");
        loop {
            while let Some(reply) = faults.replies.front() {
                match ct.send(0, ACTION_PAGE_FAULT_RES_DESC as u16, 0, reply, true) {
                    Ok(()) => {
                        faults.replies.pop_front();
                    }
                    Err(TransportError::Ct(crate::intel_gpu_guc::GuCError::Full)) => return Ok(()),
                    Err(error) => return Err(SchedulingError::Transport(error)),
                }
            }
            if let Some(inval) = &mut faults.inval {
                match inval.sent {
                    Some(deadline) if now >= deadline => return Err(SchedulingError::Timeout),
                    Some(_) => return Ok(()),
                    None => {
                        // The rebound tables are published before GuC reads
                        // the request (xe_device_wmb).
                        fence(Ordering::SeqCst);
                        match ct.send(
                            0,
                            crate::intel_gpu_ggtt_tlb::ACTION,
                            0,
                            &inval.payload,
                            true,
                        ) {
                            Ok(()) => {
                                inval.sent = Some(
                                    now.checked_add(crate::intel_gpu_ggtt_tlb::TIMEOUT_NS)
                                        .ok_or(SchedulingError::Timeout)?,
                                );
                                return Ok(());
                            }
                            Err(TransportError::Ct(crate::intel_gpu_guc::GuCError::Full)) => {
                                return Ok(())
                            }
                            Err(error) => return Err(SchedulingError::Transport(error)),
                        }
                    }
                }
            }
            let Some(resolution) = faults.usm.pop_resolved() else {
                return Ok(());
            };
            let mut failed = resolution.result.is_err();
            let mut changed = false;
            if let Ok(mappings) = &resolution.result {
                // Only jobs that have not completed; a retired one never
                // walks its tables again.
                for context in resources
                    .contexts
                    .iter_mut()
                    .filter(|context| context.fence.result().is_none())
                {
                    let Some(batch) = context
                        .resident
                        .as_mut()
                        .filter(|batch| batch.asid() == resolution.asid)
                    else {
                        continue;
                    };
                    match batch.fault_map(mappings, &context.fence) {
                        Ok(written) => {
                            if written && !batch.publish_for_device() {
                                return Err(SchedulingError::Cache);
                            }
                            changed |= written;
                        }
                        Err(_) => failed = true,
                    }
                }
            }
            let replies = resolution.replies(failed);
            if !changed {
                faults.replies.extend(replies);
                continue;
            }
            let mappings = resolution.result.as_deref().unwrap_or(&[]);
            let start = mappings.iter().map(|m| m.va).min().unwrap_or(0);
            let end = mappings
                .iter()
                .map(|m| m.va + m.length)
                .max()
                .unwrap_or(start);
            faults.inval = Some(FaultInval {
                seqno: candidate,
                payload: crate::intel_gpu_xe_usm::ppgtt_invalidation(
                    candidate,
                    resolution.asid,
                    start,
                    end,
                ),
                sent: None,
                replies: replies.collect(),
            });
        }
    }

    fn tlb_gt(&self) -> crate::intel_gpu_ggtt_tlb::GuCTlb {
        if self.media_gt {
            crate::intel_gpu_ggtt_tlb::GuCTlb::Media
        } else {
            crate::intel_gpu_ggtt_tlb::GuCTlb::Primary
        }
    }

    /// xe_ggtt.c::xe_ggtt_invalidate for this GuC once its submission is
    /// enabled: send XE_GUC_ACTION_TLB_INVALIDATION {seqno,
    /// MAKE_INVAL_OP(XE_GUC_TLB_INVAL_GUC)} for the newest published GGTT
    /// generation, one request at a time. The arena lock is not held here.
    /// Its DONE releases the ranges retained for it. A request older than
    /// tlb_inval_timeout_delay fails closed: those ranges stay retained and
    /// the GT is lost, so recovery proves a GuC reset before they are freed.
    fn service_ggtt_tlb<M: MmioWindow>(
        &mut self,
        ct: &mut XeLpgTransport<M, A>,
        now: u64,
    ) -> Result<(), SchedulingError> {
        use crate::intel_gpu_ggtt_tlb as tlb;
        if self.ggtt.inflight_seqno().is_some() {
            return if self.ggtt.expired(now) {
                Err(SchedulingError::Timeout)
            } else {
                Ok(())
            };
        }
        let gt = self.tlb_gt();
        let Some(generation) = self.resources.allocator.ggtt_tlb_pending(gt) else {
            return Ok(());
        };
        let contexts = &self.resources.contexts;
        let fault = self.fault_seqno();
        let seqno = self
            .ggtt
            .candidate(|stamp| contexts.iter().any(|c| c.stamp == stamp) || fault == Some(stamp));
        match ct.send(0, tlb::ACTION, 0, &[seqno, tlb::OP_GUC], true) {
            Ok(()) => self
                .ggtt
                .issued(seqno, generation, now)
                .map_err(|()| SchedulingError::Timeout),
            // CT full: the generation stays pending for the next poll.
            Err(TransportError::Ct(crate::intel_gpu_guc::GuCError::Full)) => Ok(()),
            Err(error) => Err(SchedulingError::Transport(error)),
        }
    }

    fn event(&mut self, message: GuCMessage, now: u64) -> Result<(), SchedulingError> {
        if self
            .huc
            .event(&message, now)
            .map_err(SchedulingError::Transport)?
        {
            return Ok(());
        }
        // SLPC uses a disjoint fence namespace and fails independently.
        if self.slpc.event(&message) {
            return Ok(());
        }
        if message.kind != 1 || message.auxiliary >> 16 != 0 {
            return Err(protocol!(
                "g2h kind={} aux={:#x} payload={:x?}",
                message.kind,
                message.auxiliary,
                &message.payload[..]
            ));
        }
        let action = message.auxiliary as u16;
        // xe_guc_error_capture_handler, only with registered capture lists:
        // one status dword, NOSPACE = 1. The GT owner processes the output.
        if action == crate::intel_gpu_error::capture::NOTIFICATION {
            let capture = self.error_capture.as_mut().ok_or_else(|| protocol!())?;
            if message.payload.len() != 1 {
                return Err(protocol!());
            }
            if message.payload[0] & 0xff == 1 {
                capture.nospace = capture.nospace.saturating_add(1);
            }
            capture.notified = true;
            return Ok(());
        }
        // xe_guc_pagefault_handler: a malformed descriptor (-EPROTO) or a
        // full queue (-ENOSPC) kills Linux's CT; here it loses the GT, as
        // does a fault on a GuC without the service.
        if u32::from(action) == crate::intel_gpu_xe_vm::svm::guc::ACTION_REPORT_PAGE_FAULT_REQ_DESC
        {
            let faults = self
                .faults
                .as_ref()
                .ok_or_else(|| protocol!("g2h page fault without USM"))?;
            let fault = crate::intel_gpu_xe_vm::svm::guc::PageFault::from_guc(&message.payload)
                .map_err(|_| protocol!("page fault payload={:x?}", &message.payload[..]))?;
            faults
                .usm
                .push(fault)
                .map_err(|_| protocol!("page fault queue full"))?;
            return Ok(());
        }
        // ENGINE_FAILURE_NOTIFICATION (0x1009, GuC could not reset an engine)
        // stays a protocol loss: Linux answers it with a GT reset.
        if !matches!(action, 0x1002 | 0x1008 | 0x4600 | 0x6000 | 0x7001) {
            return Err(protocol!(
                "g2h action={action:#x} payload={:x?}",
                &message.payload[..]
            ));
        }
        // CONTEXT_RESET_NOTIFICATION carries the GuC context ID alone;
        // NOTIFY_MEMORY_CAT_ERROR may append the opt-in CAT error type.
        let len_ok = match action {
            0x1002 => message.payload.len() == 2,
            0x6000 => (1..=2).contains(&message.payload.len()),
            _ => message.payload.len() == 1,
        };
        if !len_ok {
            return Err(protocol!(
                "g2h action={action:#x} payload={:x?}",
                &message.payload[..]
            ));
        }
        let cookie = message.payload[0];
        // xe_guc_exec_queue_memory_cat_error_handler: GUC_ID_UNKNOWN means
        // GuC could not attribute the fault to any context; only report it.
        if action == 0x6000 && cookie == u32::MAX {
            use core::fmt::Write as _;
            let _ = writeln!(
                narf_console::Writer,
                "intel-guc: unattributed memory CAT error"
            );
            return Ok(());
        }
        let index = self
            .resources
            .contexts
            .iter()
            .position(|c| {
                if action == 0x7001 {
                    c.stamp == cookie & 0x7fffffff
                } else {
                    cookie >= u32::from(c.id) && cookie < u32::from(c.id) + c.width() as u32
                }
            })
            .ok_or_else(|| protocol!("g2h action={action:#x} unowned cookie={cookie:#x}"))?;
        let resources = &mut *self.resources;
        let diagnostic_total = resources.contexts.iter().map(Context::width).sum();
        let c = &mut resources.contexts[index];
        if action == 0x6000 {
            use core::fmt::Write as _;
            let _ = writeln!(
                narf_console::Writer,
                "intel-guc: memory CAT error on {:?} context {}",
                c.engine,
                c.id
            );
        }
        if action == 0x4600 || (action == 0x7001 && c.phase == Phase::RetireInvalidating) {
            for backing in c.backings() {
                resources
                    .allocator
                    .sync_for_cpu(backing)
                    .map_err(|_| SchedulingError::Cache)?;
            }
            fence(Ordering::Acquire);
        }
        // A memory CAT error is handled as GuC's own engine reset of the
        // context (xe: "Treat the same as engine reset"); its optional
        // second dword is a hardware-defined type, not a phase operand.
        let (action, operand) = if action == 0x6000 {
            (0x1008, None)
        } else {
            (action, message.payload.get(1).copied())
        };
        match (action, c.phase, operand) {
            (0x7001, Phase::Invalidating, None) if cookie == c.stamp => c.phase = Phase::Register,
            (0x7001, Phase::RetireInvalidating, None) if cookie == (c.stamp | 0x80000000) => {
                fence(Ordering::Acquire);
                let hung = c.timed_out || c.reset;
                let aborted = hung || c.killed;
                if !aborted
                    && (!c.all_finished() || c.parallel.as_ref().is_some_and(|g| !g.valid_wq()))
                {
                    return Err(protocol!());
                }
                // A hung or explicitly killed job's saved state is never captured.
                if let Some(user) = c.user.as_ref().filter(|_| !aborted) {
                    resources
                        .allocator
                        .sync_for_cpu(&c.image)
                        .map_err(|_| SchedulingError::Cache)?;
                    job_timeout::observed_engine(&c.image, c.stamp, c.placements)?
                        .ok_or_else(|| protocol!())?;
                    let header = c.engine.saved_lri(self.platform, c.image.read32(REGS + 4));
                    if let Some(group) = &c.parallel {
                        for lane in &group.children {
                            job_timeout::observed_engine(&lane.image, c.stamp, lane.placements)?
                                .ok_or_else(|| protocol!())?;
                        }
                        user.capture_lanes(
                            core::iter::once(&c.image)
                                .chain(group.children.iter().map(|lane| &lane.image)),
                            header,
                        )
                        .map_err(SchedulingError::Residency)?;
                    } else {
                        user.capture(&c.image, header)
                            .map_err(SchedulingError::Residency)?;
                    }
                }
                let c = resources.contexts.remove(index);
                let width = c.width();
                let r = resources;
                r.allocator.free(c.ring);
                if let Some(group) = c.parallel {
                    group.free(&mut r.allocator);
                    for lane in 1..width {
                        self.identities.retire(c.id + lane as u16);
                    }
                }
                if self.defaults == Defaults::Seed(c.engine, c.id) {
                    r.seed_image = Some(c.image);
                    r.seed_id = Some(c.id);
                } else {
                    r.allocator.free(c.image);
                    self.identities.retire(c.id);
                }
                // Drop all PPGTT tables and BO references before terminal
                // publication. Deregistration and the final TLB ACK are proven,
                // so even a reset or preempted job no longer reaches them.
                drop(c.resident);
                if let Some(user) = c.user {
                    if hung {
                        user.finish_hung();
                    } else {
                        user.finish(false);
                    }
                }
                c.fence
                    .signal(if aborted { Err(JobError::Hang) } else { Ok(()) });
                if self.defaults == Defaults::Switch(c.engine, c.id) {
                    self.capture_defaults(c.engine)?;
                }
            }
            (0x1002, Phase::Enabling, Some(1)) => {
                c.phase = if c.parallel.is_some() {
                    Phase::Dispatch
                } else {
                    Phase::Running
                };
                if c.parallel.is_none() {
                    c.fence.mark_submitted();
                }
                // Start the watchdog when GuC may run it. User execution
                // time itself comes from the ring marker/LRC timestamps.
                c.deadline = now.checked_add(TIMEOUT).ok_or(SchedulingError::Timeout)?;
                if c.user.is_some() {
                    for engine in resources
                        .engines
                        .iter_mut()
                        .filter(|engine| c.owns_engine(engine.engine))
                    {
                        engine.last_progress.get_or_insert(now);
                    }
                }
            }
            (0x1002, Phase::Disabling, Some(0)) => c.phase = Phase::Deregister,
            (
                0x1008,
                Phase::Running
                | Phase::Dispatch
                | Phase::Disable
                | Phase::Disabling
                | Phase::Deregister
                | Phase::Deregistering,
                None,
            ) => {
                // GuC reset the engine under this context. A kernel job must
                // never hang; a user job is taken off and its context banned.
                if c.user.is_none() {
                    return Err(SchedulingError::Timeout);
                }
                if !c.timed_out && !c.reset {
                    c.deadline = now.checked_add(TIMEOUT).ok_or(SchedulingError::Timeout)?;
                }
                c.reset = true;
                if let Some(group) = &mut c.parallel {
                    group.reset_lanes |= 1 << (cookie - u32::from(c.id));
                }
                if !c.timed_out && self.pending_error.is_none() {
                    let mut contexts = Contexts::new(diagnostic_total);
                    contexts.push(c.diagnostic());
                    for child in c.child_diagnostics() {
                        contexts.push(child);
                    }
                    // GuC's notification follows its engine reset. Preserve
                    // software facts, without claiming a pre-reset MMIO image.
                    self.pending_error = Some(Report::capture(
                        Capture {
                            platform: self.platform,
                            reason: Reason::EngineReset,
                            epoch: self.epoch,
                            now_ns: now,
                            state: crate::intel_gpu_guc_gt::GtState::SchedulingReady,
                            engines: self.engines,
                            process: c
                                .user
                                .as_ref()
                                .and_then(crate::intel_gpu_user::UserJob::owner),
                            snapshot_time: Some(crate::intel_gpu_error::wall_snapshot()),
                        },
                        contexts,
                        |_| None,
                    ));
                }
                if matches!(c.phase, Phase::Running | Phase::Dispatch) {
                    c.phase = Phase::Disable;
                }
            }
            (0x4600, Phase::Deregistering, None) => {
                fence(Ordering::Acquire);
                let finished = c.all_finished() && c.parallel.as_ref().is_none_or(|g| g.valid_wq());
                // A killed job is unfinished by design: its queue was torn
                // down before (or while) it ran, so its breadcrumb was never
                // written. Without this the RetireInvalidate below is
                // unreachable for every ban kill and the poll fails the GT
                // with a protocol error instead of retiring the job as Hang.
                if !finished && !c.timed_out && !c.reset && !c.killed {
                    return Err(protocol!());
                }
                // A job that completed while it was being disabled was slow,
                // not hung: it retires normally unless GuC reset it.
                if finished && !c.reset {
                    c.timed_out = false;
                }
                c.phase = Phase::RetireInvalidate;
            }
            _ => {
                return Err(protocol!(
                    "g2h action={action:#x} ctx={} phase={:?} payload={:x?}",
                    c.id,
                    c.phase,
                    &message.payload[..]
                ))
            }
        }
        Ok(())
    }

    fn capture_defaults(&mut self, engine: Engine) -> Result<(), SchedulingError> {
        let r = &mut *self.resources;
        let image = r.seed_image.as_ref().ok_or(SchedulingError::State)?;
        r.allocator
            .sync_for_cpu(image)
            .map_err(|_| SchedulingError::Cache)?;
        // The seed was fully retired, then a different context executed and
        // retired. The image cannot still be resident in the engine.
        let header = image.read32(REGS + 4);
        if header != engine.saved_lri(self.platform, header)
            || image.size_pages() != engine.lrc_pages(self.platform)
            || image.read32(REGS + 0x33 * 4) != 0
            || image.read32(REGS + 0x31 * 4) != 0
        {
            return Err(protocol!(
                "default {engine:?} header={header:#x} pages={} pdp0_set={}",
                image.size_pages(),
                image.read32(REGS + 0x31 * 4) | image.read32(REGS + 0x33 * 4) != 0
            ));
        }
        let golden = &state_of(&r.engines, engine).golden;
        golden.zero_fill();
        golden.copy_range_from(
            REGS,
            image,
            REGS,
            u64::from(image.size_pages()) * 4096 - REGS,
        );
        golden.write32(REGS + 3 * 4, 0x00090008);
        if self.platform.is_gen12() {
            golden.write32(REGS + 0x13 * 4, 0);
            golden.write32(REGS + 0x15 * 4, 0);
        }
        // The 0x3a8 (CTX_TIMESTAMP) value slot moved with the second
        // group header when #1821 grew the RCS first group: dword 0x25
        // on non-Gen12 render, 0x23 elsewhere. Zeroing 0x23 would poison
        // the golden with a zeroed group header (GuC HW test :1774 —
        // every golden restore copies it, so the submit-time zeroing
        // fix alone cannot cure it). Slots 5/7/9 are first-group values,
        // unchanged by the growth.
        let timestamp = if engine == Engine::Rcs0 && !self.platform.is_gen12() {
            0x25
        } else {
            0x23
        };
        for slot in [5, 7, 9, timestamp] {
            golden.write32(REGS + slot * 4, 0);
        }
        r.allocator
            .sync_for_device(golden)
            .map_err(|_| SchedulingError::Cache)?;
        let next = self.engines.iter().find(|e| *e > engine);
        self.defaults = next.map_or(Defaults::Ready, Defaults::Next);
        self.identities
            .retire(r.seed_id.take().expect("retired seed identity"));
        r.allocator
            .free(r.seed_image.take().expect("owned retired seed"));
        if next.is_none() {
            r.defaults_completion
                .as_ref()
                .expect("owned priming fence")
                .signal(Ok(()));
        }
        Ok(())
    }

    /// # Safety
    /// GuC is in reset with firmware DMA idle AND GRDOM_FULL has completed.
    /// No other host owner can re-arm the retired HWS/LRC/GGTT addresses.
    pub(crate) unsafe fn release_after_reset(mut self) {
        self.published = false;
        self.free();
    }

    fn free(&mut self) {
        if self.released {
            return;
        }
        self.released = true;
        // SAFETY: called once by Drop before publication, or proven reset.
        let mut r = unsafe { ManuallyDrop::take(&mut self.resources) };
        for c in r.contexts.drain(..) {
            r.allocator.free(c.ring);
            r.allocator.free(c.image);
            if let Some(group) = c.parallel {
                group.free(&mut r.allocator);
            }
            drop(c.resident);
            if let Some(user) = c.user {
                user.finish(true);
            }
            c.fence.signal(Err(JobError::Reset));
        }
        if let Some(image) = r.seed_image.take() {
            r.allocator.free(image);
        }
        if let Some(shared) = r.slpc.take() {
            r.allocator.free(shared);
        }
        for engine in r.engines.drain(..).rev() {
            r.allocator.free(engine.golden);
            r.allocator.free(engine.hwsp);
        }
        if let Some(completion) = r.defaults_completion {
            completion.signal(Err(JobError::Reset));
        }
    }
}

impl<A: BootAllocator> Drop for GuCScheduler<A> {
    fn drop(&mut self) {
        if !self.published {
            self.free();
        }
    }
}

/// Whether the completion fence may signal `Ok` at the breadcrumb: the
/// primary lane and every parallel child have stored this job's stamp and
/// no GPU join is still pending, and the job was not taken off its engine
/// (timed out, reset by GuC, or killed) — those keep their `Hang` at
/// retirement. Retirement itself (disable, deregister, retire invalidation,
/// capture, reclamation) is unaffected either way.
fn breadcrumb_fence_ready(
    primary_finished: bool,
    children_finished: bool,
    joining: bool,
    aborted: bool,
) -> bool {
    primary_finished && children_finished && !joining && !aborted
}

/// GUC_CONTEXT_POLICIES_KLV_ID_PREEMPTION_TIMEOUT. Every class uses NARF's
/// 500 ms, except that xe_hw_engine.c::hw_engine_init_early raises class
/// OTHER (GSCCS0) to at least 600 ms: a GSC shim reset may stall a request
/// for up to 250 ms, the request itself is not preemptible for as long, and
/// 100 ms is the safety margin.
pub(crate) fn preemption_timeout_us(engine: Engine) -> u32 {
    const DEFAULT: u32 = 500_000;
    const GSC_MIN: u32 = 600_000;
    if engine.is_gsc() {
        DEFAULT.max(GSC_MIN)
    } else {
        DEFAULT
    }
}

/// `CTX_CTRL_RUN_ALONE` (regs/xe_engine_regs.h, bit 7).
const CTX_CTRL_RUN_ALONE: u32 = 1 << 7;

/// The CTX_CONTEXT_CONTROL value of a user LRC on `engine`.
/// `__xe_exec_queue_init` asks XE_LRC_CREATE_RUNALONE of a PXP queue on
/// RCS or CCS below graphics 20 (`run_alone`), and `xe_lrc_init` ORs
/// `REG_MASKED_FIELD_ENABLE(CTX_CTRL_RUN_ALONE)` into `control`. No other
/// engine class runs alone. (Graphics 20+ would use CTX_CTRL_PXP_ENABLE;
/// NARF's PXP is MTL/Arrow only.)
pub(crate) fn run_alone_control(engine: Engine, run_alone: bool, control: u32) -> u32 {
    if run_alone && (engine == Engine::Rcs0 || engine.is_compute()) {
        control | CTX_CTRL_RUN_ALONE << 16 | CTX_CTRL_RUN_ALONE
    } else {
        control
    }
}

fn valid(b: &impl GpuBacking) -> bool {
    b.ggtt_offset() >= 0x800000
        && b.ggtt_offset() % 4096 == 0
        && b.size_pages() != 0
        && (b.ggtt_offset() as u64 + b.size_pages() as u64 * 4096) <= 0xfee00000
}
fn overlap(a: &impl GpuBacking, b: &impl GpuBacking) -> bool {
    (a.ggtt_offset() as u64) < b.ggtt_offset() as u64 + b.size_pages() as u64 * 4096
        && (b.ggtt_offset() as u64) < a.ggtt_offset() as u64 + a.size_pages() as u64 * 4096
}

/// Single nonsecure PPGTT render job, following xe_ring_ops.c. Preparser/TLB
/// invalidation precedes the PPGTT batch; HDC/render/depth/data cache drain
/// precedes the separate GGTT post-sync completion write. MTL needs AuxCCS
/// invalidation; DG2 and Xe-LPG need the extra
/// depth flush (Wa_14016712196). All tails are qword aligned.
/// Compute queues (xe_ring_ops.c mask_flags = PIPE_CONTROL_3D_ENGINE_FLAGS)
/// drop VF invalidation (and its L3 read-only invalidate) and the tile,
/// render-target and depth flushes; Wa_14016712196's depth flush remains.
fn resident_ring(
    platform: GtPlatform,
    compute: bool,
    batch: Option<u64>,
    image: u32,
    seq: u32,
) -> Vec<u32> {
    let (header, flags) = if compute {
        (0x7a000004, 0x20344c0c)
    } else {
        (0x7a000404, 0x20344c1c)
    };
    let mut words = alloc::vec![0x04000001, 0x02800101, header, flags, 0xd0, 0, 0, 0,];
    if matches!(platform, GtPlatform::Integrated(_)) && !platform.is_xe2() {
        words.extend_from_slice(&[0x11020001, 0x4208, 1, 0]);
    }
    if let Some(batch) = batch {
        words.extend_from_slice(&[
            0x02800100,
            0x18800101,
            batch as u32,
            (batch >> 32) as u32,
            0x04000000,
        ]);
    }
    render_completion(platform, compute, image, seq, &mut words);
    words
}

fn render_completion(
    platform: GtPlatform,
    compute: bool,
    image: u32,
    seq: u32,
    words: &mut Vec<u32>,
) {
    if !platform.is_xe2() && !platform.is_gen12() {
        words.extend_from_slice(&[0x7a000004, 1, 0xd0, 0, 0, 0]);
    }
    words.extend_from_slice(&[
        0x7a000204,
        if compute {
            0x001000a0
        } else if platform.is_gen12() {
            0x101030a1
        } else {
            0x101010a1
        },
        0,
        0,
        0,
        0,
        0x7a000004,
        0x01104080,
        image + BREADCRUMB as u32,
        0,
        seq,
        0,
        0x01000000,
        0x04000001,
        0x02800000,
    ]);
    if words.len() % 2 != 0 {
        words.push(0);
    }
}

pub(crate) fn context_image(image: &impl GpuBacking, platform: GtPlatform, ring: u32) {
    if platform.is_gen12() {
        // gen12_rcs_offsets: thirteen first-group registers, five NOOPs,
        // then the common nine timestamp/PDP registers and RCS-only groups.
        crate::intel_gpu_engine::xcs_image(Engine::Rcs0, image, platform, ring);
        for (start, registers, posted) in [
            (0x34, alloc::vec![0x1b0, 0x5a8, 0x5ac], true),
            (0x41, alloc::vec![0x0c8], false),
            (
                0x51,
                {
                    let mut registers = alloc::vec![
                        0x588, 0x588, 0x588, 0x588, 0x588, 0x588, 0x028, 0x09c, 0x0c0, 0x178,
                        0x17c, 0x358, 0x170, 0x150, 0x154, 0x158, 0x41c,
                    ];
                    registers.extend((0x600..=0x67c).step_by(4));
                    registers.extend([0x068, 0x084]);
                    registers
                },
                true,
            ),
        ] {
            image.write32(
                REGS + start * 4,
                0x11080000 | u32::from(posted) << 12 | (registers.len() as u32 * 2 - 1),
            );
            for (index, register) in registers.iter().enumerate() {
                image.write32(REGS + (start + 1 + index as u64 * 2) * 4, 0x2000 + register);
            }
        }
        image.write32(REGS + 0xb9 * 4, 0x05000001);
        return;
    }
    // Literal register groups from xe_lrc.c's DG2/MTL/Xe2 RCS tables;
    // lengths and command placement differ from the Gen12 execlists codec.
    //
    // The first group carries OACTXCONTROL (engine base + 0x360) last,
    // value default 0 (the disabled value). The OA image hook programs
    // this slot at stream enable; the default is load-bearing — adding
    // the register without the hook would restore 0 over the live
    // programming on the next context switch (Linux i915_perf.c
    // `gen12_configure_oar_context` writes the image slot, never the
    // template). This list is cursor-based, so the extra register shifts
    // the following groups consistently.
    let groups: &[&[u32]] = &[
        &[
            0x244, 0x034, 0x030, 0x038, 0x03c, 0x168, 0x140, 0x110, 0x1c0, 0x1c4, 0x1c8, 0x180,
            0x2b4, 0x120, 0x124, 0x360,
        ],
        if platform.is_xe2() {
            &[
                0x3a8, 0x3ac, 0x108, 0x284, 0x280, 0x27c, 0x278, 0x274, 0x270,
            ]
        } else {
            &[
                0x3a8, 0x28c, 0x288, 0x284, 0x280, 0x27c, 0x278, 0x274, 0x270,
            ]
        },
    ];
    let mut cursor = 0u64;
    for group in groups {
        cursor += 1;
        image.write32(REGS + cursor * 4, 0x11081000 | (group.len() as u32 * 2 - 1));
        cursor += 1;
        for offset in *group {
            image.write32(REGS + cursor * 4, 0x2000 + offset);
            cursor += 2;
        }
    }
    let extra: &[u32] = if platform.is_dg2() {
        &[0x1b0, 0x5a8, 0x5ac]
    } else {
        cursor += 2;
        &[0x5a8, 0x5ac]
    };
    image.write32(REGS + cursor * 4, 0x11081000 | (extra.len() as u32 * 2 - 1));
    cursor += 1;
    for offset in extra {
        image.write32(REGS + cursor * 4, 0x2000 + offset);
        cursor += 2;
    }
    cursor += 6;
    image.write32(REGS + cursor * 4, 0x11080001);
    image.write32(REGS + (cursor + 1) * 4, 0x20c8);
    image.write32(REGS + (cursor + 3) * 4, 0x05000001);
    image.write32(REGS + 3 * 4, 0x00090009); // inhibit restore and synchronous switch
    image.write32(REGS + 9 * 4, ring);
    image.write32(REGS + 11 * 4, 0x1001); // 8 KiB ring
                                          // reset_stop_ring() sets the masked STOP_RING disable in value slot
                                          // 0x71 of the later register block; the initial inhibited restore skips it.
    image.write32(REGS + 0x71 * 4, 0x01000000);
}

#[cfg(feature = "kernel-test")]
mod identity_tests {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};
    fn smoke_parallel_identity_contiguous_blocks_fragmentation_and_reuse() -> TestResult {
        let mut ids = Identities::new();
        assert_eq!(ids.candidate_width(2, |_| false), Ok((1, 1)));
        assert_eq!(ids.candidate_width(2, |_| false), Ok((1, 1)));
        for expected in (1..64).step_by(2) {
            let (id, stamp) = ids.candidate_width(2, |_| false).unwrap();
            assert_eq!(id, expected);
            ids.claim(id, stamp);
            ids.claim(id + 1, stamp);
        }
        assert_eq!(ids.used, u64::MAX);
        assert_eq!(
            ids.candidate_width(2, |_| false),
            Err(SchedulingError::Full)
        );
        // Releasing only the parent never creates a reusable two-ID block.
        for id in (1..64).step_by(2) {
            ids.retire(id);
        }
        assert_eq!(
            ids.candidate_width(2, |_| false),
            Err(SchedulingError::Full)
        );
        // The last/first slots are not contiguous in firmware ID space.
        ids.retire(64);
        ids.claim(63, 40);
        assert_eq!(
            ids.candidate_width(2, |_| false),
            Err(SchedulingError::Full)
        );
        ids.retire(8);
        assert_eq!(ids.candidate_width(2, |_| false), Ok((7, 41)));
        let (id, stamp) = ids.candidate_width(2, |_| false).unwrap();
        ids.claim(id, stamp);
        ids.claim(id + 1, stamp);
        assert_eq!(
            ids.candidate_width(2, |_| false),
            Err(SchedulingError::Full)
        );
        ids.retire(7);
        ids.retire(8);
        ids.next_stamp = 0x7fffffff;
        assert_eq!(
            ids.candidate_width(2, |s| s == 0x7fffffff || s == 1),
            Ok((7, 2))
        );
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/gpu/intel_gpu_parallel",
        smoke_parallel_identity_contiguous_blocks_fragmentation_and_reuse
    );

    fn smoke_parallel_wide_identity_contiguous_leases_and_fragmentation() -> TestResult {
        for width in [3u16, 4] {
            let mut ids = Identities::new();
            let groups = 64 / width;
            for group in 0..groups {
                let expected = group * width + 1;
                let (id, stamp) = ids.candidate_width(width, |_| false).unwrap();
                assert_eq!(id, expected);
                for lane in 0..width {
                    ids.claim(id + lane, stamp);
                }
            }
            assert_eq!(
                ids.candidate_width(width, |_| false),
                Err(SchedulingError::Full)
            );
            // Partial lane release is not a reusable group, even with a
            // trailing free slot at the end of firmware ID space.
            for lane in 0..width - 1 {
                ids.retire(1 + lane);
            }
            assert_eq!(
                ids.candidate_width(width, |_| false),
                Err(SchedulingError::Full)
            );
            ids.retire(width);
            ids.next_stamp = 0x7fffffff;
            assert_eq!(
                ids.candidate_width(width, |stamp| stamp == 0x7fffffff || stamp == 1),
                Ok((1, 2))
            );
            let (id, stamp) = ids.candidate_width(width, |_| false).unwrap();
            for lane in 0..width {
                ids.claim(id + lane, stamp);
            }
            assert_eq!(
                ids.candidate_width(width, |_| false),
                Err(SchedulingError::Full)
            );
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/gpu/intel_gpu_parallel",
        smoke_parallel_wide_identity_contiguous_leases_and_fragmentation
    );

    fn smoke_identity_pool_full_wrap_and_failed_preview() -> TestResult {
        let mut ids = Identities::new();
        assert_eq!(ids.candidate(|_| false), Ok((1, 1)));
        assert_eq!(
            ids.candidate(|_| false),
            Ok((1, 1)),
            "a failed preparation must not consume an identity"
        );
        for expected in 1..=64 {
            let (id, stamp) = ids.candidate(|_| false).unwrap();
            assert_eq!(id, expected);
            ids.claim(id, stamp);
        }
        assert_eq!(ids.candidate(|_| false), Err(SchedulingError::Full));
        ids.retire(7);
        ids.next_stamp = 0x7fffffff;
        assert_eq!(
            ids.candidate(|s| s == 0x7fffffff || s == 1 || s == 2),
            Ok((7, 3))
        );
        ids.claim(7, 0x7fffffff);
        assert_eq!(ids.next_stamp, 1);
        assert_eq!(ids.candidate(|_| false), Err(SchedulingError::Full));
        ids.retire(7);
        assert_eq!(ids.candidate(|s| s == 1), Ok((7, 2)));
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/gpu/intel_gpu_guc_gt",
        smoke_identity_pool_full_wrap_and_failed_preview
    );

    fn smoke_breadcrumb_fence_ready_matrix() -> TestResult {
        // Single lane, breadcrumb observed: signal before retirement.
        assert!(breadcrumb_fence_ready(true, true, false, false));
        // No breadcrumb yet, or a parallel child still running: no signal.
        assert!(!breadcrumb_fence_ready(false, true, false, false));
        assert!(!breadcrumb_fence_ready(true, false, false, false));
        // A payload breadcrumb never completes a pending GPU join.
        assert!(!breadcrumb_fence_ready(true, true, true, false));
        // Timed out, reset or killed: Hang at retirement, never Ok here,
        // even if a breadcrumb was observed on the way off the engine.
        assert!(!breadcrumb_fence_ready(true, true, false, true));
        assert!(!breadcrumb_fence_ready(false, false, true, true));
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/gpu/intel_gpu_guc_gt",
        smoke_breadcrumb_fence_ready_matrix
    );
}

/// Persistent GuC exec-queue ring accounting (#3507 P1): a queue
/// registered once appends jobs to a persistent ring instead of
/// building a fresh context per job. This is the ring-space /
/// seqno state machine: head is the last breadcrumb-observed
/// position, tail advances by job length with wrap padding, a job
/// that does not fit is refused (never overwrites unretired work),
/// and deregistration happens only on teardown/reset/ban — not
/// per job. Doorbell dispatch (P3) remains ungrounded in-tree and
/// is not modelled here; dispatch stays SCHED_CONTEXT.
#[cfg(test)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct PersistentQueueRing {
    pub ring_bytes: u32,
    pub head: u32,
    pub tail: u32,
    pub next_seqno: u32,
    pub registered: bool,
    pub banned: bool,
}

#[cfg(test)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum QueueAppend {
    /// Byte offset in ring, seqno stamp for the breadcrumb slot.
    Appended {
        offset: u32,
        seqno: u32,
        wrapped: bool,
    },
    RefuseNotRegistered,
    RefuseBanned,
    RefuseRingFull {
        free: u32,
    },
    RefuseBadJob,
}

#[cfg(test)]
impl PersistentQueueRing {
    pub(crate) const fn new(ring_bytes: u32) -> Self {
        Self {
            ring_bytes,
            head: 0,
            tail: 0,
            next_seqno: 1,
            registered: false,
            banned: false,
        }
    }
    pub(crate) fn register(&mut self) {
        self.registered = true;
    }
    /// Teardown/reset/ban: the only deregistration paths.
    pub(crate) fn deregister(&mut self, ban: bool) {
        self.registered = false;
        self.banned = ban;
        self.head = 0;
        self.tail = 0;
    }
    fn free_bytes(&self) -> u32 {
        if self.tail >= self.head {
            self.ring_bytes - (self.tail - self.head)
        } else {
            self.head - self.tail
        }
    }
    /// Append one job (8-byte aligned length). Keeps one job-slot
    /// of headroom so head==tail unambiguously means empty.
    pub(crate) fn append(&mut self, job_bytes: u32) -> QueueAppend {
        if self.banned {
            return QueueAppend::RefuseBanned;
        }
        if !self.registered {
            return QueueAppend::RefuseNotRegistered;
        }
        if job_bytes == 0 || job_bytes % 8 != 0 || job_bytes >= self.ring_bytes {
            return QueueAppend::RefuseBadJob;
        }
        let free = self.free_bytes();
        // Contiguous space at tail, else wrap to ring start.
        let (offset, wrapped, needed) = if self.tail + job_bytes <= self.ring_bytes {
            (self.tail, false, job_bytes)
        } else {
            (0, true, job_bytes + (self.ring_bytes - self.tail))
        };
        if needed + 8 > free {
            return QueueAppend::RefuseRingFull { free };
        }
        if wrapped && job_bytes + 8 > self.head && self.head != 0 {
            return QueueAppend::RefuseRingFull { free };
        }
        let seqno = self.next_seqno;
        self.next_seqno = self.next_seqno.wrapping_add(1).max(1);
        self.tail = offset + job_bytes;
        if self.tail == self.ring_bytes {
            self.tail = 0;
        }
        QueueAppend::Appended {
            offset,
            seqno,
            wrapped,
        }
    }
    /// Breadcrumb observed: head advances to the retired tail
    /// position, freeing ring space. Fence signalling at the
    /// breadcrumb is the merged P0 path, unchanged.
    pub(crate) fn retire_to(&mut self, new_head: u32) {
        if new_head < self.ring_bytes {
            self.head = new_head;
        }
    }
}

/// Persistent user exec queue (#3507 P2): a queue bound to one
/// user context and one VM for its whole life, as in Linux xe.
/// Registration/policy/scheduling-enable happen once at create;
/// submission is ring append (`PersistentQueueRing`), priority
/// updates go to the live registration, and deregistration
/// happens only on context close, ban or reset -- never per
/// job. A queue bound to a VM refuses work for any other VM
/// (PDP0/ASID stability). Doorbell dispatch (P3) stays
/// ungrounded; dispatch remains SCHED_CONTEXT.
#[cfg(test)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct PersistentUserQueue {
    pub ring: PersistentQueueRing,
    pub vm_id: u32,
    pub priority: u8,
    pub closed: bool,
}

#[cfg(test)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum UserQueueVerdict {
    Appended { offset: u32, seqno: u32 },
    RefuseClosed,
    RefuseWrongVm,
    RefuseRing(QueueAppend),
}

#[cfg(test)]
impl PersistentUserQueue {
    pub(crate) fn create(ring_bytes: u32, vm_id: u32, priority: u8) -> Self {
        let mut ring = PersistentQueueRing::new(ring_bytes);
        ring.register();
        Self {
            ring,
            vm_id,
            priority,
            closed: false,
        }
    }
    /// Submit one job for `vm_id`: append, never re-register.
    pub(crate) fn submit(&mut self, vm_id: u32, job_bytes: u32) -> UserQueueVerdict {
        if self.closed {
            return UserQueueVerdict::RefuseClosed;
        }
        if vm_id != self.vm_id {
            return UserQueueVerdict::RefuseWrongVm;
        }
        match self.ring.append(job_bytes) {
            QueueAppend::Appended { offset, seqno, .. } => {
                UserQueueVerdict::Appended { offset, seqno }
            }
            other => UserQueueVerdict::RefuseRing(other),
        }
    }
    /// Priority KLV update on the live registration; returns
    /// false once closed/banned (caller must not emit the KLV).
    pub(crate) fn set_priority(&mut self, priority: u8) -> bool {
        if self.closed || self.ring.banned {
            return false;
        }
        self.priority = priority;
        true
    }
    /// Context close / ban / reset: the only teardown paths.
    pub(crate) fn destroy(&mut self, ban: bool) {
        self.closed = true;
        self.ring.deregister(ban);
    }
}

#[cfg(test)]
mod persistent_user_queue_tests {
    use super::*;
    #[test]
    fn queue_lives_across_jobs_and_binds_one_vm() {
        let mut q = PersistentUserQueue::create(8192, 7, 1);
        assert!(matches!(
            q.submit(7, 64),
            UserQueueVerdict::Appended { seqno: 1, .. }
        ));
        assert!(matches!(
            q.submit(7, 64),
            UserQueueVerdict::Appended { seqno: 2, .. }
        ));
        assert_eq!(q.submit(8, 64), UserQueueVerdict::RefuseWrongVm);
        assert!(q.set_priority(3));
        q.destroy(false);
        assert_eq!(q.submit(7, 64), UserQueueVerdict::RefuseClosed);
        assert!(!q.set_priority(0));
    }
}
