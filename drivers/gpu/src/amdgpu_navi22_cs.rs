// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The RDNA2 card backend of the generic `AMDGPU_CS` / GEM / VA path:
//! an `amdgpu_cs::Submitter` over the verified kernel queues
//! (`amdgpu_navi22_submit`) of Navi 22's cold boot or Raphael's graphics
//! coordinator (`amdgpu_rdna2_client`), and the card's client VRAM heap
//! (`amdgpu_gem::register_vram_heap`).
//!
//! Clients' address spaces are the generic per-open `amdgpu_vm::VmState`
//! (GMC 11 layout, which GMC 10 shares; tables in system memory). Jobs run
//! on GFXHUB VMIDs 1–7, the contexts `amdgpu_gmc_navi22` lends for client
//! work (8–15 stay KFD's, as gmc_v10_0_sw_init sets `first_kfd_vmid` 8 and
//! amdgpu_vmid_mgr_init manages only VMIDs below it), granted per job by the
//! generic `amdgpu_vmid::VmidManager` as `amdgpu_vmid_grab` does with
//! concurrent flushes (every GC 10.3 part):
//!
//! - a job first needs some VMID with no unfinished job on any ring, or it
//!   waits (`amdgpu_vmid_grab_idle`), so one busy client cannot starve the
//!   others;
//! - it reuses the most recent VMID its own space used at the same root
//!   (`amdgpu_vmid_grab_used`) and flushes only when the space removed a
//!   mapping since that VMID's flush (`VmState::tlb_seq`) or that flush ran
//!   on another ring and has not completed; otherwise it takes the idle VMID
//!   and flushes;
//! - it rewrites the VMID's IH LUT entry (`gmc_v10_0_emit_pasid_mapping`)
//!   when the VMID last mapped another PASID or that write may not have run,
//!   so a fault's IV names the client's PASID and reaches its
//!   `AMDGPU_INFO_GPUVM_FAULT` (`amdgpu_vmid::record_fault`).
//!
//! A flush, or a job of another scheduler entity (`(VmState::owner, ctx)`),
//! makes the ring wait for its previous job first; consecutive jobs of one
//! entity pipeline. No `AMDGPU_VM_OP_RESERVE_VMID` (`grab_reserved`): there
//! is no SPM/debugger user.
//!
//! Tickets are `ring << 32 | sequence`; the ring index carries the GPU
//! recovery epoch above its four ring-id bits, so a ticket from before a
//! recovery retains its original submitter and terminal error instead of
//! being compared with the new queues' sequences. Only writebacks observed
//! before abandonment permit memory retirement.
//!
//! A recovery registers a new submitter with a fresh manager, so every VMID
//! is flushed and remapped before its next use, as `amdgpu_vm_flush` does
//! after `amdgpu_vmid_had_gpu_reset`.
//!
//! VM programming has a dedicated writeback before client IBs. VMID reuse
//! waits for that writeback while active jobs retain their own final fences.
//! Per-ring FIFO admission parks later clients; the head waits for any fence
//! IRQ or its hard deadline, with per-future wakers and cancellation cleanup.
//! Dependencies travel with the job: `submit` queues it behind its fences
//! and returns its scheduler ticket at once, and one drainer per ring waits
//! (5 s at most) and emits in queue order. The admission permit is held
//! only around each emit attempt, never across a throttle wait.
use alloc::boxed::Box;
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use core::future::Future;
use core::pin::Pin;

use narf_filesystem::FsError;
use narf_lib::sync::IrqSafeSpinLock;

use crate::amdgpu_cp_navi22::FenceReader;
use crate::amdgpu_navi22_submit::{Ib, Ring, RingState, VmRef};
use crate::amdgpu_uapi as uapi;

#[path = "amdgpu_navi22_jobs.rs"]
mod jobs;
static CURRENT: IrqSafeSpinLock<Option<Weak<Submitter>>> = IrqSafeSpinLock::new(None);

/// How many times every client submission was abandoned (kernel tests).
#[cfg(feature = "kernel-test")]
static ABANDONED: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);
#[cfg(feature = "kernel-test")]
pub(crate) fn abandoned() -> u32 {
    ABANDONED.load(core::sync::atomic::Ordering::Acquire)
}
pub(crate) fn abandon(error: FsError) {
    #[cfg(feature = "kernel-test")]
    ABANDONED.fetch_add(1, core::sync::atomic::Ordering::AcqRel);
    let current = CURRENT.lock().as_ref().and_then(Weak::upgrade);
    if let Some(current) = current {
        current.jobs.lock().finish(error);
    }
    crate::amdgpu_fence_navi22::notify_all();
}
pub(crate) fn hung(engine: crate::amdgpu_fence_navi22::Engine, generation: u64) {
    use crate::amdgpu_fence_navi22::Engine;
    let ring = match engine {
        Engine::Gfx => 0,
        Engine::Compute => 1,
        Engine::Sdma0 => 2,
        Engine::Sdma1 => 3,
        Engine::Sdma2 => 8,
        Engine::Sdma3 => 9,
        _ => return,
    };
    let current = CURRENT.lock().as_ref().and_then(Weak::upgrade);
    if let Some(current) = current.filter(|current| current.epoch == generation) {
        let _ = current.progress();
        // Failure-only evidence, before recovery withdraws this owner.
        // This is the raw VM-programming writeback, not a completion proof
        // for the client job: a job may reuse a VM without a new VM fence.
        if let Some(slot) = fence_slot(ring) {
            use core::fmt::Write;
            let vm = current.reader.vm_completed(slot);
            let _ = writeln!(
                narf_console::Writer,
                "amdgpu: navi22 ring {engine:?} VM programming writeback {vm:?}"
            );
        }
        current.jobs.lock().hang(ring);
    }
    crate::amdgpu_fence_navi22::notify_all();
}

/// A fence interrupt (GFX EOP, SDMA/VCN/JPEG trap), as
/// `amdgpu_fence_process` runs from the IRQ handler: sample the ring that
/// signalled, so its jobs signal (and are stamped with their signal time)
/// at the interrupt, not when a client next asks. Rings a trap cannot
/// name — KIQ, whose EOP shares the compute queue, and VCN/JPEG, whose
/// instance covers several media rings — sample every ring, as before.
pub(crate) fn fence_interrupt(engine: crate::amdgpu_fence_navi22::Engine) {
    use crate::amdgpu_fence_navi22::Engine;
    if let Some(current) = current(crate::amdgpu_fence_navi22::generation()) {
        let id = match engine {
            Engine::Gfx => Some(0),
            Engine::Compute => Some(1),
            Engine::Sdma0 => Some(2),
            Engine::Sdma1 => Some(3),
            Engine::Sdma2 => Some(8),
            Engine::Sdma3 => Some(9),
            Engine::Kiq | Engine::Vcn0 | Engine::Vcn1 | Engine::Jpeg => None,
        };
        match id {
            Some(id) => {
                let _ = current.progress_ring(id);
            }
            None => {
                let _ = current.progress();
            }
        }
    }
}
/// The current submitter of `generation`, if one is registered.
fn current(generation: u64) -> Option<Arc<Submitter>> {
    let current = CURRENT.lock().as_ref().and_then(Weak::upgrade);
    current.filter(|current| current.epoch == generation)
}
/// A VCN engine reset force-completed `cancelled` (client ring, last
/// completed, last emitted): those jobs end with `-ECANCELED`
/// (`amdgpu_fence_driver_force_completion`). Called before the forced
/// fences are written, so no job retires without its error.
pub(crate) fn media_reset(
    cancelled: &[crate::amdgpu_vcn_navi22::idle::Cancelled],
    generation: u64,
) {
    if let Some(current) = current(generation) {
        let mut jobs = current.jobs.lock();
        for &(ring, after, upto) in cancelled {
            let id = crate::amdgpu_vcn_navi22_cs::FIRST_ID + ring.index();
            jobs.cancel(id, after, upto);
        }
    }
}
/// A media job timed out and nothing resets its ring (recovery disabled or
/// spent): `-ETIME` on the job, `drm_sched_suspend_timeout`.
pub(crate) fn media_timed_out(ring: crate::amdgpu_navi22_submit::MediaRing, generation: u64) {
    if let Some(current) = current(generation) {
        let _ = current.progress();
        let id = crate::amdgpu_vcn_navi22_cs::FIRST_ID + ring.index();
        current.jobs.lock().time_out(id);
    }
}
/// A media job timed out and the GPU recovers (`amdgpu_job_timedout`'s
/// `-ETIME` and `amdgpu_device_gpu_recover`): as for a kernel queue, the
/// job is guilty and every other job is abandoned.
pub(crate) fn media_hung(ring: crate::amdgpu_navi22_submit::MediaRing, generation: u64) {
    if let Some(current) = current(generation) {
        let _ = current.progress();
        let id = crate::amdgpu_vcn_navi22_cs::FIRST_ID + ring.index();
        current.jobs.lock().hang(id);
    }
    crate::amdgpu_fence_navi22::notify_all();
}

const RINGS: [Option<Ring>; 10] = [
    Some(Ring::Gfx),
    Some(Ring::Compute),
    Some(Ring::Sdma(0)),
    Some(Ring::Sdma(1)),
    None,
    None,
    None,
    None,
    Some(Ring::Sdma(2)),
    Some(Ring::Sdma(3)),
];
fn fence_slot(id: usize) -> Option<usize> {
    match id {
        0..=3 => Some(id),
        8..=9 => Some(id - 4),
        _ => None,
    }
}
/// Bound on waiting out the per-ring throttle or for an idle VMID before
/// giving up with EBUSY.
const THROTTLE_NS: u64 = 10_000_000_000; // linux: n/a (NARF policy)
/// How long a cached fence sample stays fresh without an interrupt: a lost
/// IRQ must not leave a query stale forever. One fence poll interval
/// (`amdgpu_fence_navi22::POLL_US`).
const SAMPLE_MAX_AGE_NS: u64 = 1_000_000; // linux: n/a (NARF poll policy)
/// Cap on one `wait_change` park in `wait_for`: a lost IRQ must not sleep
/// out the whole ticket deadline.
const POLL_CAP_NS: u64 = 1_000_000; // linux: n/a (NARF poll policy)

/// `amdgpu_ctx_get_entity` for this ASIC: gfx ring 0, compute rings 0–3 on
/// the one kernel compute queue, one entity per SDMA engine.
pub fn ring_id(ip_type: u32, ip_instance: u32, ring: u32) -> Option<usize> {
    match (ip_type, ip_instance, ring) {
        (uapi::AMDGPU_HW_IP_GFX, 0, 0) => Some(0),
        (uapi::AMDGPU_HW_IP_COMPUTE, 0, 0..=3) => Some(1),
        (uapi::AMDGPU_HW_IP_DMA, 0, r @ 0..=1) => Some(2 + r as usize),
        (uapi::AMDGPU_HW_IP_DMA, 0, r @ 2..=3) => Some(6 + r as usize),
        // VCN decode/encode and JPEG: ids 4..=7 (amdgpu_vcn_navi22_cs).
        _ => crate::amdgpu_vcn_navi22_cs::ring_id(ip_type, ip_instance, ring),
    }
}

/// RDNA2 has no gang scheduler: all IBs must name exactly one userspace
/// entity, even when several logical compute rings share a hardware queue.
/// Run before dependency waits and BO placement, and recheck at submission.
fn submission_ring(ibs: &[crate::amdgpu_cs::Ib]) -> Result<usize, FsError> {
    let first = ibs.first().ok_or(FsError::InvalidData)?;
    let entity = (first.ip_type, first.ip_instance, first.ring);
    let id = ring_id(entity.0, entity.1, entity.2).ok_or(FsError::InvalidData)?;
    if ibs.iter().any(|ib| {
        (ib.ip_type, ib.ip_instance, ib.ring) != entity
            || ib.flags & (uapi::AMDGPU_IB_FLAGS_SECURE | uapi::AMDGPU_IB_FLAG_CE) != 0
    }) {
        return Err(FsError::InvalidData);
    }
    Ok(id)
}
/// Ticket ring ids: four original kernel queues, four media rings, SDMA2/3.
pub const RING_IDS: usize = 10; // linux: n/a (NARF ticket ring ids)
/// IBs one job may carry on ring `id`, as `AMDGPU_INFO_MAX_IBS` reports it
/// (Linux's `amdgpu_ring_max_ibs`): what the native queue accepts,
/// `amdgpu_navi22_submit::validate` for the kernel queues and
/// `validate_media` for VCN/JPEG. Mesa's RADV packs a submission's IBs up to
/// this count and always spends one on its preamble, so a count of one fits no
/// command buffer at all. 0 for an id the card does not run.
pub(crate) fn ring_max_ibs(id: usize) -> u32 {
    if (crate::amdgpu_vcn_navi22_cs::FIRST_ID..8).contains(&id) {
        crate::amdgpu_navi22_submit::MEDIA_MAX_IBS as u32
    } else if id < RING_IDS {
        match RINGS[id] {
            Some(ring) => crate::amdgpu_navi22_submit::max_ibs(ring) as u32,
            None => 0,
        }
    } else {
        0
    }
}
/// The ticket ring index of ring `id` in recovery epoch `epoch`.
pub const fn ring_index(epoch: u64, id: usize) -> u32 {
    ((epoch as u32 & 0x07ff_ffff) << 4) | id as u32
}
/// Whether `ticket` completed, given each ring's completed sequence in
/// `epoch`. Tickets of another epoch were abandoned by a recovery.
/// `completed` holds the first `N` ring ids' sequences (`RING_IDS` in
/// production); a ring beyond them has completed nothing.
pub fn job_done<const N: usize>(epoch: u64, completed: [u32; N], ticket: u64) -> bool {
    let index = (ticket >> 32) as u32;
    if index & !15 != ring_index(epoch, 0) {
        return true;
    }
    let done = completed.get((index & 15) as usize).copied().unwrap_or(0);
    crate::amdgpu_fence_navi22::signaled(done, ticket as u32)
}
/// The ring's scheduler entity for a job: Linux compares the entity's fence
/// context (`ring->current_ctx`), one per (open's VM, context) and ring. Low
/// 32 bits of the never-reused `VmState::owner` above the context id; 0 is
/// reserved for "none" and never produced (owners start at 1).
pub const fn entity(owner: u64, ctx_id: u32) -> u64 {
    owner << 32 | ctx_id as u64
}
/// The submission request `amdgpu_vmid_grab` decides on, for a job of `vm`
/// at root `pd_addr` on ticket ring `ring`.
pub fn grab_request(
    vm: &crate::amdgpu_vm::VmState,
    pd_addr: u64,
    pasid: crate::amdgpu_vmid::Pasid,
    ring: u32,
) -> crate::amdgpu_vmid::GrabRequest {
    crate::amdgpu_vmid::GrabRequest {
        owner: vm.owner(),
        pd_addr,
        tlb_seq: vm.tlb_seq(),
        pasid,
        ring,
    }
}
/// The ring-side VM state of a job granted `grant`.
pub fn vm_ref(
    request: &crate::amdgpu_vmid::GrabRequest,
    grant: crate::amdgpu_vmid::Grant,
) -> VmRef {
    VmRef {
        vmid: grant.vmid,
        page_table_base: request.pd_addr,
        pasid: request.pasid,
        flush: grant.needs_flush,
        map_pasid: grant.map_pasid,
    }
}
/// A fresh manager over the client VMIDs `amdgpu_gmc_navi22` lent.
pub fn vmid_manager(
    lent: &crate::amdgpu_gmc_navi22::ClientVmids,
) -> crate::amdgpu_vmid::VmidManager {
    let (first, last) = lent.range();
    crate::amdgpu_vmid::VmidManager::new(first, last)
}

/// The Navi 22 queues behind `AMDGPU_CS` on DRM card `card`.
#[derive(Debug)]
pub struct Submitter {
    card: u32,
    epoch: u64,
    reader: FenceReader,
    /// GFXHUB client VMIDs (gfx, compute and both SDMA engines all
    /// translate through GFXHUB on GC 10.3). Touched only under the
    /// platform owner, beside the submission it grants.
    vmids: IrqSafeSpinLock<crate::amdgpu_vmid::VmidManager>,
    /// One lock per ring, not one for all ten: a submit on the GFX ring
    /// never waits on a submit (or a fence sample) on an SDMA ring, and a
    /// fence sample never blocks another ring's emit.
    rings: [IrqSafeSpinLock<RingState>; RING_IDS],
    admission: [crate::amdgpu_admission::Queue; RING_IDS],
    /// Scheduler sequences per ring id, handed out at queue time. A ticket
    /// is not a hardware fence: the drainer allocates the hardware fence
    /// when it emits the job.
    tickets: IrqSafeSpinLock<[u32; RING_IDS]>,
    /// Per-ring FIFO of jobs waiting to emit. One drainer per ring serves
    /// its queue in order; `submit` only enqueues.
    queues: [crate::amdgpu_cs::SubmitQueue; RING_IDS],
    jobs: IrqSafeSpinLock<jobs::Jobs>,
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
    /// Linux sends on first GFX use and clears after a second idle.
    /// GFX submissions own it; the idle watch task drives the clear
    /// side. No other ring touches it.
    workload: IrqSafeSpinLock<crate::amdgpu_workload_profile::WorkloadProfile>,
}

impl Submitter {
    fn vm_progress(&self) -> Option<[u32; RING_IDS]> {
        let mut completed = [0; RING_IDS];
        for (id, value) in completed.iter_mut().enumerate() {
            if let Some(slot) = fence_slot(id).filter(|&slot| self.reader.present(slot)) {
                *value = self.reader.vm_completed(slot).ok()?;
            }
        }
        Some(completed)
    }
    /// The per-ring completed sequences, cached and updated from IRQ: a
    /// fence query reads the cache, not the device. A full sample runs
    /// only when an interrupt landed since the last one, or the cached
    /// snapshot is older than `SAMPLE_MAX_AGE_NS` (a lost IRQ must not
    /// leave a query stale forever). The cached path still observes and
    /// retires, so a job emitted after the last sample retires as soon as
    /// its sequence is already covered — with no MMIO at all.
    fn progress(&self) -> Option<[u32; RING_IDS]> {
        use core::sync::atomic::Ordering;
        if self.epoch != crate::amdgpu_fence_navi22::generation() {
            self.jobs.lock().finish(FsError::Canceled);
            return None;
        }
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
        let completed = match self.sample_progress() {
            Some(completed) => completed,
            None => {
                self.jobs.lock().finish(FsError::NoDevice);
                crate::amdgpu_fence_navi22::notify_all();
                return None;
            }
        };
        self.last_change.store(changed, Ordering::Release);
        self.sampled_at
            .store(narf_time::monotonic_ns(), Ordering::Release);
        if self.epoch != crate::amdgpu_fence_navi22::generation() {
            self.jobs.lock().finish(FsError::Canceled);
            return None;
        }
        {
            let mut jobs = self.jobs.lock();
            // Unregister may have withdrawn a media reader while this
            // sample was in flight. Do not use that partial snapshot as a
            // retirement witness after abandonment.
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
        if self.epoch != crate::amdgpu_fence_navi22::generation() {
            self.jobs.lock().finish(FsError::Canceled);
            return None;
        }
        if self.jobs.lock().terminal.is_some() {
            return None;
        }
        let sampled = if let Some(slot) = fence_slot(id) {
            if self.reader.present(slot) {
                self.reader.completed(slot).ok()
            } else {
                Some(0)
            }
        } else {
            crate::amdgpu_vcn_navi22_cs::completed(id - crate::amdgpu_vcn_navi22_cs::FIRST_ID).ok()
        };
        let Some(seq) = sampled else {
            // A failed sample is device loss, as in `progress()`: finish
            // the ledger so no waiter wedges on a fence that will never
            // land.
            self.jobs.lock().finish(FsError::NoDevice);
            crate::amdgpu_fence_navi22::notify_all();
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
    fn sample_progress(&self) -> Option<[u32; RING_IDS]> {
        let mut completed = [0; RING_IDS];
        for (i, c) in completed.iter_mut().enumerate() {
            *c = if let Some(slot) = fence_slot(i) {
                if self.reader.present(slot) {
                    self.reader.completed(slot).ok()?
                } else {
                    0
                }
            } else {
                crate::amdgpu_vcn_navi22_cs::completed(i - crate::amdgpu_vcn_navi22_cs::FIRST_ID)
                    .ok()?
            };
        }
        Some(completed)
    }
    async fn wait_for(&self, ticket: u64, deadline_ns: u64) -> Result<bool, FsError> {
        // A ticket of another recovery epoch was abandoned by that
        // recovery; report done so waiters cannot wedge.
        if (ticket >> 32) as u32 & !15 != ring_index(self.epoch, 0) {
            return Ok(true);
        }
        loop {
            let observed = crate::amdgpu_fence_navi22::change_sequence();
            let completed = self.progress();
            if let Some(error) = self.jobs.lock().error(ticket) {
                return Err(error);
            }
            if self.jobs.lock().retired(ticket) {
                return Ok(true);
            }
            let completed = completed.ok_or(FsError::NoDevice)?;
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
            // A lost IRQ must not sleep out the whole ticket deadline: cap
            // each park at one poll interval, as `nap()` does.
            let cap = deadline_ns.min(narf_time::monotonic_ns().saturating_add(POLL_CAP_NS));
            crate::amdgpu_fence_navi22::wait_change(observed, cap).await;
        }
    }
    /// Linux `amdgpu_gfx_profile_ring_begin_use` on the GFX ring: the
    /// first submission of a busy period sends
    /// `SetWorkloadMask(FULLSCREEN_3D_MASK)` and spawns the idle watch;
    /// later submissions only bump the generation. A failed send rolls
    /// the period back so the next submission retries; the submission
    /// itself is never failed by a hint. Runs before admission, holding
    /// no lock, so the mailbox transaction can never stall the submit
    /// path's owners.
    async fn begin_gfx_workload(&self) {
        use crate::amdgpu_workload_profile::{BeginUse, FULLSCREEN_3D_MASK};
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
                    "amdgpu: navi22 workload mask set: {error:?}"
                );
                self.workload.lock().abort_begin_use();
            }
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
            crate::amdgpu_fence_navi22::wait_change(observed, deadline_ns).await;
        }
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
            if let Some(error) = job.health.error().or(self.jobs.lock().terminal) {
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
        if let Some(error) = health.error().or(self.jobs.lock().terminal) {
            return Err(error);
        }
        if vm.geometry() != crate::amdgpu_vm::Geometry::GMC11 {
            return Err(FsError::InvalidData);
        }
        let ibs: Vec<Ib> = submission.ibs.iter().map(Ib::from).collect();
        let page_table_base = vm.root_pde().ok_or(FsError::InvalidData)?;
        let pasid = vm.pasid().ok_or(FsError::NoSpace)?;
        let index = ring_index(self.epoch, id);
        let request = grab_request(vm, page_table_base, pasid, index);
        let context = entity(request.owner, submission.ctx_id);
        let deadline = narf_time::monotonic_ns().saturating_add(THROTTLE_NS);
        if (crate::amdgpu_vcn_navi22_cs::FIRST_ID..8).contains(&id) {
            // VCN/JPEG: MMHUB VMIDs of their own (amdgpu_vcn_navi22_cs).
            // No admission permit here: the media submit runs its own
            // throttle loop internally, with no hook to release a
            // permit mid-call, and the drainer is this ring's only
            // submitter, so the permit would guard nothing.
            let progress = || self.progress();
            let seq =
                crate::amdgpu_vcn_navi22_cs::submit(vm, submission, request, self.epoch, &progress)
                    .await?;
            self.jobs
                .lock()
                .published(job.ticket, u64::from(index) << 32 | u64::from(seq), 0);
            let _ = self.progress();
            return Ok(());
        }
        let ring = RINGS[id].ok_or(FsError::InvalidData)?;
        if !fence_slot(id).is_some_and(|slot| self.reader.present(slot)) {
            return Err(FsError::InvalidData);
        }
        // The ring writes the user fence after the job fence when the
        // slot is 4-byte aligned; otherwise the CPU fallback writes on
        // retire. The ticket index is this ring's, the sequence fills
        // in at emit time.
        let user_fence = submission
            .user_fence_addr
            .filter(|&address| address % 4 == 0)
            .map(|address| (address, index));
        loop {
            // The admission permit is held only around one emit
            // attempt: a throttle or VMID wait must not park it.
            let throttle = {
                let _permit = self.admit(id).await?;
                let observed = crate::amdgpu_fence_navi22::change_sequence();
                // Sample progress and the VM writebacks WITHOUT the owner:
                // a stale sample is conservative for VMID reuse (it can
                // only say "not done" for a job that since completed), and
                // a fence sample on this ring must never block another
                // ring's emit.
                let completed = self.progress().ok_or(FsError::NoDevice)?;
                let vm_completed = self.vm_progress().ok_or(FsError::NoDevice)?;
                let epoch = self.epoch;
                let done = |t| {
                    if t & (1 << 63) != 0 {
                        job_done(epoch, vm_completed, t & !(1 << 63))
                    } else {
                        job_done(epoch, completed, t)
                    }
                };
                // amdgpu_ib_schedule takes no GFXOFF reference: a
                // submission writes only the ring (system memory) and
                // the doorbell, which wakes GC from GFXOFF itself. A
                // lease here sent DisallowGfxOff/AllowGfxOff around every
                // job, the AllowGfxOff landing while the job ran.
                // The owner covers only the grab-to-commit window:
                // `VmidManager::grab` does not reserve, so the grant,
                // the ring emit and the commit must stay atomic against
                // another client's grab of the same VMID. No fence
                // sample and no wait happens under it.
                let mut owner = crate::amdgpu_rdna2_client::lock().await;
                let boot = owner.owner().ok_or(FsError::NoDevice)?;
                if health.reset_epoch() != crate::amdgpu_ctx::recoveries() {
                    health.mark_canceled();
                    return Err(FsError::Canceled);
                }
                if let Some(error) = health.error().or(self.jobs.lock().terminal) {
                    return Err(error);
                }
                let grant = self.vmids.lock().grab(request, &done);
                let Some(grant) = grant else {
                    // amdgpu_vmid_grab_idle: every client VMID still has
                    // an unfinished job; wait without the owner and
                    // without the permit.
                    drop(owner);
                    drop(_permit);
                    if narf_time::monotonic_ns() >= deadline {
                        return Err(FsError::Busy);
                    }
                    crate::amdgpu_fence_navi22::wait_change(observed, deadline).await;
                    continue;
                };
                let result = {
                    let mut ring_state = self.rings[id].lock();
                    boot.submit(
                        ring,
                        &mut ring_state,
                        vm_ref(&request, grant),
                        context,
                        &ibs,
                        user_fence,
                    )
                };
                match result {
                    Ok(seq) => {
                        let ticket = u64::from(index) << 32 | u64::from(seq);
                        self.vmids.lock().commit_with_flush(
                            request,
                            grant,
                            ticket,
                            ticket | (1 << 63),
                        );
                        if user_fence.is_some() {
                            self.written.note(ticket);
                        }
                        self.jobs.lock().published(job.ticket, ticket, grant.vmid);
                        break;
                    }
                    Err(crate::amdgpu_cp_navi22::Error::Busy) => {
                        boot.fences(ring).map_err(|_| FsError::NoDevice)?.1
                    }
                    Err(crate::amdgpu_cp_navi22::Error::Invalid) => {
                        return Err(FsError::InvalidData)
                    }
                    Err(_) => return Err(FsError::NoDevice),
                }
            };
            // Two jobs in flight: wait for the older without the owner
            // and without the permit (dropped at the attempt's end).
            // The throttle sequence is a hardware fence, not a
            // scheduler ticket.
            let oldest = u64::from(index) << 32 | u64::from(throttle);
            if !self.wait_hw(oldest, deadline).await? {
                return Err(FsError::Busy);
            }
        }
        let _ = self.progress();
        Ok(())
    }
}

impl crate::amdgpu_cs::Submitter for Submitter {
    fn validate_submission(
        &self,
        submission: &crate::amdgpu_cs::Submission,
    ) -> Result<(), FsError> {
        self.jobs.lock().terminal.map_or(Ok(()), Err)?;
        submission_ring(&submission.ibs).map(|_| ())
    }
    fn ring_for(&self, ip_type: u32, ip_instance: u32, ring: u32) -> Option<u32> {
        ring_id(ip_type, ip_instance, ring)
            .filter(|id| fence_slot(*id).is_none_or(|slot| self.reader.present(slot)))
            .map(|id| ring_index(self.epoch, id))
    }
    /// `ring` is a ticket ring index (`ring_for`); its low four bits are the
    /// ring id.
    fn max_ibs(&self, ring: u32) -> u32 {
        ring_max_ibs((ring & 15) as usize)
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
        let id = (ticket >> 32) as usize & 15;
        let _ = self.progress_ring(id);
        let jobs = self.jobs.lock();
        jobs.retired(ticket) || jobs.error(ticket).is_some()
    }
    fn retired(&self, ticket: u64) -> bool {
        if self.jobs.lock().retired(ticket) {
            return true;
        }
        let id = (ticket >> 32) as usize & 15;
        let _ = self.progress_ring(id);
        self.jobs.lock().retired(ticket)
    }
    fn error(&self, ticket: u64) -> Option<FsError> {
        if let Some(error) = self.jobs.lock().error(ticket) {
            return Some(error);
        }
        let id = (ticket >> 32) as usize & 15;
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
        vm: &'a crate::amdgpu_vm::VmState,
        submission: &'a crate::amdgpu_cs::Submission,
        health: &'a alloc::sync::Arc<crate::amdgpu_ctx::Health>,
        deps: &'a [alloc::sync::Arc<dyn narf_filesystem::DrmFence>],
    ) -> Pin<Box<dyn Future<Output = Result<u64, FsError>> + Send + 'a>> {
        Box::pin(async move {
            if health.reset_epoch() != crate::amdgpu_ctx::recoveries() {
                health.mark_canceled();
                return Err(FsError::Canceled);
            }
            if let Some(error) = health.error().or(self.jobs.lock().terminal) {
                return Err(error);
            }
            let id = submission_ring(&submission.ibs)?;
            if RINGS[id] == Some(Ring::Gfx) {
                // Linux `amdgpu_gfx_profile_ring_begin_use`: the first GFX
                // submission of a busy period sends the FULLSCREEN_3D
                // workload mask and spawns the idle watch. Compute, SDMA
                // and media submissions never touch the profile.
                self.begin_gfx_workload().await;
            }
            if vm.geometry() != crate::amdgpu_vm::Geometry::GMC11 {
                return Err(FsError::InvalidData);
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
                let Some(this) = CURRENT.lock().as_ref().and_then(Weak::upgrade) else {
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

/// The client VRAM chunk, retained across recoveries (it is published, so no
/// later owner recycles it), with the heap it backs.
static CLIENT_VRAM: IrqSafeSpinLock<
    Option<(crate::amdgpu_vram::Reservation, crate::amdgpu_gem::VramHeap)>,
> = IrqSafeSpinLock::new(None);
/// The client heap, for a hibernation that must put it back after a refused
/// eviction.
pub(crate) fn client_heap() -> Option<crate::amdgpu_gem::VramHeap> {
    CLIENT_VRAM.lock().as_ref().map(|(_, heap)| heap.clone())
}
/// The client VMIDs lent by the memory owner, kept for its lifetime.
static CLIENT_VMIDS: IrqSafeSpinLock<Option<crate::amdgpu_gmc_navi22::ClientVmids>> =
    IrqSafeSpinLock::new(None);

/// The DRM card index of the bound RDNA2 card: a discrete part or Raphael.
pub fn drm_card() -> Option<u32> {
    (0..crate::drm_registry::count() as u32).find(|&i| {
        crate::drm_registry::driver_name(i) == Some("amdgpu")
            && crate::drm_registry::pci_id(i).is_some_and(|(vid, did)| {
                crate::amdgpu_rdna2::for_pci_id(vid, did).is_some()
                    || crate::amdgpu_rdna2::apu_for_pci_id(vid, did)
                        == Some(&crate::amdgpu_rdna2::RAPHAEL)
            })
    })
}

/// Let the card's clients submit on `boot`'s verified queues and place
/// buffers in VRAM. Called with the platform owner held, after a cold boot or
/// recovery whose ring/IB tests passed. Failures are reported, never fatal.
pub async fn register(boot: &mut crate::amdgpu_navi22_boot::ColdBoot) {
    use core::fmt::Write;
    let Some(card) = drm_card() else {
        return;
    };
    let Some(reader) = boot.client_fence_reader() else {
        return;
    };
    // Publish the SDMA copy/clear engine whenever the stage can be
    // reserved, independent of the unmapped pool: on a ReBAR system there
    // is no VRAM past the BAR, but visible VRAM still moves and clears
    // through the engine. Before this the engine only existed when an
    // unmapped pool existed, so a ReBAR system had no engine at all.
    let engine_ready = crate::amdgpu_rdna2_vram::publish(card, boot).is_ok();
    if engine_ready {
        crate::amdgpu_gem::register_vram_transfer(
            card,
            Some(crate::amdgpu_rdna2_vram::reader(card)),
        );
        crate::amdgpu_gem::register_vram_clearer(card, Some(crate::amdgpu_rdna2_vram::clearer()));
    }
    let hidden_ready = boot.unmapped_pool().is_some() && engine_ready;
    let lent = match boot.reserve_client_vmids() {
        Ok(lent) => lent,
        Err(error) => {
            let _ = writeln!(
                narf_console::Writer,
                "amdgpu: navi22 no client VMIDs: {error:?}"
            );
            return;
        }
    };
    let vmids = vmid_manager(&lent);
    let (first, last) = lent.range();
    *CLIENT_VMIDS.lock() = Some(lent);
    {
        let mut client = CLIENT_VRAM.lock();
        if client.is_none() {
            match boot.reserve_client_vram() {
                Ok(heap) => *client = Some(heap),
                Err(error) => {
                    let _ = writeln!(
                        narf_console::Writer,
                        "amdgpu: navi22 no client VRAM heap: {error:?}"
                    );
                }
            }
        }
        if let Some((chunk, heap)) = client.as_mut() {
            if hidden_ready && heap.unmapped.is_none() {
                heap.unmapped = boot
                    .unmapped_pool()
                    .map(|pool| crate::amdgpu_gem::UnmappedHeap {
                        pool,
                        clear: crate::amdgpu_rdna2_vram::clearer(),
                        transfer: Some(crate::amdgpu_rdna2_vram::reader(card)),
                    });
            }
            crate::amdgpu_gem::register_vram_heap(card, heap.clone());
            // Evictions see every buffer of the card, framebuffer-only ones
            // included, as TTM's LRU does.
            crate::amdgpu_gem::set_lru_eviction(card, true);
            // amdgpu_vm_pt_create on a dGPU: client page tables live in this
            // CPU-visible VRAM, committed by the HDP flush (both hubs walk
            // them; MMHUB cannot walk system-RAM tables). Before any job:
            // existing spaces move in, or are rewritten after a VRAM loss.
            if let Ok(gmc) = boot.memory() {
                crate::amdgpu_vm::register_table_heap(
                    card,
                    crate::amdgpu_vm::TableHeap {
                        pool: heap.pool.clone(),
                        fb_base: heap.fb_base,
                        fb_offset: heap.fb_offset,
                        hdp: Arc::new(gmc.hdp_flusher()),
                    },
                );
            }
            let _ = writeln!(
                narf_console::Writer,
                "amdgpu: navi22 client VRAM heap {} MiB, VMIDs {first}-{last}",
                chunk.size() >> 20
            );
        }
    }
    crate::amdgpu_vcn_navi22_cs::register(boot, first, last);
    crate::amdgpu_rdna2_client::set_backend(crate::amdgpu_rdna2_client::Backend::Navi22);
    install(card, reader, vmids);
    crate::amdgpu_navi22_gfxoff::declare_submission_guarded();
    // A recovery also replays the still-unsignalled front clear. The queue's
    // pulse closes the race with a drain noticing the old fence generation.
    crate::amdgpu_rdna2_vram::engine().kick();
}

/// `amdgpu_ring_soft_recovery` on Raphael's GFX or compute ring: kill the
/// timed-out job's waves (`gfx_v10_0_ring_soft_recovery`) until its fence
/// signals, for 10 ms at most, then fail that job alone. False when no
/// client job is to blame (a kernel job, VMID 0), the fence did not signal,
/// or the owner is gone; the caller then treats the hang as terminal.
pub(crate) async fn soft_recover(
    engine: crate::amdgpu_fence_navi22::Engine,
    generation: u64,
) -> bool {
    use crate::amdgpu_fence_navi22::Engine;
    let id = match engine {
        Engine::Gfx => 0,
        Engine::Compute => 1,
        _ => return false,
    };
    let Some(ring) = RINGS[id] else {
        return false;
    };
    let current = CURRENT.lock().as_ref().and_then(Weak::upgrade);
    let Some(current) = current.filter(|current| current.epoch == generation) else {
        return false;
    };
    let _ = current.progress();
    let Some((ticket, vmid)) = current.jobs.lock().oldest(id) else {
        return false;
    };
    if vmid == 0 {
        return false;
    }
    // The wave-kill loop waits on the job's hardware fence, not its
    // scheduler ticket.
    let Some(hw) = current.jobs.lock().hw(ticket) else {
        return false;
    };
    let recovered = {
        let mut owner = crate::amdgpu_platform::graphics_owner().await;
        let Some(boot) = owner.get() else {
            return false;
        };
        boot.soft_recovery(ring, vmid, hw as u32).await == Ok(true)
    };
    if recovered {
        current.jobs.lock().recovered(ticket);
        let _ = current.progress();
        crate::amdgpu_fence_navi22::notify_all();
    }
    recovered
}

/// `amdgpu_ring_reset` on Raphael's `engine` ring, the rung after a failed
/// soft recovery: reset that queue alone, fail its timed-out job and cancel
/// the jobs behind it (`Jobs::reset`), then force its fences. Other rings
/// and the submitter carry on. False when the queue reset is not ported for
/// the ring (SDMA), the GFX job is a kernel one, the reset fails, or the
/// owner is gone; the caller then treats the hang as terminal.
pub(crate) async fn reset_queue(
    engine: crate::amdgpu_fence_navi22::Engine,
    generation: u64,
) -> bool {
    use crate::amdgpu_fence_navi22::Engine;
    let id = match engine {
        Engine::Gfx => 0,
        Engine::Compute => 1,
        _ => return false,
    };
    let Some(ring) = RINGS[id] else {
        return false;
    };
    let current = CURRENT.lock().as_ref().and_then(Weak::upgrade);
    let Some(current) = current.filter(|current| current.epoch == generation) else {
        return false;
    };
    let _ = current.progress();
    let Some((ticket, vmid)) = current.jobs.lock().oldest(id) else {
        return false;
    };
    {
        let mut owner = crate::amdgpu_platform::graphics_owner().await;
        let Some(boot) = owner.get() else {
            return false;
        };
        if boot.reset_queue(ring, vmid).await.is_err() {
            return false;
        }
        // The errors are on record before the fences move.
        current.jobs.lock().reset(id, ticket);
        if boot.force_complete(ring).is_err() {
            return false;
        }
    }
    let _ = current.progress();
    crate::amdgpu_fence_navi22::notify_all();
    true
}

/// One `SetWorkloadMask` transaction on the installed Navi22 SMU.
/// `Invalid` when no SMU is installed — Raphael's graphics
/// coordinator shares this submitter and has no SMU 11.0.7 mailbox —
/// so the caller treats it as a skipped send, not a device error.
async fn send_workload_mask(mask: u32) -> Result<(), crate::amdgpu_smu_navi22::Error> {
    let mut slot = crate::amdgpu_smu_navi22::lock().await;
    let smu = slot
        .as_mut()
        .ok_or(crate::amdgpu_smu_navi22::Error::Invalid)?;
    smu.set_workload_mask(mask).await
}

/// Linux `amdgpu_gfx_profile_idle_work_handler`: after
/// `IDLE_TIMEOUT_MS` with no new GFX submission, clear the mask; a
/// submission racing the clear re-sets it and the watch keeps running.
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
        let Some(submitter) = current(epoch) else {
            return;
        };
        let step = submitter.workload.lock().begin_clear();
        let generation = match step {
            ClearStep::Done => return,
            ClearStep::Send(generation) => generation,
        };
        drop(submitter);
        match send_workload_mask(CLEAR_MASK).await {
            Ok(()) => {
                let Some(submitter) = current(epoch) else {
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
                            if let Some(submitter) = current(epoch) {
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

/// Register the card's submitter over `reader`'s queues, with `vmids` lent
/// by the memory owner.
fn install(
    card: u32,
    reader: crate::amdgpu_cp_navi22::FenceReader,
    vmids: crate::amdgpu_vmid::VmidManager,
) {
    let submitter = Arc::new(Submitter {
        card,
        // The fence generation advances during quiesce, before restart
        // registers this submitter. The recovery counter advances later.
        epoch: crate::amdgpu_fence_navi22::generation(),
        reader,
        vmids: IrqSafeSpinLock::new(vmids),
        rings: [const { IrqSafeSpinLock::new(RingState::new()) }; RING_IDS],
        admission: [const { crate::amdgpu_admission::Queue::new() }; RING_IDS],
        tickets: IrqSafeSpinLock::new([0; RING_IDS]),
        queues: [const { crate::amdgpu_cs::SubmitQueue::new() }; RING_IDS],
        jobs: IrqSafeSpinLock::new(jobs::Jobs::new(crate::amdgpu_fence_navi22::generation())),
        written: crate::amdgpu_cs::WrittenUserFences::new(),
        last_change: core::sync::atomic::AtomicU64::new(0),
        sampled_at: core::sync::atomic::AtomicU64::new(0),
        workload: IrqSafeSpinLock::new(crate::amdgpu_workload_profile::WorkloadProfile::new()),
    });
    *CURRENT.lock() = Some(Arc::downgrade(&submitter));
    crate::amdgpu_cs::register_submitter(card, submitter);
}

/// Raphael's [`register`]: the graphics coordinator's verified queues, the
/// client VMIDs it lends (GFXHUB for the graphics rings, the same numbers on
/// MMHUB for the media rings), a client heap from its carve-out pool, and
/// its media rings once VCN runs. An APU has no hidden VRAM to transfer
/// through. Its GFXOFF is the coordinator's (`amdgpu_raphael_gfxoff`):
/// submission takes nothing, as on Navi22. Called by the display owner,
/// which holds the coordinator,
/// after a completed graphics boot. Failures are reported, never fatal.
pub fn register_raphael(boot: &mut crate::amdgpu_raphael_boot::ColdBoot) {
    use core::fmt::Write;
    let Some(card) = drm_card() else {
        return;
    };
    let Some(reader) = boot.client_fence_reader() else {
        return;
    };
    // VMIDs kept by `pause` belong to this same owner: reuse them, since a
    // lending is never returned.
    let kept = CLIENT_VMIDS.lock().take();
    let lent = match kept.map_or_else(|| boot.reserve_client_vmids(), Ok) {
        Ok(lent) => lent,
        Err(error) => {
            let _ = writeln!(
                narf_console::Writer,
                "amdgpu: raphael no client VMIDs: {error:?}"
            );
            return;
        }
    };
    let vmids = vmid_manager(&lent);
    let (first, last) = lent.range();
    *CLIENT_VMIDS.lock() = Some(lent);
    {
        let mut client = CLIENT_VRAM.lock();
        if client.is_none() {
            match boot.reserve_client_vram() {
                Ok(heap) => *client = Some(heap),
                Err(error) => {
                    let _ = writeln!(
                        narf_console::Writer,
                        "amdgpu: raphael no client VRAM heap: {error:?}"
                    );
                }
            }
        }
        if let Some((chunk, heap)) = client.as_ref() {
            crate::amdgpu_gem::register_vram_heap(card, heap.clone());
            // Evictions see every buffer of the card, framebuffer-only ones
            // included, as TTM's LRU does.
            crate::amdgpu_gem::set_lru_eviction(card, true);
            let _ = writeln!(
                narf_console::Writer,
                "amdgpu: raphael client VRAM heap {} MiB, VMIDs {first}-{last}",
                chunk.size() >> 20
            );
        }
    }
    let media = boot.client_media();
    match media {
        Some((rings, reader)) => crate::amdgpu_vcn_navi22_cs::register_rings(
            "raphael",
            rings,
            reader,
            first,
            last,
            boot.media_sessions_restored(),
        ),
        None => crate::amdgpu_vcn_navi22_cs::unregister(),
    }
    crate::amdgpu_rdna2_client::set_backend(crate::amdgpu_rdna2_client::Backend::Raphael);
    install(card, reader, vmids);
    if media.is_some() {
        // VCN_IDLE_TIMEOUT after each use, through the coordinator's guard.
        crate::amdgpu_vcn_navi22::idle::start();
    }
    // drm_sched's job timeout, sampling the coordinator's queues.
    crate::amdgpu_navi22_tdr::start();
}

/// Stop accepting client work (recovery is about to rebuild the owner). The
/// lent VMIDs belonged to the old memory owner and are dropped with it; the
/// next `register` starts a fresh manager (every VMID flushes again).
pub fn unregister() {
    withdraw(false);
}
/// [`unregister`] before S3: the media session table stays, for a resume
/// whose media start restores the firmware's sessions.
pub(crate) fn suspend() {
    withdraw(true);
}
/// [`suspend`] for an s0ix cycle, which keeps the memory owner: the lent
/// VMIDs stay too, and the next `register_raphael` reuses them.
pub(crate) fn pause() {
    withdraw_keeping(true, true);
}
fn withdraw(keep_media_sessions: bool) {
    withdraw_keeping(keep_media_sessions, false);
}
fn withdraw_keeping(keep_media_sessions: bool, keep_vmids: bool) {
    crate::amdgpu_vcn_navi22::idle::stop();
    abandon(FsError::Canceled);
    crate::amdgpu_rdna2_vram::suspend();
    if let Some(card) = drm_card() {
        crate::amdgpu_cs::unregister_submitter(card);
        crate::amdgpu_gem::unregister_vram_heap(card);
        crate::amdgpu_vm::unregister_table_heap(card);
    }
    if keep_media_sessions {
        crate::amdgpu_vcn_navi22_cs::suspend();
    } else {
        crate::amdgpu_vcn_navi22_cs::unregister();
    }
    if !keep_vmids {
        // Its owner is being replaced; the handle must not reach the new one.
        let _ = CLIENT_VMIDS.lock().take();
    }
}

#[cfg(feature = "kernel-test")]
mod tests {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    fn navi22_cs_rejects_mixed_entities_before_submission() -> TestResult {
        let ib = crate::amdgpu_cs::Ib {
            va_start: 0x10000,
            length_dw: 8,
            ip_type: uapi::AMDGPU_HW_IP_COMPUTE,
            ip_instance: 0,
            ring: 0,
            flags: 0,
        };
        if submission_ring(&[]) != Err(FsError::InvalidData) || submission_ring(&[ib, ib]) != Ok(1)
        {
            return TestResult::Fail("single compute entity submission");
        }
        // Both logical compute entities map to hardware ring 1; they still
        // require gang semantics and cannot silently merge into one job.
        for (ip_type, ip_instance, ring, flags) in [
            (uapi::AMDGPU_HW_IP_COMPUTE, 0, 1, 0),
            (uapi::AMDGPU_HW_IP_GFX, 0, 0, 0),
            (uapi::AMDGPU_HW_IP_COMPUTE, 1, 0, 0),
            (uapi::AMDGPU_HW_IP_COMPUTE, 0, 0, uapi::AMDGPU_IB_FLAG_CE),
            (
                uapi::AMDGPU_HW_IP_COMPUTE,
                0,
                0,
                uapi::AMDGPU_IB_FLAGS_SECURE,
            ),
        ] {
            let other = crate::amdgpu_cs::Ib {
                ip_type,
                ip_instance,
                ring,
                flags,
                ..ib
            };
            if submission_ring(&[ib, other]) != Err(FsError::InvalidData) {
                return TestResult::Fail("RDNA2 accepted an unsupported gang or protected IB");
            }
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/gpu/navi22-single-entity",
        navi22_cs_rejects_mixed_entities_before_submission
    );

    fn navi22_cs_tickets_name_ring_and_recovery_epoch() -> TestResult {
        let entities = [
            (ring_id(uapi::AMDGPU_HW_IP_GFX, 0, 0), Some(0)),
            (ring_id(uapi::AMDGPU_HW_IP_GFX, 0, 1), None),
            (ring_id(uapi::AMDGPU_HW_IP_COMPUTE, 0, 3), Some(1)),
            (ring_id(uapi::AMDGPU_HW_IP_COMPUTE, 0, 4), None),
            (ring_id(uapi::AMDGPU_HW_IP_DMA, 0, 1), Some(3)),
            (ring_id(uapi::AMDGPU_HW_IP_DMA, 0, 2), Some(8)),
            (ring_id(uapi::AMDGPU_HW_IP_DMA, 0, 3), Some(9)),
            (ring_id(uapi::AMDGPU_HW_IP_DMA, 0, 4), None),
            (ring_id(uapi::AMDGPU_HW_IP_DMA, 1, 0), None),
            (ring_id(uapi::AMDGPU_HW_IP_VCN_DEC, 0, 0), None),
        ];
        if entities.iter().any(|(got, want)| got != want) {
            return TestResult::Fail("amdgpu_ctx_get_entity mapping");
        }
        let ticket = |epoch, id, seq: u32| u64::from(ring_index(epoch, id)) << 32 | u64::from(seq);
        let done = [10, 0, 7, u32::MAX, 0, 0, 0, 0];
        let cases = [
            (job_done(0, done, ticket(0, 0, 10)), true),
            (job_done(0, done, ticket(0, 0, 11)), false),
            (job_done(0, done, ticket(0, 2, 7)), true),
            // Wrap: 1 after u32::MAX is not yet done.
            (job_done(0, done, ticket(0, 3, 1)), false),
            // A ticket of an earlier epoch was abandoned by recovery.
            (job_done(1, done, ticket(0, 0, 11)), true),
            (job_done(256, done, ticket(0, 0, 11)), true),
        ];
        if cases.iter().any(|(got, want)| got != want) {
            return TestResult::Fail("ticket completion or epoch abandonment");
        }
        // The generic VmState's ring slot (`ticket >> 32 % 16`) is the ring id.
        if (ring_index(5, 3) % 16) != 3 || (ring_index(5, 7) % 16) != 7 {
            return TestResult::Fail("epoch tag leaked into the ring slot");
        }
        for epoch in [0, 1, 5, 255, 256, 65536] {
            let mut completed = [0; RING_IDS];
            completed[8] = 12;
            completed[9] = 3;
            if ring_index(epoch, 8) % 16 != 8
                || ring_index(epoch, 9) % 16 != 9
                || !job_done(epoch, completed, ticket(epoch, 8, 12))
                || job_done(epoch, completed, ticket(epoch, 9, 4))
                || job_done(epoch, completed, ticket(epoch, 0, 12))
                || !job_done(epoch + 1, completed, ticket(epoch, 9, 4))
            {
                return TestResult::Fail("SDMA2/3 ticket aliases another ring or epoch");
            }
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/gpu/amdgpu/navi22",
        navi22_cs_tickets_name_ring_and_recovery_epoch
    );

    /// Mesa's RADV packs a submission's IBs up to `AMDGPU_INFO_MAX_IBS` per
    /// ring, and its preamble IB always takes one of them. With one per ring,
    /// as this card reported, no command buffer ever fits: RADV resubmitted
    /// the preamble alone forever, so vkcube and GTK4's Vulkan renderer
    /// (Steam's setup dialog) hung in their first vkQueueSubmit. Every ring
    /// reports what its native queue takes: `validate` / `validate_media`,
    /// per ring (192 GFX, 125 compute, 49 SDMA, 16 media).
    fn navi22_cs_max_ibs_is_what_the_native_queues_take() -> TestResult {
        for (id, ring) in RINGS.iter().enumerate().take(RING_IDS) {
            let media = (crate::amdgpu_vcn_navi22_cs::FIRST_ID..8).contains(&id);
            let native = if media {
                crate::amdgpu_navi22_submit::MEDIA_MAX_IBS
            } else {
                match ring {
                    Some(r) => crate::amdgpu_navi22_submit::max_ibs(*r),
                    None => 0,
                }
            };
            let reported = ring_max_ibs(id);
            if reported < 2 {
                return TestResult::Fail(
                    "a ring has no room for RADV's preamble IB and a command buffer",
                );
            }
            if reported as usize != native {
                return TestResult::Fail("a ring reports other than its native queue's IB bound");
            }
        }
        if ring_max_ibs(RING_IDS) != 0 {
            return TestResult::Fail("a ring id the card does not run reports IBs");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/gpu/amdgpu/navi22-max-ibs",
        navi22_cs_max_ibs_is_what_the_native_queues_take
    );
}
