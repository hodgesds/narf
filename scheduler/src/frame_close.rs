// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! FRAME-closed pilot dispatch (#4165 slice 4, #4011 S5).
//!
//! One bounded work unit at a time runs with FRAME actually
//! closed: on a domain-keyed stack ([`run_on_domain_stack`]),
//! touching a domain-keyed slab grant and copy-typed boundary
//! values, entering through the gated scope
//! (`BuiltinDomainScope::enter_gated`, which verifies the stack
//! key, the live trap-table tagging and swaps domain-keyed
//! IST/rsp0 trap stacks in before narrowing), and crossing back
//! only through the enumerated `AbiCrossing` set. A deliberate
//! enforcement fault inside the unit is contained by the built-in
//! fault guard and quarantines the domain; later dispatches
//! refuse until [`reset_quarantine`].
//!
//! The work unit itself is deliberately small and pure: it reads
//! the copy-in value, writes a checksum pattern into the slab
//! grant, reads it back and returns a copy-out result. That is
//! the shape a driver completion path takes behind this seam
//! (descriptor copy in, ring/grant touch, status copy out); the
//! seam, not the arithmetic, is the deliverable. Code inside the
//! closed scope must not touch FRAME statics — the counters and
//! quarantine state below are updated only in widened rights.
//!
//! Backends that cannot express closure (PCID, MTE, inactive)
//! refuse explicitly: the unit runs in the ordinary
//! FRAME+domain scope and the outcome reports
//! `BackendCannotClose`, never a silent FRAME-open "closure".

use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use narf_lib::boundary::{
    record_abi_crossing, AbiCrossing, ClosureBackend, CopyBoundary, CopyIn, CopyOut,
    FrameCloseDecision, FrameCloseGate, FrameClosePrerequisites, TransferDiscipline,
};
use narf_lib::id::DomainId;

use crate::domain_scope::BuiltinDomainScope;
use crate::stackful::run_on_domain_stack;

/// Copy-typed work unit for the pilot dispatch: the descriptor
/// shape a completion path copies in (NVMe CQE, NIC descriptor).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct PilotWork {
    /// Queue/slot the unit belongs to.
    pub slot: u32,
    /// Status word from the device.
    pub status: u32,
    /// Payload seed folded into the slab-grant pattern.
    pub seed: u64,
    /// When true, the unit deliberately loads a FRAME-keyed word
    /// inside the closed scope: the verification fixture's
    /// contained-fault step. Production work never sets it.
    pub deliberate_fault: bool,
}

impl narf_lib::boundary::BoundaryType for PilotWork {
    const DISCIPLINE: TransferDiscipline = TransferDiscipline::Copy;
}
impl CopyBoundary for PilotWork {}

/// Copy-typed result returned across the completion crossing.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct PilotResult {
    /// Slot echoed from the work unit.
    pub slot: u32,
    /// Status echoed from the work unit.
    pub status: u32,
    /// Checksum of the slab-grant pattern, computed closed.
    pub checksum: u64,
    /// True when the unit ran with FRAME closed (gate `Close`
    /// and the backend expressed it); false on any refusal path,
    /// where the unit ran in the ordinary scope instead.
    pub frame_closed: bool,
}

impl narf_lib::boundary::BoundaryType for PilotResult {
    const DISCIPLINE: TransferDiscipline = TransferDiscipline::Copy;
}
impl CopyBoundary for PilotResult {}

/// Why a pilot dispatch did not run its unit.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum PilotRefusal {
    /// The domain is quarantined after a contained fault.
    Quarantined,
    /// No domain slab grant could be allocated.
    NoGrant,
    /// The built-in fault guard could not arm; closed work never
    /// runs unguarded.
    GuardUnavailable,
    /// Called from trap/IRQ context or inside another domain
    /// scope: dispatch is a frame-context seam.
    WrongContext,
}

/// Outcome of one pilot dispatch.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum PilotOutcome {
    /// The unit ran; `decision` is the gate verdict it ran under
    /// (`Close` = FRAME was closed; anything else = ordinary
    /// scope, reported, never claimed as closure).
    Completed {
        /// Gate/backend verdict for this dispatch.
        decision: FrameCloseDecision,
        /// Copy-out result.
        result: PilotResult,
    },
    /// The unit faulted on a protection key inside the closed
    /// scope; the fault was contained and the domain quarantined.
    ContainedFault {
        /// Faulting linear address.
        addr: u64,
        /// Faulting instruction pointer.
        rip: u64,
    },
    /// The unit did not run.
    Refused(PilotRefusal),
}

const MAX_DOMAINS: usize = 16;
static QUARANTINED: [AtomicBool; MAX_DOMAINS] = [const { AtomicBool::new(false) }; MAX_DOMAINS];
static GENERATION: [AtomicU64; MAX_DOMAINS] = [const { AtomicU64::new(1) }; MAX_DOMAINS];
static CONTAINED: [AtomicU64; MAX_DOMAINS] = [const { AtomicU64::new(0) }; MAX_DOMAINS];

/// True while `domain` is quarantined after a contained fault.
pub fn is_quarantined(domain: DomainId) -> bool {
    QUARANTINED
        .get(domain.raw() as usize)
        .is_some_and(|q| q.load(Ordering::Acquire))
}

/// Grant generation for `domain`: bumped on quarantine so grants
/// issued before the fault fence stale (`GrantWindow::validate`).
pub fn generation(domain: DomainId) -> u64 {
    GENERATION
        .get(domain.raw() as usize)
        .map_or(0, |g| g.load(Ordering::Acquire))
}

/// Contained built-in faults charged to `domain` since boot.
pub fn contained_count(domain: DomainId) -> u64 {
    CONTAINED
        .get(domain.raw() as usize)
        .map_or(0, |c| c.load(Ordering::Acquire))
}

/// Clear a domain's quarantine (operator/reset path; the
/// generation stays bumped so pre-fault grants stay fenced).
pub fn reset_quarantine(domain: DomainId) {
    if let Some(q) = QUARANTINED.get(domain.raw() as usize) {
        q.store(false, Ordering::Release);
    }
}

fn quarantine(domain: DomainId) {
    if let Some(q) = QUARANTINED.get(domain.raw() as usize) {
        q.store(true, Ordering::Release);
    }
    if let Some(g) = GENERATION.get(domain.raw() as usize) {
        g.fetch_add(1, Ordering::AcqRel);
    }
    if let Some(c) = CONTAINED.get(domain.raw() as usize) {
        c.fetch_add(1, Ordering::AcqRel);
    }
}

/// The closure backend live on this CPU.
pub fn closure_backend() -> ClosureBackend {
    #[cfg(target_arch = "x86_64")]
    {
        if narf_arch::x86_64::pks::is_active() {
            ClosureBackend::Pks
        } else if narf_arch::x86_64::pcid::is_active() {
            ClosureBackend::Pcid
        } else {
            ClosureBackend::Inactive
        }
    }
    #[cfg(target_arch = "aarch64")]
    {
        if narf_arch::aarch64::mte::supported() {
            ClosureBackend::Mte
        } else {
            ClosureBackend::Inactive
        }
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    {
        ClosureBackend::Inactive
    }
}

/// The pilot gate: operator flag plus the full prerequisite
/// record this dispatch shape satisfies.
pub const fn pilot_gate(enabled: bool) -> FrameCloseGate {
    FrameCloseGate {
        enabled,
        prerequisites: FrameClosePrerequisites::ALL,
    }
}

/// Callback-return crossing: frame code runs a domain-registered
/// callback's return path (completion bookkeeping) with
/// FRAME+TCB+domain rights, then re-narrows. Enforcement for the
/// enumerated `CallbackReturn` crossing; records the crossing.
pub fn cross_callback_return<R>(domain: DomainId, body: impl FnOnce() -> R) -> R {
    record_abi_crossing(AbiCrossing::CallbackReturn);
    #[cfg(target_arch = "x86_64")]
    {
        use narf_arch::DomainPrimitive;
        // SAFETY: backend refuses (None) where the scope cannot
        // be expressed; exited below on this CPU. The caller is
        // in frame or widened rights, never closed rights: a
        // callback return is frame code by definition.
        let saved = unsafe { narf_arch::Domain::enter_irq_scope(domain.raw()) };
        let result = body();
        if let Some(saved) = saved {
            // SAFETY: matching entry above, same CPU.
            unsafe { narf_arch::Domain::exit_domain(saved) };
        }
        result
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        let _ = domain;
        body()
    }
}

/// Slab-grant layout: one page; offset 0 is the fault guard's
/// recovery slot, the work pattern starts at offset 64.
const GRANT_BYTES: usize = 4096;
const PATTERN_OFFSET: usize = 64;
const PATTERN_WORDS: usize = 64;

/// The work unit, run inside the gated scope. Pure over the
/// copy-in value, the stack and the slab grant: no FRAME statics,
/// no allocation, no locks. `grant` is domain-keyed memory.
fn run_unit(work: CopyIn<PilotWork>, grant: *mut u8, frame_closed: bool) -> CopyOut<PilotResult> {
    let work = work.into_inner();
    if work.deliberate_fault {
        // Verification only: load a FRAME-keyed word. With FRAME
        // closed this is the contained PF_PK; in the ordinary
        // scope it simply reads. The address is a static in this
        // crate (FRAME key 0). The read is volatile: an unused
        // relaxed atomic load is elided by the compiler, which
        // left the closed scope unfaulted and the fixture
        // reporting the fault uncontained (main CI 52852392234).
        static FRAME_WORD: AtomicU64 = AtomicU64::new(0xF12A_4E00);
        // SAFETY: FRAME_WORD is a live static; the volatile read
        // is the deliberate fault in the closed scope and an
        // ordinary read in the open scope.
        let _ = unsafe { core::ptr::read_volatile(core::ptr::addr_of!(FRAME_WORD).cast::<u64>()) };
    }
    let mut checksum = work.seed ^ u64::from(work.slot) ^ (u64::from(work.status) << 32);
    for i in 0..PATTERN_WORDS {
        checksum = checksum.wrapping_mul(0x9E37_79B9_7F4A_7C15).rotate_left(13) ^ (i as u64);
        // SAFETY: `grant` is the dispatch's page-sized slab grant;
        // PATTERN_OFFSET + PATTERN_WORDS*8 fits inside it.
        unsafe {
            core::ptr::write_volatile(grant.add(PATTERN_OFFSET + i * 8).cast::<u64>(), checksum);
        }
    }
    let mut verify = 0u64;
    for i in 0..PATTERN_WORDS {
        // SAFETY: as above; read back what was written closed.
        verify ^=
            unsafe { core::ptr::read_volatile(grant.add(PATTERN_OFFSET + i * 8).cast::<u64>()) };
    }
    CopyOut::new(PilotResult {
        slot: work.slot,
        status: work.status,
        checksum: verify,
        frame_closed,
    })
}

/// Dispatch one pilot work unit in `domain` under `gate`.
///
/// Synchronous, frame-context only. The unit runs on a fresh
/// domain-keyed stack with a domain-keyed slab grant; the fault
/// guard is armed before any narrowing and disarmed after the
/// outer rights are restored. On a backend that cannot close,
/// the unit runs in the ordinary scope and the outcome says so.
pub fn dispatch_pilot(domain: DomainId, gate: FrameCloseGate, work: PilotWork) -> PilotOutcome {
    dispatch_pilot_hooked(domain, gate, work, None, 0)
}

/// [`dispatch_pilot`] with a verification hook run inside the
/// gated scope before the unit, receiving the slab grant. The
/// hook is the IRQ/NMI delivery instrument: it may inject traps
/// and spin on grant words (domain memory) but must not touch
/// FRAME statics, exactly like the unit. Production dispatch
/// passes no hook.
pub fn dispatch_pilot_hooked(
    domain: DomainId,
    gate: FrameCloseGate,
    work: PilotWork,
    hook: Option<fn(*mut u8, u64)>,
    hook_context: u64,
) -> PilotOutcome {
    if domain == DomainId::FRAME
        || narf_arch::current_domain_byte() != DomainId::FRAME.raw()
        || narf_lib::context::in_trap_handler()
    {
        return PilotOutcome::Refused(PilotRefusal::WrongContext);
    }
    if is_quarantined(domain) {
        return PilotOutcome::Refused(PilotRefusal::Quarantined);
    }
    record_abi_crossing(AbiCrossing::PilotDispatch);
    let layout =
        core::alloc::Layout::from_size_align(GRANT_BYTES, 4096).expect("grant layout is valid");
    let Some(grant) = narf_memory::domain_heap::alloc(layout, domain) else {
        return PilotOutcome::Refused(PilotRefusal::NoGrant);
    };
    // Outcome crosses back through shared state written on the
    // domain stack and read here after the switch back, in
    // widened rights. The grant itself is freed here, never
    // inside the closed scope (allocator statics are FRAME).
    let outcome = alloc::sync::Arc::new(core::sync::atomic::AtomicU64::new(0));
    let result_slot =
        alloc::sync::Arc::new(narf_lib::sync::IrqSafeSpinLock::new(None::<PilotOutcome>));
    let outcome_in = outcome.clone();
    let result_in = result_slot.clone();
    let owner = crate::current_task_id().raw();
    let grant_addr = grant as u64;
    run_on_domain_stack(32 * 1024, domain, move || {
        let outcome = dispatch_on_domain_stack(
            domain,
            gate,
            work,
            grant_addr as *mut u8,
            owner,
            hook,
            hook_context,
        );
        *result_in.lock() = Some(outcome);
        outcome_in.store(1, Ordering::Release);
    });
    debug_assert_eq!(outcome.load(Ordering::Acquire), 1);
    // SAFETY: matched with the allocation above; the dispatch has
    // switched back, so nothing touches the grant any more.
    unsafe { narf_memory::domain_heap::free(grant, layout) };
    let outcome = result_slot
        .lock()
        .take()
        .expect("pilot dispatch produced an outcome");
    if let PilotOutcome::ContainedFault { .. } = outcome {
        record_abi_crossing(AbiCrossing::FaultRecovery);
        quarantine(domain);
    }
    if let PilotOutcome::Completed { .. } = outcome {
        record_abi_crossing(AbiCrossing::PilotCompletion);
    }
    outcome
}

/// The on-domain-stack half of [`dispatch_pilot`]: arm the fault
/// guard, enter the gated scope, run the unit, restore. FRAME is
/// closed around the unit alone (`BuiltinDomainScope::run_closed`).
fn dispatch_on_domain_stack(
    domain: DomainId,
    gate: FrameCloseGate,
    work: PilotWork,
    grant: *mut u8,
    owner: u64,
    hook: Option<fn(*mut u8, u64)>,
    hook_context: u64,
) -> PilotOutcome {
    #[cfg(target_arch = "x86_64")]
    {
        // Arm before narrowing: arming touches FRAME statics.
        // The recovery slot is the grant's first word (domain
        // memory, reachable with FRAME closed).
        let widen = narf_arch::x86_64::pks::pkrs_for_irq(domain.raw());
        // SAFETY: `grant` is the live slab grant, exclusively
        // owned by this dispatch until it switches back; widen is
        // the defined FRAME+TCB+domain PKRS value, and the guard
        // is only consulted where PKS is live (a closed scope
        // cannot be entered otherwise, and in the ordinary scope
        // no PF_PK fault is expected — if one fires, widening to
        // the same value is harmless).
        let guard = unsafe {
            narf_arch::x86_64::domain_fault::BuiltinFaultGuard::arm(
                owner,
                domain.raw(),
                widen,
                grant.cast::<u64>(),
            )
        };
        let Some(guard) = guard else {
            return PilotOutcome::Refused(PilotRefusal::GuardUnavailable);
        };
        // SAFETY: the pilot record is the shape this dispatch
        // actually runs (domain stack verified by enter_gated,
        // slab grant, copy types, enumerated crossings, armed
        // fault guard); the unit touches no FRAME memory except
        // the deliberate-fault verification load, which the guard
        // contains.
        // Explicit backend refusal, decided before entry: a
        // Close verdict on PCID/inactive never reaches the
        // narrowing path and is reported, not silently downgraded
        // by a later check.
        let backend = closure_backend();
        let (scope, decision) =
            if gate.decide(domain) == FrameCloseDecision::Close && !backend.can_close() {
                (
                    BuiltinDomainScope::enter(domain),
                    FrameCloseDecision::BackendCannotClose,
                )
            } else {
                // SAFETY: as above.
                let (scope, decision) = unsafe { BuiltinDomainScope::enter_gated(domain, gate) };
                (scope, backend.apply(decision))
            };
        let frame_closed = decision == FrameCloseDecision::Close;
        let unit = guard.run(|| {
            scope.run_closed(|| {
                if let Some(hook) = hook {
                    hook(grant, hook_context);
                }
                run_unit(CopyIn::new(work), grant, frame_closed)
            })
        });
        // Restore outer rights before disarming: on the fault
        // path the trampoline already widened, so the scope drop
        // is the transition restore + trap-stack restore under
        // widened rights, exactly as on the normal path.
        drop(scope);
        guard.finish();
        match unit {
            Ok(result) => PilotOutcome::Completed {
                decision,
                result: result.into_inner(),
            },
            Err(fault) => PilotOutcome::ContainedFault {
                addr: fault.addr,
                rip: fault.rip,
            },
        }
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        // MTE/inactive: closure refused explicitly, unit runs in
        // the ordinary scope. No fault guard is armed because no
        // closed scope is entered.
        let _ = owner;
        // SAFETY: the pilot record is the shape this dispatch
        // actually runs (domain slab grant, copy types, enumerated
        // crossings); `enter_gated` verifies the stack key and
        // live trap-table tagging itself and refuses to close
        // where either is unmet, and the backend refusal below is
        // applied to its decision before the unit runs.
        let (scope, decision) = unsafe { BuiltinDomainScope::enter_gated(domain, gate) };
        if let Some(hook) = hook {
            hook(grant, hook_context);
        }
        let decision = closure_backend().apply(decision);
        let result = run_unit(CopyIn::new(work), grant, false);
        drop(scope);
        PilotOutcome::Completed {
            decision,
            result: result.into_inner(),
        }
    }
}

#[cfg(feature = "kernel-test")]
mod tests {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    fn work(deliberate_fault: bool) -> PilotWork {
        PilotWork {
            slot: 3,
            status: 0,
            seed: 0x5EED,
            deliberate_fault,
        }
    }

    /// The pilot dispatch closes FRAME where the backend can,
    /// refuses explicitly where it cannot, and the unit's
    /// checksum is identical either way (the scope changes
    /// rights, not arithmetic).
    fn smoke_frame_close_pilot_dispatch() -> TestResult {
        let domain = DomainId::DRIVER_1;
        reset_quarantine(domain);
        let outcome = dispatch_pilot(domain, pilot_gate(true), work(false));
        let PilotOutcome::Completed { decision, result } = outcome else {
            return TestResult::Fail("pilot dispatch did not complete");
        };
        if result.slot != 3 || result.checksum == 0 {
            return TestResult::Fail("pilot result malformed");
        }
        match closure_backend() {
            ClosureBackend::Pks => {
                if decision != FrameCloseDecision::Close || !result.frame_closed {
                    return TestResult::Fail("PKS pilot did not close FRAME");
                }
            }
            _ => {
                if decision != FrameCloseDecision::BackendCannotClose || result.frame_closed {
                    return TestResult::Fail("non-PKS pilot did not refuse closure explicitly");
                }
            }
        }
        // Gate off: ordinary scope, reported Disabled.
        match dispatch_pilot(domain, pilot_gate(false), work(false)) {
            PilotOutcome::Completed {
                decision: FrameCloseDecision::Disabled,
                result,
            } if !result.frame_closed => TestResult::Pass,
            _ => TestResult::Fail("disabled gate did not run ordinary scope"),
        }
    }
    kernel_test_in!("scheduler/frame-close", smoke_frame_close_pilot_dispatch);

    /// A deliberate FRAME load inside the closed scope is
    /// contained, quarantines the domain, and later dispatches
    /// refuse until reset. Skips where closure is refused (the
    /// load then simply reads FRAME in the ordinary scope).
    fn smoke_frame_close_deliberate_fault_contained() -> TestResult {
        if closure_backend() != ClosureBackend::Pks {
            return TestResult::Skip("FRAME closure refused on this backend");
        }
        let domain = DomainId::DRIVER_1;
        reset_quarantine(domain);
        let gen_before = generation(domain);
        let outcome = dispatch_pilot(domain, pilot_gate(true), work(true));
        if !matches!(outcome, PilotOutcome::ContainedFault { .. }) {
            return TestResult::Fail("deliberate FRAME load was not contained");
        }
        if !is_quarantined(domain) || generation(domain) != gen_before + 1 {
            return TestResult::Fail("contained fault did not quarantine + bump generation");
        }
        if dispatch_pilot(domain, pilot_gate(true), work(false))
            != PilotOutcome::Refused(PilotRefusal::Quarantined)
        {
            return TestResult::Fail("quarantined domain dispatched again");
        }
        reset_quarantine(domain);
        match dispatch_pilot(domain, pilot_gate(true), work(false)) {
            PilotOutcome::Completed {
                decision: FrameCloseDecision::Close,
                ..
            } => TestResult::Pass,
            _ => TestResult::Fail("dispatch after quarantine reset did not close"),
        }
    }
    kernel_test_in!(
        "scheduler/frame-close",
        smoke_frame_close_deliberate_fault_contained
    );
}
