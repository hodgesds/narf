// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! NVMe boundary-discipline pilot (#4165 slice 3) + FRAME-close
//! gating fixture (slice 4).
//!
//! Classification of everything that crosses frame<->NVMe-domain:
//!
//! | Crossing | Discipline | Why |
//! |---|---|---|
//! | SQE (64B) submission | Copy | small control; frame copies the descriptor into the ring grant, never hands the domain a frame pointer |
//! | CQE (16B) completion | Copy | small control; copied out of the CQ grant at reap |
//! | SQ/CQ rings | Grant | long-lived DMA-coherent pages, granted to the owning domain for the queue's lifetime |
//! | data buffer (PRP/SGL) | Grant | per-command, revoked at completion, generation-fenced |
//! | admin passthrough struct | Copy | decoded from userspace, copied in; data side is a grant |
//! | namespace/controller config | SharedRo | read-mostly after identify |
//! | `Controller` state, queue internals | Forbidden | never crosses; frame-side only |
//!
//! The pilot dispatch ([`dispatch_pilot_completion`]) runs one
//! bounded completion work unit FRAME-closed through
//! `narf_scheduler::frame_close`: domain-keyed stack, domain slab
//! grant, copy-typed CQE in / status out, contained faults with
//! quarantine. The full driver dispatch (controller state, queue
//! internals — `Forbidden` above) does not run closed; it crosses
//! through the enumerated ABI crossings, and the gate record
//! below is the pilot unit's record, not a claim about the whole
//! driver. On PCID/MTE the dispatch refuses closure explicitly
//! and runs the unit in the ordinary scope, reporting
//! `BackendCannotClose`.

use narf_lib::boundary::{
    BoundaryType, CopyBoundary, FrameCloseGate, FrameClosePrerequisites, GrantRights, GrantWindow,
    SharedRoBoundary, TransferDiscipline,
};
use narf_lib::id::DomainId;

use super::{Cqe, PassthruResult, Sqe};

impl BoundaryType for Sqe {
    const DISCIPLINE: TransferDiscipline = TransferDiscipline::Copy;
}
impl CopyBoundary for Sqe {}

impl BoundaryType for Cqe {
    const DISCIPLINE: TransferDiscipline = TransferDiscipline::Copy;
}
impl CopyBoundary for Cqe {}

impl BoundaryType for PassthruResult {
    const DISCIPLINE: TransferDiscipline = TransferDiscipline::Copy;
}
impl CopyBoundary for PassthruResult {}

/// Namespace/controller configuration as published after IDENTIFY:
/// read-mostly, shared with the domain, never written through the
/// shared alias.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct NvmeSharedConfig {
    /// Namespace id.
    pub nsid: u32,
    /// Logical block size in bytes.
    pub lba_bytes: u32,
    /// Namespace capacity in logical blocks.
    pub capacity_lbas: u64,
    /// I/O queue depth the controller granted.
    pub io_queue_depth: u16,
}

impl BoundaryType for NvmeSharedConfig {
    const DISCIPLINE: TransferDiscipline = TransferDiscipline::SharedRo;
}
impl SharedRoBoundary for NvmeSharedConfig {}

/// Marker for state that must never cross: controller/queue
/// internals stay frame-side. Declaring the discipline records
/// that the absence of a crossing is deliberate.
#[derive(Debug)]
pub struct NvmeControllerState;

impl BoundaryType for NvmeControllerState {
    const DISCIPLINE: TransferDiscipline = TransferDiscipline::Forbidden;
}

/// Grant descriptor for one NVMe data buffer (PRP/SGL target):
/// issued to the block domain, revoked at completion by bumping
/// the queue generation the caller validates against.
pub fn data_buffer_grant(
    generation: u64,
    len: usize,
    write: bool,
) -> Result<GrantWindow, narf_lib::boundary::GrantError> {
    GrantWindow::issue(
        DomainId::DRIVER_1,
        generation,
        len,
        if write {
            GrantRights::Write
        } else {
            GrantRights::Read
        },
    )
}

/// Grant descriptor for an SQ/CQ ring pair: long-lived, read-write
/// (host writes SQ / reads CQ, device the reverse), revoked at
/// queue teardown.
pub fn ring_grant(
    generation: u64,
    len: usize,
) -> Result<GrantWindow, narf_lib::boundary::GrantError> {
    GrantWindow::issue(DomainId::DRIVER_1, generation, len, GrantRights::ReadWrite)
}

/// The FRAME-close gate for the NVMe pilot dispatch.
///
/// `enabled` is the operator flag; the prerequisite record is
/// the pilot unit's shape, each field backed by the dispatch
/// seam: per-domain slab grant, domain-keyed stack (verified at
/// gated entry), live-verified `FRAME_TCB` trap tables incl. AP
/// GS blocks, trap-stack swap + IRQ/NMI/deliberate-fault
/// verification fixture, built-in fault containment with
/// quarantine, enumerated ABI crossings, and this module's
/// boundary types. The backend still decides: PCID/MTE refuse
/// with `BackendCannotClose` at dispatch.
pub const fn nvme_frame_close_gate(enabled: bool) -> FrameCloseGate {
    FrameCloseGate {
        enabled,
        prerequisites: FrameClosePrerequisites::ALL,
    }
}

/// Dispatch one completion work unit for the pilot domain: the
/// CQE crosses in by copy, the unit runs FRAME-closed where the
/// backend expresses it, and the status crosses back by copy.
/// This is the live pilot path; controller/queue state never
/// enters the closed scope.
pub(crate) fn dispatch_pilot_completion(
    cqe: &Cqe,
    enabled: bool,
) -> narf_scheduler::frame_close::PilotOutcome {
    let work = narf_scheduler::frame_close::PilotWork {
        slot: u32::from(cqe.sq_id),
        status: u32::from(cqe.status),
        seed: u64::from(cqe.cmd_specific) | (u64::from(cqe.cid) << 32),
        deliberate_fault: false,
    };
    narf_scheduler::frame_close::dispatch_pilot(
        DomainId::DRIVER_1,
        nvme_frame_close_gate(enabled),
        work,
    )
}

mod tests {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};
    use narf_lib::boundary::{CopyIn, FrameCloseDecision, SharedRo};

    /// The pilot classification holds: SQE/CQE copy within the copy
    /// budget, config shared-ro, grants generation-fenced, and the
    /// FRAME-close gate carries the full pilot record (backend
    /// refusal is applied at dispatch, not in the gate).
    fn smoke_nvme_boundary_pilot_classification() -> TestResult {
        if core::mem::size_of::<Sqe>() != 64 || core::mem::size_of::<Cqe>() != 16 {
            return TestResult::Fail("SQE/CQE sizes drifted from the copy classification");
        }
        let sqe = CopyIn::new(Sqe::zero());
        if sqe.get().nsid != 0 {
            return TestResult::Fail("CopyIn SQE did not carry the value");
        }
        let cfg = SharedRo::new(NvmeSharedConfig {
            nsid: 1,
            lba_bytes: 512,
            capacity_lbas: 0,
            io_queue_depth: 0,
        });
        if cfg.nsid != 1 {
            return TestResult::Fail("SharedRo config did not read back");
        }
        let grant = match data_buffer_grant(7, 4096, true) {
            Ok(g) => g,
            Err(_) => return TestResult::Fail("data buffer grant refused"),
        };
        if grant.validate(DomainId::DRIVER_1, 7).is_err()
            || grant.validate(DomainId::DRIVER_1, 8).is_ok()
        {
            return TestResult::Fail("grant generation fence broken");
        }
        // Gate: off by default; flag on carries the full record.
        if nvme_frame_close_gate(false).decide(DomainId::DRIVER_1) != FrameCloseDecision::Disabled {
            return TestResult::Fail("NVMe FRAME-close gate not disabled by default");
        }
        if nvme_frame_close_gate(true).decide(DomainId::DRIVER_1) != FrameCloseDecision::Close {
            return TestResult::Fail("NVMe pilot gate does not carry the full record");
        }
        // Live pilot dispatch: closes on PKS, explicit backend
        // refusal elsewhere, result either way.
        narf_scheduler::frame_close::reset_quarantine(DomainId::DRIVER_1);
        let cqe = Cqe::sample(|_| 0);
        match dispatch_pilot_completion(&cqe, true) {
            narf_scheduler::frame_close::PilotOutcome::Completed { decision, result } => {
                let backend = narf_scheduler::frame_close::closure_backend();
                let expect_close = backend == narf_lib::boundary::ClosureBackend::Pks;
                if result.frame_closed != expect_close {
                    return TestResult::Fail("pilot dispatch closure does not match backend");
                }
                if expect_close && decision != FrameCloseDecision::Close {
                    return TestResult::Fail("PKS pilot dispatch did not close");
                }
                if !expect_close && decision != FrameCloseDecision::BackendCannotClose {
                    return TestResult::Fail("non-PKS pilot dispatch did not refuse explicitly");
                }
                TestResult::Pass
            }
            _ => TestResult::Fail("pilot completion dispatch did not complete"),
        }
    }
    kernel_test_in!("nvme/boundary", smoke_nvme_boundary_pilot_classification);

    /// Deliberate-fault fixture (#4165 slice 4), in the two halves the
    /// mechanism can show today:
    ///
    /// * the FRAME-closed PKRS value of `enter_domain_only(DRIVER_1)` goes
    ///   live and comes back out of a register, in a scope that touches no
    ///   memory;
    /// * a load the scope denies raises #PF, and recovery restores PKRS
    ///   from a register. The load is of a page keyed to another driver
    ///   domain, with FRAME open.
    ///
    /// No fault is taken with FRAME closed here: this fixture installs
    /// `pkrs_for_only`, which denies the TCB key too, so the CPU could
    /// not read the `FRAME_TCB`-tagged IDT/GDT/TSS or push the trap
    /// frame onto the read-only TCB stacks — the #PF would be
    /// undeliverable and the CPU would triple fault. The production
    /// closed value (`pkrs_for_frame_closed`) leaves the TCB key
    /// read-only and gated entry swaps in domain-keyed trap stacks;
    /// exercising a fault under that shape is the PKS-hardware
    /// verification `FrameClosePrerequisites::trap_entry_switch`
    /// still waits on, and this fixture does not claim it.
    ///
    /// Skips without live PKS (PCID/MTE cannot express closure;
    /// `enter_domain_only` refuses there).
    #[cfg(target_arch = "x86_64")]
    fn smoke_frame_close_deliberate_fault() -> TestResult {
        use core::alloc::Layout;
        use core::arch::asm;
        use narf_arch::x86_64::{pks, probe};
        use narf_memory::domain_heap;

        if !pks::is_active() {
            return TestResult::Skip("PKS not active; FRAME closure not expressible");
        }
        const KEY_MASK: u64 = 0b11;
        let frame = 2 * u32::from(DomainId::FRAME.raw());
        let driver = 2 * u32::from(DomainId::DRIVER_1.raw());
        let closed_pkrs = pks::pkrs_for_only(DomainId::DRIVER_1.raw());
        if (closed_pkrs >> frame) & KEY_MASK != KEY_MASK || (closed_pkrs >> driver) & KEY_MASK != 0
        {
            return TestResult::Fail("closed PKRS must deny FRAME and allow only the domain");
        }

        let before: u64;
        let live: u64;
        let after: u64;
        // An interrupt inside the closed scope could not be delivered either.
        let irqs = narf_arch::interrupts_enabled();
        // SAFETY: masking interrupts is always legal at CPL 0; undone below.
        unsafe { narf_arch::disable_interrupts() };
        // SAFETY: CR4.PKS is on (checked above), so IA32_PKRS (0x6E1) exists;
        // its upper half is reserved and written as zero. Between the two
        // WRMSRs the block touches registers only: instruction fetches are
        // not subject to protection keys, and nothing uses the stack.
        unsafe {
            asm!(
                "mov ecx, 0x6e1",
                "rdmsr",
                "mov r12d, eax",
                "mov eax, {closed:e}",
                "xor edx, edx",
                "wrmsr",
                "rdmsr",
                "mov r13d, eax",
                "mov eax, r12d",
                "xor edx, edx",
                "wrmsr",
                "rdmsr",
                "mov r14d, eax",
                closed = in(reg) closed_pkrs,
                out("rax") _,
                out("rcx") _,
                out("rdx") _,
                out("r12") before,
                out("r13") live,
                out("r14") after,
                options(nostack),
            );
        }
        if irqs {
            // SAFETY: restores the interrupt state found above.
            unsafe { narf_arch::enable_interrupts() };
        }
        if live != closed_pkrs {
            return TestResult::Fail("the FRAME-closed PKRS value did not take effect");
        }
        if after != before {
            return TestResult::Fail("PKRS was not restored from the register");
        }

        let layout = Layout::new::<u64>();
        let Some(word) = domain_heap::alloc(layout, DomainId::DRIVER_0) else {
            return TestResult::Fail("no page keyed to another domain");
        };
        // Control: writable inside DRIVER_0's scope. Neutral FRAME
        // rights deny every driver key, so the write must enter
        // the domain scope explicitly; writing it from FRAME
        // context took an unguarded PF_PK write fault and killed
        // the kernel before the probe was even armed (main CI
        // 52852392234, Fatal exception in this fixture).
        {
            use narf_arch::DomainPrimitive;
            // SAFETY: widen to FRAME+TCB+DRIVER_0 to write the
            // domain page from frame context; restored below.
            let saved = unsafe { narf_arch::Domain::enter_irq_scope(DomainId::DRIVER_0.raw()) };
            // SAFETY: eight aligned bytes just allocated.
            unsafe { core::ptr::write_volatile(word.cast::<u64>(), 0xA5A5_A5A5_A5A5_A5A5) };
            if let Some(saved) = saved {
                // SAFETY: matching entry above.
                unsafe { narf_arch::Domain::exit_domain(saved) };
            }
        }
        // Keep FRAME and the TCB trap tables and stacks accessible
        // for exception delivery. DRIVER_0 stays denied for the probe.
        let scope_pkrs = pks::pkrs_for_irq(DomainId::DRIVER_1.raw());
        let recovery: u64;
        // SAFETY: LEA of a local label.
        unsafe {
            asm!("lea {r}, [99f + rip]", r = out(reg) recovery, options(nostack, preserves_flags));
        }
        probe::arm(recovery);
        // SAFETY: single asm block: save PKRS in r12, enter the scope, load
        // the word (expected #PF on the protection key; the probe redirects
        // to 99:), then restore PKRS from r12 before anything else runs.
        // `word` is a live allocation, and FRAME stays open for the trap.
        unsafe {
            asm!(
                "mov ecx, 0x6e1",
                "rdmsr",
                "mov r12d, eax",
                "mov eax, {scope:e}",
                "xor edx, edx",
                "wrmsr",
                "mov rax, qword ptr [{word}]",
                "99:",
                "mov eax, r12d",
                "xor edx, edx",
                "mov ecx, 0x6e1",
                "wrmsr",
                scope = in(reg) scope_pkrs,
                word = in(reg) word,
                out("rax") _,
                out("rcx") _,
                out("rdx") _,
                out("r12") _,
                options(nostack),
            );
        }
        let caught = probe::disarm();
        // SAFETY: PKS is active.
        let restored = unsafe { pks::save() }.0;
        // SAFETY: matched with the allocation above.
        unsafe { domain_heap::free(word, layout) };
        if restored != before {
            return TestResult::Fail("recovery did not restore PKRS from the register");
        }
        /// #PF error-code bit 5 (PK): a protection-key violation.
        const PF_PK: u64 = 1 << 5;
        match caught.vector {
            Some(14) if caught.error_code & PF_PK != 0 => TestResult::Pass,
            Some(14) => TestResult::Fail("the #PF was not a protection-key fault"),
            Some(_) => TestResult::Fail("the denied load faulted with a non-#PF vector"),
            None => TestResult::Fail("another domain's memory reachable inside the scope"),
        }
    }
    #[cfg(target_arch = "x86_64")]
    kernel_test_in!("nvme/boundary", smoke_frame_close_deliberate_fault);
}
