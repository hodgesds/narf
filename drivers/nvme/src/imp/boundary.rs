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
//! Today the driver is built-in and unscoped (block dispatch has no
//! domain seam yet — `docs/BUILTIN_DOMAIN_SCOPING.md`), and its DMA
//! allocations are labelled `DRIVER_0` ("net") rather than
//! `DRIVER_1` ("block"): the label must be reconciled before it
//! reads as isolation. This pilot therefore lands the types and
//! the gate, not a live FRAME closure: [`nvme_frame_close_gate`]
//! refuses with the full missing mask, and the deliberate-fault
//! fixture below proves the closure mechanism (FRAME access faults
//! under `enter_domain_only`, recovery restores PKRS from a
//! register) without putting the driver behind it.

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

/// The FRAME-close gate for the NVMe pilot domain.
///
/// `enabled` is the operator flag; prerequisites are the honest
/// record today: boundary types are applied by this module, and
/// nothing else is in place (no per-domain slab, FRAME stack,
/// untagged TCB, no trap-entry switch, no built-in fault
/// containment, ABI crossings not enumerated, block dispatch not
/// yet domain-scoped). The gate therefore refuses even with the
/// flag on — that refusal, with its mask, is the pilot's verdict
/// and the remaining-work list. Flipping a prerequisite bit
/// requires the mechanism to exist and be verified, in its own PR.
pub const fn nvme_frame_close_gate(enabled: bool) -> FrameCloseGate {
    FrameCloseGate {
        enabled,
        prerequisites: FrameClosePrerequisites {
            boundary_types_applied: true,
            ..FrameClosePrerequisites::NONE
        },
    }
}

mod tests {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};
    use narf_lib::boundary::{CopyIn, FrameCloseDecision, SharedRo};

    /// The pilot classification holds: SQE/CQE copy within the copy
    /// budget, config shared-ro, grants generation-fenced, and the
    /// FRAME-close gate refuses with exactly the six unmet
    /// prerequisites (all but boundary types).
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
        // Gate: off by default, refused (not closed) with flag on.
        if nvme_frame_close_gate(false).decide(DomainId::DRIVER_1) != FrameCloseDecision::Disabled {
            return TestResult::Fail("NVMe FRAME-close gate not disabled by default");
        }
        match nvme_frame_close_gate(true).decide(DomainId::DRIVER_1) {
            FrameCloseDecision::Refused { missing_mask } if missing_mask == 0b011_1111 => {
                TestResult::Pass
            }
            _ => TestResult::Fail("NVMe FRAME-close gate did not refuse with the expected mask"),
        }
    }
    kernel_test_in!("nvme/boundary", smoke_nvme_boundary_pilot_classification);

    /// Deliberate-fault fixture (#4165 slice 4): under
    /// `enter_domain_only(DRIVER_1)` a load from FRAME-keyed memory
    /// must #PF (protection key), and recovery must restore PKRS
    /// from a register — the stack is FRAME, so nothing on it may
    /// be touched while closed. This proves the closure mechanism
    /// and the recovery shape; it does not put the driver behind
    /// the gate (prerequisites unmet, see module docs).
    ///
    /// Skips without live PKS (PCID/MTE cannot express closure;
    /// `enter_domain_only` refuses there).
    #[cfg(target_arch = "x86_64")]
    fn smoke_frame_close_deliberate_fault() -> TestResult {
        use core::arch::asm;
        use narf_arch::x86_64::probe;

        if !narf_arch::x86_64::pks::is_active() {
            return TestResult::Skip("PKS not active; FRAME closure not expressible");
        }
        // FRAME-keyed target: an ordinary static is key 0.
        static FRAME_WORD: u64 = 0xA5A5_A5A5_A5A5_A5A5;
        // Control: readable with FRAME open.
        if core::hint::black_box(FRAME_WORD) != 0xA5A5_A5A5_A5A5_A5A5 {
            return TestResult::Fail("FRAME control read wrong");
        }
        let closed_pkrs = narf_arch::x86_64::pks::pkrs_for_only(DomainId::DRIVER_1.raw());
        let recovery: u64;
        // SAFETY: LEA of a local label.
        unsafe {
            asm!("lea {r}, [99f + rip]", r = out(reg) recovery, options(nostack, preserves_flags));
        }
        probe::arm(recovery);
        // SAFETY: single asm block, no stack use (nostack): save
        // PKRS in r12, write the FRAME-closed value, load the FRAME
        // static (expected #PF/PK, probe redirects to 99:), then
        // restore PKRS from r12 before any stack/global access.
        // IA32_PKRS = 0x6E1. rdmsr/wrmsr use ecx/eax/edx.
        unsafe {
            asm!(
                "mov ecx, 0x6e1",
                "rdmsr",
                "shl rdx, 32",
                "or rax, rdx",
                "mov r12, rax",
                "mov rax, {closed}",
                "mov rdx, rax",
                "shr rdx, 32",
                "mov ecx, 0x6e1",
                "wrmsr",
                "lea rax, [rip + {target}]",
                "mov rax, qword ptr [rax]",
                "99:",
                "mov rax, r12",
                "mov rdx, rax",
                "shr rdx, 32",
                "mov ecx, 0x6e1",
                "wrmsr",
                closed = in(reg) closed_pkrs,
                target = sym FRAME_WORD,
                out("rax") _,
                out("rcx") _,
                out("rdx") _,
                out("r12") _,
                options(nostack),
            );
        }
        let caught = probe::disarm();
        match caught.vector {
            Some(14) => TestResult::Pass,
            Some(_) => TestResult::Fail("FRAME-closed load faulted with a non-#PF vector"),
            None => TestResult::Fail("FRAME memory reachable with FRAME key closed"),
        }
    }
    #[cfg(target_arch = "x86_64")]
    kernel_test_in!("nvme/boundary", smoke_frame_close_deliberate_fault);
}
