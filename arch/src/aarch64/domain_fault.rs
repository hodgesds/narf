// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Recoverable entry trampoline for domain-enforcement faults on
//! aarch64 — parity with `crate::x86_64::domain_fault` (#4011 S2).
//!
//! A module running inside its domain scope (`SCTLR_EL1.TCF` = Sync,
//! `PSTATE.TCO` clear) that touches another domain's tagged memory
//! with the wrong logical tag takes a synchronous MTE tag-check
//! fault: a current-EL data abort with DFSC `0b010001`. Before this
//! module that fault reached the panic surface on aarch64 even though
//! x86_64 contained the equivalent PKS/PCID refusal: integrity was
//! contained, availability was not — one buggy module was a kernel
//! DoS.
//!
//! [`run_guarded`] wraps one synchronous entry into module code the
//! way the x86_64 trampoline does: an asm trampoline saves the
//! AAPCS64 callee-saved registers (`x19`–`x28`, `x29`/`x30`,
//! `d8`–`d15`), `NZCV` and `DAIF`, publishes its stack pointer in a
//! global entry table, and calls the thunk. When the trap handler
//! classifies a fault as a domain-enforcement fault inside the armed
//! image range, [`recover`] claims the entry and returns the
//! trampoline's recovery label plus the saved stack pointer; the
//! handler plants those in the trap frame's `ELR` and `x9` slots
//! (aarch64 has no SP slot in the frame — `RESTORE_ALL_GPRS` ends on
//! the interrupted stack), so `eret` resumes at the recovery label,
//! which adopts the saved SP from `x9`, restores the saved state and
//! returns "faulted". The module frames between the trampoline and
//! the fault are abandoned without unwinding. The vector prologue's
//! saved `SCTLR_EL1`/`GCR_EL1` are restored by `RESTORE_ALL_GPRS`
//! before the `eret`, so the trampoline resumes under the same TCF
//! mode the module faulted in, and the caller's domain-scope exit
//! restores the outer mode exactly as on the normal path.
//!
//! Abandonment is the contract, and it bounds what may be contained
//! (the same bounds as x86_64):
//!
//! * Only the enforcement fault is recovered (see [`classify`]): a
//!   synchronous tag-check fault from EL1 in a non-FRAME, non-BPF
//!   domain. Everything else still panics, deliberately:
//!   - a builtin, scoped or not — no entry is armed for builtin
//!     code and its PC is not in a module image, so the entry match
//!     refuses it; an unscoped builtin also runs as FRAME, which
//!     the classifier refuses outright;
//!   - BPF JIT faults — the extable fixup is checked before this
//!     hook, so native body faults keep their own recovery; an
//!     interp/kfunc tag fault in the BPF domain is contained here
//!     and charged to the program as `Trap::DomainFault`;
//!   - a non-enforcement fault — translation, permission (sealed
//!     text), alignment, instruction abort, an EL0 abort, or any
//!     fault on a CPU without MTE, where no tag check can fire and
//!     [`run_guarded`] runs unguarded. Those say nothing about
//!     which locks the abandoned frames held, and resuming past
//!     them would trade a loud panic for a silent wedge.
//! * Even a tag-check fault may abandon a frame holding a lock. The
//!   caller must therefore quarantine the module (never enter it
//!   again; terminal until reboot) and accept that whatever the
//!   faulting call held is leaked, not released. That is strictly
//!   better than panicking — the rest of the kernel keeps running —
//!   but it is not a restart. The call gate reports `-EIO` for the
//!   faulting callback and refuses every later entry by state.
//! * The closure passed to [`run_guarded`] is taken out of its
//!   `Option` by the thunk before it runs, so on the fault path its
//!   captures are leaked rather than dropped. Captures must be
//!   abandonment-safe: references, cookies and integers are; an
//!   owned guard whose `Drop` releases a shared resource is not,
//!   because that `Drop` will never run.
//!
//! Entries live in a fixed global table rather than a per-CPU cell
//! because a domain scope can suspend and resume on another CPU
//! (module init may sleep; the logical scope already survives that).
//! The trap side scans the table for an entry whose owner token,
//! domain and image range all match the fault, and claims it with a
//! CAS, so a suspended entry cannot be consumed by another task's
//! fault and a nested entry (a module callback entered from inside
//! another module's callback, or from an IRQ handler) is claimed
//! innermost-first by generation. If the table is full the call runs
//! unguarded — exactly the pre-trampoline behaviour — rather than
//! blocking.
//!
//! Hardware remainder, named rather than faked: containment exists
//! only where MTE tag checking actually enforces — `ID_AA64PFR1_EL1
//! .MTE` ≥ 2 with tagged domain data. On a CPU without MTE (or with
//! only the level-1 tagging instructions) there is no enforcement
//! fault to classify, entries never arm, and a module fault keeps
//! the panic surface. Silicon validation of the tag-fault path is
//! likewise still owed; QEMU `virt,mte=on` is what the smoke runs.

use core::sync::atomic::{AtomicU64, AtomicU8, Ordering};

/// Maximum simultaneously armed entries. Each armed entry is one
/// in-flight synchronous entry into module code (init, exit, or a
/// call-gate callback), including suspended ones, so this bounds
/// module-entry concurrency, not CPU count. Overflow runs unguarded.
const MAX_ENTRIES: usize = 64;

const STATE_FREE: u8 = 0;
const STATE_ARMED: u8 = 1;
const STATE_CLAIMED: u8 = 2;

/// `DomainId::BPF` raw value, for the module docs above.
const BPF_DOMAIN: u8 = 14;

// ESR_EL1 fields (Arm ARM DDI0487 D5.4): EC in bits [31:26], the
// data-abort ISS DFSC in bits [5:0].
const EC_SHIFT: u32 = 26;
const EC_MASK: u64 = 0x3F;
/// `ESR_ELx_EC_DABT_CUR`: data abort taken from the current EL.
const EC_DATA_ABORT_CURRENT_EL: u64 = 0b10_0101;
const DFSC_MASK: u64 = 0x3F;
/// DFSC `0b010001`: synchronous MTE tag-check fault. The only
/// fault status an MTE domain fence produces; translation
/// (`0b0001xx`), permission (`0b0011xx`) and alignment (`0b100001`)
/// statuses are non-enforcement faults and keep the panic surface.
const DFSC_TAG_CHECK: u64 = 0b01_0001;

/// Which enforcement mechanism refused the access. One arm today;
/// kept as an enum so the fault report has the same shape as
/// x86_64's and a future fence (e.g. a private-window translation
/// refusal) is a new arm, not a new report type.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum DomainFaultKind {
    /// Synchronous MTE tag-check fault (DFSC `0b010001`) under
    /// `TCF` = Sync: the pointer's logical tag did not match the
    /// granule tag of the tagged page it touched.
    TagCheck,
}

/// A contained domain-enforcement fault.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct DomainFault {
    pub kind: DomainFaultKind,
    /// Faulting address (`FAR_EL1`, tag bits as reported).
    pub addr: u64,
    /// Faulting instruction pointer (`ELR_EL1`), inside the armed
    /// image range.
    pub pc: u64,
    /// Raw `ESR_EL1`.
    pub esr: u64,
    /// Domain that was running when it faulted.
    pub domain: u8,
}

/// Classify an EL1 synchronous exception as a domain-enforcement
/// fault.
///
/// `domain` is the domain whose scope is open. Returns `None` for
/// everything else — EL0 aborts, instruction aborts, translation /
/// permission / alignment faults and FRAME — which
/// keep their existing recovery surfaces and, failing those, the
/// panic surface. Builtins are refused here when unscoped (FRAME)
/// and by the armed-entry match in [`recover`] when scoped: no
/// entry is ever armed for builtin code.
pub fn classify(esr: u64, domain: u8) -> Option<DomainFaultKind> {
    if domain == 0 {
        // FRAME is the TCB: it may reach every domain, so a FRAME
        // fault is a kernel bug, never a containment candidate.
        // BPF is contained like any other domain: the extable is
        // consulted first for JIT faults, and the BPF entry
        // trampoline (armed by `narf_bpf::domain::run_guarded`)
        // is the quarantine owner for interp/kfunc tag faults.
        let _ = BPF_DOMAIN;
        return None;
    }
    if (esr >> EC_SHIFT) & EC_MASK != EC_DATA_ABORT_CURRENT_EL {
        // EL0 data abort, instruction abort, SVC, undefined: not a
        // kernel domain fence refusing module code.
        return None;
    }
    if esr & DFSC_MASK != DFSC_TAG_CHECK {
        // Translation, permission, alignment, external abort: a
        // bug or a hardware error, not the MTE fence.
        return None;
    }
    Some(DomainFaultKind::TagCheck)
}

#[derive(Debug)]
struct Entry {
    state: AtomicU8,
    /// Monotonic arming generation; innermost entry wins the scan.
    generation: AtomicU64,
    /// Opaque owner token supplied by the caller (the current task
    /// id). The trap side must present the same token, so a
    /// suspended entry is invisible to other tasks.
    owner: AtomicU64,
    domain: AtomicU8,
    pc_lo: AtomicU64,
    pc_hi: AtomicU64,
    /// Trampoline stack pointer, published by the asm before the
    /// thunk runs; 0 until then.
    recovery_sp: AtomicU64,
    fault_addr: AtomicU64,
    fault_pc: AtomicU64,
    fault_esr: AtomicU64,
    fault_kind: AtomicU8,
}

impl Entry {
    const NEW: Self = Self {
        state: AtomicU8::new(STATE_FREE),
        generation: AtomicU64::new(0),
        owner: AtomicU64::new(0),
        domain: AtomicU8::new(0),
        pc_lo: AtomicU64::new(0),
        pc_hi: AtomicU64::new(0),
        recovery_sp: AtomicU64::new(0),
        fault_addr: AtomicU64::new(0),
        fault_pc: AtomicU64::new(0),
        fault_esr: AtomicU64::new(0),
        fault_kind: AtomicU8::new(0),
    };
}

static ENTRIES: [Entry; MAX_ENTRIES] = [const { Entry::NEW }; MAX_ENTRIES];
static NEXT_GENERATION: AtomicU64 = AtomicU64::new(1);
/// Contained faults since boot, for the boot log / proc surface.
static CONTAINED: AtomicU64 = AtomicU64::new(0);

/// Number of domain-enforcement faults contained since boot.
pub fn contained_count() -> u64 {
    CONTAINED.load(Ordering::Relaxed)
}

// AAPCS64: x0 = thunk, x1 = data, x2 = &entry.recovery_sp. Returns
// 0 when the thunk returned, 1 when a contained fault resumed at
// the recovery label with x9 = the saved stack pointer (planted by
// the trap handler in the frame's x9 slot). Entry SP is 16-byte
// aligned; the eleven 16-byte pushes keep it so for the call.
// Callee-saved set mirrors `kernel_ctx::kernel_switch`: x19–x28,
// x29/x30, d8–d15, plus NZCV/DAIF (the x86_64 trampoline's RFLAGS).
// x18 is the platform register and is not preserved, as in
// `kernel_switch`. The saved x30 is restored verbatim, so a caller
// that signed its LR with PAC still authenticates its own value.
core::arch::global_asm!(
    ".pushsection .text.narf_domain_fault_guard, \"ax\", @progbits",
    ".global narf_aarch64_domain_guarded_call",
    ".type narf_aarch64_domain_guarded_call, @function",
    "narf_aarch64_domain_guarded_call:",
    "stp x29, x30, [sp, #-16]!",
    "mov x29, sp",
    "stp x19, x20, [sp, #-16]!",
    "stp x21, x22, [sp, #-16]!",
    "stp x23, x24, [sp, #-16]!",
    "stp x25, x26, [sp, #-16]!",
    "stp x27, x28, [sp, #-16]!",
    "stp d8, d9, [sp, #-16]!",
    "stp d10, d11, [sp, #-16]!",
    "stp d12, d13, [sp, #-16]!",
    "stp d14, d15, [sp, #-16]!",
    "mrs x9, nzcv",
    "mrs x10, daif",
    "stp x9, x10, [sp, #-16]!",
    // `str sp, [x2]` would encode Rt=31, which is XZR in load/store,
    // not SP; publish through a scratch register.
    "mov x9, sp",
    "str x9, [x2]",
    "mov x19, x2",
    "mov x9, x0",
    "mov x0, x1",
    "blr x9",
    "str xzr, [x19]",
    "mov x0, #0",
    "b 2f",
    ".global narf_aarch64_domain_guarded_call_recover",
    "narf_aarch64_domain_guarded_call_recover:",
    "mov sp, x9",
    "mov x0, #1",
    "2:",
    "ldp x9, x10, [sp], #16",
    "msr nzcv, x9",
    "msr daif, x10",
    "ldp d14, d15, [sp], #16",
    "ldp d12, d13, [sp], #16",
    "ldp d10, d11, [sp], #16",
    "ldp d8, d9, [sp], #16",
    "ldp x27, x28, [sp], #16",
    "ldp x25, x26, [sp], #16",
    "ldp x23, x24, [sp], #16",
    "ldp x21, x22, [sp], #16",
    "ldp x19, x20, [sp], #16",
    "ldp x29, x30, [sp], #16",
    "ret",
    ".size narf_aarch64_domain_guarded_call, . - narf_aarch64_domain_guarded_call",
    ".popsection",
);

unsafe extern "C" {
    fn narf_aarch64_domain_guarded_call(
        thunk: unsafe extern "C" fn(*mut u8),
        data: *mut u8,
        recovery_sp: *mut u64,
    ) -> u64;
    static narf_aarch64_domain_guarded_call_recover: u8;
}

/// Arm one entry. `None` when the table is full, the image range is
/// empty, or the domain can never be contained; the caller then
/// runs unguarded.
fn arm(owner: u64, domain: u8, pc_lo: u64, pc_hi: u64) -> Option<&'static Entry> {
    if pc_lo >= pc_hi || domain == 0 || domain == BPF_DOMAIN {
        return None;
    }
    for entry in &ENTRIES {
        if entry
            .state
            .compare_exchange(STATE_FREE, STATE_ARMED, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
        {
            entry.owner.store(owner, Ordering::Relaxed);
            entry.domain.store(domain, Ordering::Relaxed);
            entry.pc_lo.store(pc_lo, Ordering::Relaxed);
            entry.pc_hi.store(pc_hi, Ordering::Relaxed);
            entry.recovery_sp.store(0, Ordering::Relaxed);
            entry.fault_kind.store(0, Ordering::Relaxed);
            // Generation last: the trap scan keys innermost-wins on
            // it, and a half-published entry must not outrank a live
            // outer one. The recovery_sp check in `recover` is the
            // real publication gate — module code cannot run, and
            // so cannot fault, before the trampoline stores it.
            entry.generation.store(
                NEXT_GENERATION.fetch_add(1, Ordering::AcqRel),
                Ordering::Release,
            );
            return Some(entry);
        }
    }
    None
}

fn disarm(entry: &Entry) {
    entry.recovery_sp.store(0, Ordering::Release);
    entry.state.store(STATE_FREE, Ordering::Release);
}

/// Run `f` — one synchronous entry into module code — under the
/// trampoline. `owner` is an opaque token the trap handler will
/// present back (the current task id); `pc_lo..pc_hi` is the module
/// image range, and only faults whose PC lands inside it are
/// contained, so a fault in kernel ABI code the module called still
/// panics. On a contained fault returns the fault; the caller must
/// quarantine the module and restore the domain scope itself (the
/// trampoline restores registers, not `SCTLR_EL1.TCF`).
///
/// When no entry can be armed (table full, empty range, FRAME/BPF)
/// or MTE cannot enforce on this CPU (`mte::supported()` is false,
/// so no tag-check fault can ever fire) `f` runs unguarded and `Ok`
/// is returned if it returns at all — the non-enforcement panic
/// surface, unchanged and named.
pub fn run_guarded<F: FnOnce() -> T, T>(
    owner: u64,
    domain: u8,
    pc_lo: u64,
    pc_hi: u64,
    f: F,
) -> Result<T, DomainFault> {
    if !super::mte::supported() {
        return Ok(f());
    }
    let Some(entry) = arm(owner, domain, pc_lo, pc_hi) else {
        return Ok(f());
    };
    // The thunk takes the closure out of its Option before running
    // it, so the fault path leaks the captures instead of dropping
    // them from a frame that no longer exists.
    struct Slot<F, T> {
        f: Option<F>,
        out: Option<T>,
    }
    let mut slot = Slot {
        f: Some(f),
        out: None,
    };
    unsafe extern "C" fn thunk<F: FnOnce() -> T, T>(data: *mut u8) {
        // SAFETY: `data` is the `Slot<F, T>` owned by `run_guarded`,
        // live for the whole trampoline call.
        let slot = unsafe { &mut *data.cast::<Slot<F, T>>() };
        if let Some(f) = slot.f.take() {
            slot.out = Some(f());
        }
    }
    // SAFETY: the trampoline preserves every callee-saved register,
    // NZCV and DAIF on both exits; `thunk` runs `f` exactly once
    // unless a contained fault abandons it mid-run, in which case
    // `slot` still holds the (already taken-from) closure state and
    // is dropped normally below.
    let faulted = unsafe {
        narf_aarch64_domain_guarded_call(
            thunk::<F, T>,
            core::ptr::addr_of_mut!(slot).cast::<u8>(),
            entry.recovery_sp.as_ptr(),
        ) != 0
    };
    if faulted {
        let fault = DomainFault {
            kind: DomainFaultKind::TagCheck,
            addr: entry.fault_addr.load(Ordering::Acquire),
            pc: entry.fault_pc.load(Ordering::Acquire),
            esr: entry.fault_esr.load(Ordering::Acquire),
            domain,
        };
        disarm(entry);
        // The closure was taken by the thunk and abandoned; dropping
        // `slot` here would drop its captures a second time in
        // spirit — they were leaked by the abandonment, and the
        // result slot is empty. Forget the whole slot.
        core::mem::forget(slot);
        return Err(fault);
    }
    disarm(entry);
    match slot.out {
        Some(value) => Ok(value),
        // The thunk returned without producing a value only if it
        // was never entered, which the trampoline does not do.
        None => unreachable!("domain guard thunk returned no value"),
    }
}

/// Trap-handler hook for an EL1 synchronous exception. `owner` is
/// the current task token, `domain` the open domain scope, `pc` the
/// faulting `ELR_EL1`. When an armed entry matches and [`classify`]
/// accepts the fault, claims the entry and returns the
/// `(resume_pc, recovery_sp)` to resume at; the caller plants both
/// in the trap frame (`ELR` and the `x9` slot the recovery label
/// adopts as SP). Every other fault returns `None` and keeps its
/// existing surface.
pub fn recover(owner: u64, domain: u8, pc: u64, esr: u64, addr: u64) -> Option<(u64, u64)> {
    let kind = classify(esr, domain)?;
    // Innermost (highest generation) matching entry wins: nested
    // module entries share owner and possibly image range.
    let mut best: Option<&Entry> = None;
    let mut best_gen = 0u64;
    for entry in &ENTRIES {
        if entry.state.load(Ordering::Acquire) != STATE_ARMED {
            continue;
        }
        if entry.owner.load(Ordering::Acquire) != owner
            || entry.domain.load(Ordering::Acquire) != domain
            || entry.recovery_sp.load(Ordering::Acquire) == 0
        {
            continue;
        }
        let lo = entry.pc_lo.load(Ordering::Acquire);
        let hi = entry.pc_hi.load(Ordering::Acquire);
        if pc < lo || pc >= hi {
            continue;
        }
        let gen = entry.generation.load(Ordering::Acquire);
        if gen > best_gen {
            best_gen = gen;
            best = Some(entry);
        }
    }
    let entry = best?;
    if entry
        .state
        .compare_exchange(
            STATE_ARMED,
            STATE_CLAIMED,
            Ordering::AcqRel,
            Ordering::Acquire,
        )
        .is_err()
    {
        return None;
    }
    entry.fault_addr.store(addr, Ordering::Relaxed);
    entry.fault_pc.store(pc, Ordering::Relaxed);
    entry.fault_esr.store(esr, Ordering::Relaxed);
    entry.fault_kind.store(
        match kind {
            DomainFaultKind::TagCheck => 1,
        },
        Ordering::Release,
    );
    CONTAINED.fetch_add(1, Ordering::Relaxed);
    let sp = entry.recovery_sp.load(Ordering::Acquire);
    let resume = core::ptr::addr_of!(narf_aarch64_domain_guarded_call_recover) as u64;
    Some((resume, sp))
}
