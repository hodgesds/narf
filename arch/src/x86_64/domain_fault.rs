// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Recoverable entry trampoline for domain-enforcement faults (#4011 S2).
//!
//! A module running inside its domain that touches another domain's
//! memory takes a supervisor `#PF`: `PF_PK` under PKS, or a not-present
//! fault on the other domain's private PML4 slot (256+D) / a confined
//! shared slot (273/275, the BPF windows) under PCID. Before this
//! module that fault reached the panic surface: integrity was
//! contained, availability was not — one buggy module was a kernel DoS.
//!
//! [`run_guarded`] wraps one synchronous entry into module code the
//! way the EFI runtime guard wraps a firmware call: an asm trampoline
//! saves the callee-saved registers and RFLAGS, publishes its stack
//! pointer in a global entry table, and calls the thunk. When the
//! trap handler classifies a fault as a domain-enforcement fault
//! inside the armed image range, [`recover`] claims the entry and
//! points the trap frame at the trampoline's recovery label with the
//! saved stack pointer, so `iretq` resumes in the trampoline, which
//! restores the saved state and returns "faulted". The module frames
//! between the trampoline and the fault are abandoned without
//! unwinding.
//!
//! Built-in FRAME-closed dispatch uses the same trampoline through
//! [`BuiltinFaultGuard`]: the entry is armed before rights narrow
//! (arming touches FRAME statics), the recovery stack-pointer slot
//! lives in the domain's own slab grant (the trampoline publishes
//! it with closed rights), and the recovery label widens PKRS to
//! FRAME+TCB+domain before any Rust touches FRAME memory again.
//! Only `PF_PK` faults are contained on that path, and arming
//! failure refuses the dispatch instead of running unguarded.
//!
//! Abandonment is the contract, and it bounds what may be contained:
//!
//! * Only enforcement faults are recovered (see [`classify`]). A null
//!   dereference, a write to read-only text, or a fault in kernel ABI
//!   code called by the module still panics: those say nothing about
//!   which locks the abandoned frames held, and resuming past them
//!   would trade a loud panic for a silent wedge.
//! * Even an enforcement fault may abandon a frame holding a lock.
//!   The caller must therefore quarantine the module (never enter it
//!   again) and accept that whatever the faulting call held is leaked,
//!   not released. That is strictly better than panicking — the rest
//!   of the kernel keeps running — but it is not a restart.
//! * The closure passed to [`run_guarded`] is taken out of its
//!   `Option` by the thunk before it runs, so on the fault path its
//!   captures are leaked rather than dropped. Captures must be
//!   abandonment-safe: references, cookies and integers are; an owned
//!   guard whose `Drop` releases a shared resource is not, because
//!   that `Drop` will never run.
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
//! unguarded — exactly today's behaviour — rather than blocking.

use core::sync::atomic::{AtomicU64, AtomicU8, Ordering};

/// Maximum simultaneously armed entries. Each armed entry is one
/// in-flight synchronous entry into module code (init, exit, or a
/// call-gate callback), including suspended ones, so this bounds
/// module-entry concurrency, not CPU count. Overflow runs unguarded.
const MAX_ENTRIES: usize = 64;

const STATE_FREE: u8 = 0;
const STATE_ARMED: u8 = 1;
const STATE_CLAIMED: u8 = 2;

/// PML4 slot of domain 0's private range; domain D owns `256 + D`.
/// Mirrors `narf_memory::x86_64::domain::PRIVATE_PML4_BASE`; duplicated
/// because `arch` must not depend on `memory`.
const PRIVATE_PML4_BASE: u64 = 256;
/// Confined shared slots (BPF text/stack, arena, map storage),
/// present only in the FRAME and BPF clones under PCID. Mirrors
/// `narf_memory::bpf_text::{BPF_TEXT_PML4_SLOT, BPF_ARENA_PML4_SLOT}`
/// and `narf_memory::bpf_map_store::MAP_STORE_L0_SLOT`.
const CONFINED_SLOTS: [u64; 3] = [273, 275, 281];
/// `DomainId::BPF` raw value; the confined slots are its windows.
const BPF_DOMAIN: u8 = 14;

// #PF error-code bits (Intel SDM Vol. 3 §4.7).
const PF_P: u64 = 1 << 0;
const PF_U: u64 = 1 << 2;
const PF_PK: u64 = 1 << 5;

/// Which enforcement mechanism refused the access.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum DomainFaultKind {
    /// `PF_PK`: a present page whose protection key the current
    /// `IA32_PKRS` denies (PKS backend).
    ProtectionKey,
    /// Not-present fault in another domain's private PML4 slot
    /// (PCID backend; also fires unenforced, where the slot is simply
    /// unmapped in every table).
    PrivateSlot,
    /// Not-present fault in a confined shared slot (BPF windows)
    /// from a domain that does not own it.
    ConfinedSlot,
}

/// A contained domain-enforcement fault.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct DomainFault {
    pub kind: DomainFaultKind,
    /// Faulting linear address (`CR2`).
    pub addr: u64,
    /// Faulting instruction pointer, inside the armed image range.
    pub rip: u64,
    /// Raw `#PF` error code.
    pub error_code: u64,
    /// Domain that was running when it faulted.
    pub domain: u8,
}

/// Classify a supervisor `#PF` as a domain-enforcement fault.
///
/// `domain` is the domain whose scope is open. Returns `None` for
/// everything else — user faults, the running domain's own private
/// slot, ordinary not-present kernel addresses — which keep their
/// existing recovery surfaces and, failing those, the panic surface.
pub fn classify(error_code: u64, addr: u64, domain: u8) -> Option<DomainFaultKind> {
    if error_code & PF_U != 0 || domain == 0 {
        // User faults belong to the signal surface. FRAME is the TCB:
        // it may reach every slot, so a FRAME fault is a kernel bug,
        // never a containment candidate.
        return None;
    }
    if error_code & PF_PK != 0 {
        // PF_PK is only set on a present-page violation.
        return (error_code & PF_P != 0).then_some(DomainFaultKind::ProtectionKey);
    }
    if error_code & PF_P != 0 {
        // Present-page violation without PF_PK: read-only text, SMEP,
        // reserved bits. Not an enforcement refusal.
        return None;
    }
    // Not-present: only the slot-granular PCID refusals qualify. The
    // PML4 index is bits 39..=47 of the canonical address.
    let slot = (addr >> 39) & 0x1FF;
    if (PRIVATE_PML4_BASE..PRIVATE_PML4_BASE + 16).contains(&slot) {
        let owner = (slot - PRIVATE_PML4_BASE) as u8;
        // Slot 256 is FRAME's, and it is also the base of the
        // ordinary kernel half: a not-present fault there is a
        // kernel bug on the panic surface, not a domain fence
        // refusing a module. Only a foreign non-FRAME domain's
        // private slot is a containment candidate.
        return (owner != 0 && owner != domain).then_some(DomainFaultKind::PrivateSlot);
    }
    if CONFINED_SLOTS.contains(&slot) {
        // A foreign domain is refused the BPF windows under PCID;
        // the BPF domain itself faults not-present on an
        // unpopulated arena/map-store page. Both are enforcement
        // refusals the BPF entry trampoline contains (the extable
        // is consulted first, so JIT body faults keep their own
        // recovery and only interp/kfunc faults reach here).
        let _ = BPF_DOMAIN;
        return Some(DomainFaultKind::ConfinedSlot);
    }
    None
}

#[derive(Debug)]
struct Entry {
    state: AtomicU8,
    /// Monotonic arming generation; innermost entry wins the scan.
    generation: AtomicU64,
    /// Opaque owner token supplied by the caller (the current task
    /// id). The trap side must present the same token, so a suspended
    /// entry is invisible to other tasks.
    owner: AtomicU64,
    domain: AtomicU8,
    rip_lo: AtomicU64,
    rip_hi: AtomicU64,
    /// Trampoline stack pointer, published by the asm before the
    /// thunk runs; 0 until then.
    recovery_rsp: AtomicU64,
    fault_addr: AtomicU64,
    fault_rip: AtomicU64,
    fault_error: AtomicU64,
    fault_kind: AtomicU8,
    /// 1 for a built-in FRAME-closed entry: only `PF_PK` is
    /// contained, the recovery slot is caller-owned domain memory,
    /// and recovery resumes at the widening label.
    builtin: AtomicU8,
    /// Caller-owned recovery-rsp slot for built-in entries
    /// (domain-keyed memory); 0 = use `recovery_rsp` above.
    recovery_slot: AtomicU64,
}

impl Entry {
    const NEW: Self = Self {
        state: AtomicU8::new(STATE_FREE),
        generation: AtomicU64::new(0),
        owner: AtomicU64::new(0),
        domain: AtomicU8::new(0),
        rip_lo: AtomicU64::new(0),
        rip_hi: AtomicU64::new(0),
        recovery_rsp: AtomicU64::new(0),
        fault_addr: AtomicU64::new(0),
        fault_rip: AtomicU64::new(0),
        fault_error: AtomicU64::new(0),
        fault_kind: AtomicU8::new(0),
        builtin: AtomicU8::new(0),
        recovery_slot: AtomicU64::new(0),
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

// SysV: rdi = thunk, rsi = data, rdx = &entry.recovery_rsp. Returns 0
// when the thunk returned, 1 when a contained fault resumed at the
// recovery label. Entry rsp ≡ 8 (mod 16); the seven pushes leave it
// 16-byte aligned for the call. Same shape as the EFI runtime guard.
core::arch::global_asm!(
    ".pushsection .text.narf_domain_fault_guard, \"ax\", @progbits",
    ".global narf_domain_guarded_call",
    ".type narf_domain_guarded_call, @function",
    "narf_domain_guarded_call:",
    "push rbp",
    "push rbx",
    "push r12",
    "push r13",
    "push r14",
    "push r15",
    "pushfq",
    "mov rbx, rdx",
    "mov qword ptr [rbx], rsp",
    "mov rax, rdi",
    "mov rdi, rsi",
    "call rax",
    "mov qword ptr [rbx], 0",
    "xor eax, eax",
    "jmp 2f",
    ".global narf_domain_guarded_call_recover",
    "narf_domain_guarded_call_recover:",
    "mov eax, 1",
    "2:",
    "popfq",
    "pop r15",
    "pop r14",
    "pop r13",
    "pop r12",
    "pop rbx",
    "pop rbp",
    "ret",
    ".size narf_domain_guarded_call, . - narf_domain_guarded_call",
    // Built-in variant: SysV rdi=thunk, rsi=data, rdx=domain-owned
    // recovery slot, rcx=widen PKRS value. The widen value is
    // pushed on the stack, above a padding slot that keeps the
    // call 16-byte aligned, so the recovery label can install it
    // before touching FRAME memory. It must not ride in a
    // register: on the fault path every register holds its
    // fault-time value, and the closed-scope body is free to
    // clobber callee-saved registers (it did: r12 held the domain
    // byte, so recovery installed that as PKRS and the guard's
    // first FRAME read after resuming faulted again, fatally,
    // with the entry already claimed).
    ".global narf_domain_guarded_call_widen",
    ".type narf_domain_guarded_call_widen, @function",
    "narf_domain_guarded_call_widen:",
    "push rbp",
    "push rbx",
    "push r12",
    "push r13",
    "push r14",
    "push r15",
    "pushfq",
    "push rcx",
    "sub rsp, 8",
    "mov rbx, rdx",
    "mov qword ptr [rbx], rsp",
    "mov rax, rdi",
    "mov rdi, rsi",
    "call rax",
    "mov qword ptr [rbx], 0",
    "xor eax, eax",
    "add rsp, 16",
    "jmp 2f",
    ".global narf_domain_guarded_call_widen_recover",
    "narf_domain_guarded_call_widen_recover:",
    // Widen first: FRAME+TCB+domain, so the Rust fault path and
    // the scope-guard drop may touch FRAME statics. Registers
    // and the widen slot on the domain stack only until the
    // WRMSR; rsp names that stack, which both the closed and
    // the widened rights allow. The published rsp points at the
    // padding slot, so the widen value is at [rsp + 8].
    "mov eax, dword ptr [rsp + 8]",
    "mov ecx, 0x6e1",
    "xor edx, edx",
    "wrmsr",
    "mov eax, 1",
    "add rsp, 16",
    "2:",
    "popfq",
    "pop r15",
    "pop r14",
    "pop r13",
    "pop r12",
    "pop rbx",
    "pop rbp",
    "ret",
    ".size narf_domain_guarded_call_widen, . - narf_domain_guarded_call_widen",
    ".popsection",
);

unsafe extern "C" {
    fn narf_domain_guarded_call(
        thunk: unsafe extern "C" fn(*mut u8),
        data: *mut u8,
        recovery_rsp: *mut u64,
    ) -> u64;
    static narf_domain_guarded_call_recover: u8;
    fn narf_domain_guarded_call_widen(
        thunk: unsafe extern "C" fn(*mut u8),
        data: *mut u8,
        recovery_slot: *mut u64,
        widen_pkrs: u64,
    ) -> u64;
    static narf_domain_guarded_call_widen_recover: u8;
}

/// Arm one entry. `None` when the table is full or the image range is
/// empty; the caller then runs unguarded.
fn arm(owner: u64, domain: u8, rip_lo: u64, rip_hi: u64) -> Option<&'static Entry> {
    arm_inner(owner, domain, rip_lo, rip_hi, false, 0)
}

fn arm_inner(
    owner: u64,
    domain: u8,
    rip_lo: u64,
    rip_hi: u64,
    builtin: bool,
    recovery_slot: u64,
) -> Option<&'static Entry> {
    if rip_lo >= rip_hi || domain == 0 {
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
            entry.rip_lo.store(rip_lo, Ordering::Relaxed);
            entry.rip_hi.store(rip_hi, Ordering::Relaxed);
            entry.recovery_rsp.store(0, Ordering::Relaxed);
            entry.fault_kind.store(0, Ordering::Relaxed);
            entry.builtin.store(u8::from(builtin), Ordering::Relaxed);
            entry.recovery_slot.store(recovery_slot, Ordering::Relaxed);
            // Generation last: the trap scan keys innermost-wins on
            // it, and a half-published entry must not outrank a live
            // outer one. The recovery_rsp check in `recover` is the
            // real publication gate — module code cannot run, and so
            // cannot fault, before the trampoline stores it.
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
    entry.recovery_rsp.store(0, Ordering::Release);
    entry.recovery_slot.store(0, Ordering::Release);
    entry.builtin.store(0, Ordering::Release);
    entry.state.store(STATE_FREE, Ordering::Release);
}

/// Armed built-in fault guard for one FRAME-closed dispatch.
///
/// Arm in FRAME/transition rights, run the work unit with FRAME
/// closed, then [`finish`](Self::finish) after the scope guard has
/// restored the outer rights. `recovery_slot` must name 8 bytes of
/// domain-keyed memory (the dispatch's slab grant): the trampoline
/// publishes its stack pointer there with closed rights, where
/// the entry table's FRAME statics are denied. `widen_pkrs` is the
/// FRAME+TCB+domain value the recovery label installs before any
/// FRAME memory is touched again.
#[derive(Debug)]
pub struct BuiltinFaultGuard {
    entry: &'static Entry,
    domain: u8,
    widen_pkrs: u64,
    recovery_slot: *mut u64,
    _not_send: core::marker::PhantomData<*mut ()>,
}

impl BuiltinFaultGuard {
    /// Arm one built-in entry. `None` (table full, FRAME domain,
    /// null slot) refuses the dispatch: built-in closed work never
    /// runs unguarded.
    ///
    /// # Safety
    /// `recovery_slot` must stay live, domain-keyed and exclusively
    /// owned by this guard until `finish`, and `widen_pkrs` must be
    /// a defined PKRS value for a CPU with CR4.PKS live.
    pub unsafe fn arm(
        owner: u64,
        domain: u8,
        widen_pkrs: u64,
        recovery_slot: *mut u64,
    ) -> Option<Self> {
        if recovery_slot.is_null() {
            return None;
        }
        // SAFETY: caller contract above; the slot is zeroed here,
        // in widened rights, before the trampoline publishes to it.
        unsafe { core::ptr::write_volatile(recovery_slot, 0) };
        let entry = arm_inner(owner, domain, 0, u64::MAX, true, recovery_slot as u64)?;
        Some(Self {
            entry,
            domain,
            widen_pkrs,
            recovery_slot,
            _not_send: core::marker::PhantomData,
        })
    }

    /// Run the work unit under the trampoline. On a contained
    /// `PF_PK` fault the recovery label has already widened PKRS;
    /// the caller quarantines the domain and still drops its scope
    /// guard (whose transition restore is then a same-value write)
    /// before `finish`. Captures must be abandonment-safe, as for
    /// [`run_guarded`].
    pub fn run<F: FnOnce() -> T, T>(&self, f: F) -> Result<T, DomainFault> {
        struct Slot<F, T> {
            f: Option<F>,
            out: Option<T>,
        }
        let mut slot = Slot {
            f: Some(f),
            out: None,
        };
        unsafe extern "C" fn thunk<F: FnOnce() -> T, T>(data: *mut u8) {
            // SAFETY: `data` is the `Slot<F, T>` owned by `run`,
            // live for the whole trampoline call.
            let slot = unsafe { &mut *data.cast::<Slot<F, T>>() };
            if let Some(f) = slot.f.take() {
                slot.out = Some(f());
            }
        }
        // SAFETY: the trampoline preserves callee-saved registers
        // and RFLAGS on both exits; on the fault exit it widens
        // PKRS first. The recovery slot is domain-keyed per the
        // `arm` contract, so publishing to it is legal with FRAME
        // closed.
        let faulted = unsafe {
            narf_domain_guarded_call_widen(
                thunk::<F, T>,
                core::ptr::addr_of_mut!(slot).cast::<u8>(),
                self.recovery_slot,
                self.widen_pkrs,
            ) != 0
        };
        if faulted {
            let fault = DomainFault {
                kind: DomainFaultKind::ProtectionKey,
                addr: self.entry.fault_addr.load(Ordering::Acquire),
                rip: self.entry.fault_rip.load(Ordering::Acquire),
                error_code: self.entry.fault_error.load(Ordering::Acquire),
                domain: self.domain,
            };
            core::mem::forget(slot);
            return Err(fault);
        }
        match slot.out {
            Some(value) => Ok(value),
            None => unreachable!("builtin guard thunk returned no value"),
        }
    }

    /// Disarm after the scope guard restored outer rights.
    pub fn finish(self) {
        disarm(self.entry);
    }
}

/// Run `f` — one synchronous entry into module code — under the
/// trampoline. `owner` is an opaque token the trap handler will
/// present back (the current task id); `rip_lo..rip_hi` is the module
/// image range, and only faults whose RIP lands inside it are
/// contained, so a fault in kernel ABI code the module called still
/// panics. On a contained fault returns the fault; the caller must
/// quarantine the module and restore the domain scope itself (the
/// trampoline restores registers, not `IA32_PKRS` / CR3).
///
/// When no entry can be armed (table full, empty range, FRAME) `f`
/// runs unguarded and `Ok` is returned if it returns at all.
pub fn run_guarded<F: FnOnce() -> T, T>(
    owner: u64,
    domain: u8,
    rip_lo: u64,
    rip_hi: u64,
    f: F,
) -> Result<T, DomainFault> {
    let Some(entry) = arm(owner, domain, rip_lo, rip_hi) else {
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
    // SAFETY: the trampoline preserves every callee-saved register
    // and RFLAGS on both exits; `thunk` runs `f` exactly once unless
    // a contained fault abandons it mid-run, in which case `slot`
    // still holds the (already taken-from) closure state and is
    // dropped normally below.
    let faulted = unsafe {
        narf_domain_guarded_call(
            thunk::<F, T>,
            core::ptr::addr_of_mut!(slot).cast::<u8>(),
            entry.recovery_rsp.as_ptr(),
        ) != 0
    };
    if faulted {
        let kind = match entry.fault_kind.load(Ordering::Acquire) {
            1 => DomainFaultKind::ProtectionKey,
            2 => DomainFaultKind::PrivateSlot,
            _ => DomainFaultKind::ConfinedSlot,
        };
        let fault = DomainFault {
            kind,
            addr: entry.fault_addr.load(Ordering::Acquire),
            rip: entry.fault_rip.load(Ordering::Acquire),
            error_code: entry.fault_error.load(Ordering::Acquire),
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
        // The thunk returned without producing a value only if it was
        // never entered, which the trampoline does not do.
        None => unreachable!("domain guard thunk returned no value"),
    }
}

/// Trap-handler hook for a supervisor `#PF`. `owner` is the current
/// task token, `domain` the open domain scope. When an armed entry
/// matches and [`classify`] accepts the fault, claims the entry and
/// returns the `(rip, rsp)` to resume at; the caller writes both
/// into the trap frame. Every other fault returns `None` and keeps
/// its existing surface.
pub fn recover(owner: u64, domain: u8, rip: u64, error_code: u64, addr: u64) -> Option<(u64, u64)> {
    let kind = classify(error_code, addr, domain)?;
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
        {
            continue;
        }
        // Built-in entries contain only the PKS enforcement fault;
        // a private/confined-slot refusal there is not the closed
        // scope's fault shape and keeps the panic surface.
        let builtin = entry.builtin.load(Ordering::Acquire) != 0;
        if builtin && kind != DomainFaultKind::ProtectionKey {
            continue;
        }
        let slot = entry.recovery_slot.load(Ordering::Acquire);
        let published = if slot != 0 {
            // SAFETY: a non-zero slot is the guard's domain-owned
            // recovery word, live until disarm; trap rights
            // (FRAME+TCB+interrupted) allow the domain key.
            unsafe { core::ptr::read_volatile(slot as *const u64) }
        } else {
            entry.recovery_rsp.load(Ordering::Acquire)
        };
        if published == 0 {
            continue;
        }
        let lo = entry.rip_lo.load(Ordering::Acquire);
        let hi = entry.rip_hi.load(Ordering::Acquire);
        if rip < lo || rip >= hi {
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
    entry.fault_rip.store(rip, Ordering::Relaxed);
    entry.fault_error.store(error_code, Ordering::Relaxed);
    entry.fault_kind.store(
        match kind {
            DomainFaultKind::ProtectionKey => 1,
            DomainFaultKind::PrivateSlot => 2,
            DomainFaultKind::ConfinedSlot => 3,
        },
        Ordering::Release,
    );
    CONTAINED.fetch_add(1, Ordering::Relaxed);
    let slot = entry.recovery_slot.load(Ordering::Acquire);
    let rsp = if slot != 0 {
        // SAFETY: as in the scan above.
        unsafe { core::ptr::read_volatile(slot as *const u64) }
    } else {
        entry.recovery_rsp.load(Ordering::Acquire)
    };
    let resume = if entry.builtin.load(Ordering::Acquire) != 0 {
        core::ptr::addr_of!(narf_domain_guarded_call_widen_recover) as u64
    } else {
        core::ptr::addr_of!(narf_domain_guarded_call_recover) as u64
    };
    Some((resume, rsp))
}
