// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Protection Keys for Supervisor — x86_64 backend for `arch/` spec's
//! `DomainPrimitive` trait.
//!
//! PKS gates supervisor accesses through IA32_PKRS: each of the 16
//! protection-key domains has a 2-bit rights field (bit 2n = AD, bit
//! 2n+1 = WD, as in PKRU: Linux `PKRU_AD_BIT`, `PKRU_WD_BIT`). A PTE's
//! PK field (bits 59–62) selects which domain a page belongs to; the
//! PKRS rights for that domain determine whether the access is allowed.
//!
//! Stage 2 invariants this module upholds:
//!   - CR4.PKS is set (the caller verified CPUID first and flipped the
//!     bit; see `frame/` boot path).
//!   - `save` / `restore` take a `u64` snapshot of IA32_PKRS. The
//!     scheduler calls these around context switches so each task sees
//!     its own rights view — see `scheduler/` §4 invariants.
//!   - `set_rights` mutates one domain's 2 bits without touching the
//!     other 15 domains' rights.

use core::fmt;
use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use crate::x86_64::msr::{rdmsr, wrmsr, IA32_PKRS};

/// Runtime flag set by `frame/`'s boot path when CR4.PKS has been
/// successfully enabled. The `DomainPrimitive` impl on `Pks` consults
/// this to decide whether to drive PKRS (Intel SPR+) or to delegate
/// to the PCID enforcer (AMD / pre-SPR Intel). Set once on the BSP
/// before any domain crossing happens.
static PKS_ACTIVE: AtomicBool = AtomicBool::new(false);

/// Mark CR4.PKS as live. Called from `frame/main.rs` after writing
/// CR4. After this returns, `Pks::*` methods drive `IA32_PKRS`
/// directly; before, they delegate to `pcid::*`.
pub fn mark_active() {
    PKS_ACTIVE.store(true, Ordering::Release)
}

/// True when CR4.PKS is enabled on the current CPU. Public so the
/// `DomainPrimitive` impl in `mod.rs` can branch on it.
pub fn is_active() -> bool {
    PKS_ACTIVE.load(Ordering::Acquire)
}

/// Saved PKRS value. `Copy` per `DomainPrimitive::SavedState`.
#[derive(Copy, Clone, PartialEq, Eq, Debug)]
#[repr(transparent)]
pub struct SavedPkrs(pub u64);

/// Per-domain supervisor rights. Both flags false = "access allowed".
#[derive(Copy, Clone, Debug, PartialEq, Eq, Default)]
pub struct DomainRights {
    /// Write-Disable: writes to pages tagged with this domain fault.
    pub no_write: bool,
    /// Access-Disable: reads *and* writes to pages tagged with this
    /// domain fault. If both `no_access` and `no_write` are set, the
    /// stronger (no_access) wins — hardware already behaves this way.
    pub no_access: bool,
}

impl DomainRights {
    pub const ALLOW_ALL: Self = Self {
        no_write: false,
        no_access: false,
    };
    pub const READ_ONLY: Self = Self {
        no_write: true,
        no_access: false,
    };
    pub const DENY_ALL: Self = Self {
        no_write: true,
        no_access: true,
    };

    const fn encode(self) -> u64 {
        (self.no_access as u64) | ((self.no_write as u64) << 1)
    }

    const fn decode(bits: u64) -> Self {
        Self {
            no_write: bits & 0b10 != 0,
            no_access: bits & 0b01 != 0,
        }
    }
}

impl fmt::Display for DomainRights {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match (self.no_access, self.no_write) {
            (true, _) => f.write_str("deny"),
            (false, true) => f.write_str("r-"),
            (false, false) => f.write_str("rw"),
        }
    }
}

/// Snapshot the live PKRS into `SavedPkrs`.
///
/// # Safety
/// CR4.PKS must be set (otherwise RDMSR(IA32_PKRS) raises #GP).
#[inline]
pub unsafe fn save() -> SavedPkrs {
    // SAFETY: caller confirmed CR4.PKS=1.
    SavedPkrs(unsafe { rdmsr(IA32_PKRS) })
}

/// Restore a previously-saved PKRS value.
///
/// # Safety
/// Same CR4.PKS precondition as `save`.
#[inline]
pub unsafe fn restore(s: SavedPkrs) {
    // SAFETY: see save; also writing an arbitrary 32-bit bitmap to
    // the defined field of IA32_PKRS is always well-defined.
    // SAFETY: Valid memory or trusted environment
    unsafe {
        wrmsr(IA32_PKRS, s.0);
    }
}

/// Get rights for a single domain.
///
/// # Safety
/// Same CR4.PKS precondition. `domain` must be in 0..=15.
#[inline]
pub unsafe fn get_rights(domain: u8) -> DomainRights {
    debug_assert!(domain < 16, "domain must be in 0..=15");
    // SAFETY: PKS is enabled.
    let pkrs = unsafe { rdmsr(IA32_PKRS) };
    DomainRights::decode((pkrs >> (2 * domain as u32)) & 0b11)
}

/// Set rights for a single domain without touching the other 15. Reads
/// IA32_PKRS, masks the target domain's 2 bits, or-s in the encoded
/// value, writes back.
///
/// # Safety
/// Same CR4.PKS precondition. `domain` must be in 0..=15. On SMP this
/// must serialise with the scheduler's save/restore around context
/// switches — Stage 2 BSP-only callers are fine.
#[inline]
pub unsafe fn set_rights(domain: u8, rights: DomainRights) {
    debug_assert!(domain < 16, "domain must be in 0..=15");
    let shift = 2 * domain as u32;
    let mask = !(0b11u64 << shift);
    // SAFETY: PKS is enabled.
    let current = unsafe { rdmsr(IA32_PKRS) };
    let next = (current & mask) | (rights.encode() << shift);
    // SAFETY: the operation upholds its documented invariant (see surrounding context).
    unsafe {
        wrmsr(IA32_PKRS, next);
    }
}

/// Protection key of ordinary kernel (FRAME) memory.
pub const FRAME_KEY: u8 = 0;
/// Protection key reclaimed for frame TCB pages (`DomainId::FRAME_TCB`,
/// #4011 S5): the IDT, per-CPU GDT/TSS blocks and the guarded trap
/// stacks are tagged with it (frame/ `tcb` tagging), so a scope that
/// must survive taking a trap has to leave it reachable. While FRAME
/// itself is still open in every domain scope, allowing this key too
/// is staging, not a widening: the pages it names were reachable
/// through key 0 before they were tagged. It becomes load-bearing
/// when FRAME closes, where [`pkrs_for_frame_closed`] leaves it
/// read-only instead.
pub const FRAME_TCB_KEY: u8 = 15;

/// PKRS value allowing exactly the keys in `allow_mask` (bit `k` =
/// key `k`) read-write and denying every other key. Pure, so the
/// encodings below are host-testable without touching the MSR.
#[inline]
pub const fn pkrs_for_keys(allow_mask: u16) -> u64 {
    let mut pkrs: u64 = 0xFFFF_FFFF;
    let mut key = 0u32;
    while key < 16 {
        if allow_mask & (1u16 << key) != 0 {
            pkrs &= !(0b11u64 << (2 * key));
        }
        key += 1;
    }
    pkrs
}

/// PKRS value for trap/IRQ frame code: FRAME plus the TCB key,
/// every driver domain denied. This replaces the all-allow relax
/// trap entry used to install; a handler that must touch a device
/// domain enters [`pkrs_for_irq`] for that domain explicitly.
#[inline]
pub const fn pkrs_for_trap() -> u64 {
    pkrs_for_keys((1u16 << FRAME_KEY) | (1u16 << FRAME_TCB_KEY))
}

/// Neutral FRAME rights: FRAME + TCB only. Syscall entry,
/// kernel_switch and boot install this instead of all-allow, so
/// frame code cannot touch domain-keyed memory without an
/// explicit scope.
#[inline]
pub const fn pkrs_for_neutral_frame() -> u64 {
    pkrs_for_trap()
}

/// PKRS value for one IRQ handler declared in `domain`: FRAME, the
/// TCB key (the handler runs on the TCB-keyed hardirq stack and may
/// read the trap tables) and the handler's own domain; every other
/// domain denied. `domain == FRAME_KEY` is the undeclared-handler
/// scope, identical to [`pkrs_for_trap`].
#[inline]
pub const fn pkrs_for_irq(domain: u8) -> u64 {
    pkrs_for_keys((1u16 << FRAME_KEY) | (1u16 << FRAME_TCB_KEY) | (1u16 << (domain & 0xF)))
}

/// PKRS value for a FRAME-closed domain scope: `domain` read-write,
/// the TCB key read-only, FRAME and every other domain denied.
///
/// Read-only TCB is the shape that lets the CPU deliver a trap into
/// the scope at all: it reads the IDT gate, the GDT descriptor and
/// the TSS stack pointers with the interrupted rights, before the
/// entry stub's first instruction can widen PKRS. The trap *stacks*
/// cannot be read-only — the CPU pushes the frame — so they must be
/// keyed to `domain` itself (per-domain trap stacks, swapped into
/// the TSS on gated scope entry); the guarded IST/rsp0/hardirq
/// stacks are TCB-keyed for the FRAME-open scopes and do not
/// satisfy this. Gated entry performs that swap, and the pilot
/// dispatch (`narf_scheduler::frame_close`) is the live caller
/// that closes FRAME with this value; the verification fixture
/// (`frame_close_verify`) exercises IRQ/NMI/deliberate-fault
/// delivery under it.
#[inline]
pub const fn pkrs_for_frame_closed(domain: u8) -> u64 {
    // Deny all, allow `domain`, then leave only WD (bit 2*15 + 1) for
    // the TCB key: reads allowed, writes fault.
    let mut pkrs = pkrs_for_keys(1u16 << (domain & 0xF));
    pkrs &= !(0b01u64 << (2 * FRAME_TCB_KEY as u32));
    pkrs
}

/// PKRS value trap entry installs over an interrupted `saved`
/// value: FRAME and the TCB key read-write, plus every key the
/// interrupted context could already access (its AD bit clear),
/// also read-write; keys it was denied stay denied.
///
/// This is the asm formula in `trap_entry.S`, stated once here so
/// tests pin the two together. It never widens past
/// interrupted ∪ {FRAME, TCB}: an IRQ or fault landing in a domain
/// scope no longer runs its frame-side prologue all-allow, and one
/// landing in FRAME context (all-allow) is unchanged, because
/// scoping FRAME context itself needs every frame access to domain
/// memory audited into an explicit scope first.
#[inline]
pub const fn pkrs_for_trap_entry(saved: u64) -> u64 {
    // AD bits are the even bits. A denied key contributes AD|WD to
    // the result; an allowed key contributes nothing (read-write,
    // so a read-only TCB key in a closed scope becomes writable
    // for the handler, which is the point of the switch).
    let ad = saved & 0x5555_5555;
    let mut pkrs = ad | (ad << 1);
    pkrs &= !(0b11u64 << (2 * FRAME_KEY as u32));
    pkrs &= !(0b11u64 << (2 * FRAME_TCB_KEY as u32));
    pkrs
}

/// Stack-domain lookup installed by frame: maps a stack pointer to
/// the protection key of the kernel stack containing it, or -1 for
/// an ordinary FRAME stack / unknown stack. `arch` cannot consult
/// `memory::kstack` itself (memory depends on arch), so frame
/// registers the registry lookup once at boot, before any user task
/// can enter a scope from a domain-keyed stack.
static STACK_DOMAIN_HOOK: AtomicUsize = AtomicUsize::new(0);

/// Install the stack-domain lookup (frame boot, once).
pub fn set_stack_domain_hook(f: fn(u64) -> i32) {
    STACK_DOMAIN_HOOK.store(f as usize, Ordering::Release);
}

/// Protection key of the stack this CPU is currently running on, if
/// it is a domain/TCB-keyed kernel stack.
fn current_stack_domain() -> Option<u8> {
    let p = STACK_DOMAIN_HOOK.load(Ordering::Acquire);
    if p == 0 {
        return None;
    }
    let sp: u64;
    // SAFETY: reading RSP has no preconditions.
    unsafe {
        core::arch::asm!("mov {}, rsp", out(reg) sp, options(nomem, nostack, preserves_flags));
    }
    // SAFETY: only set_stack_domain_hook stores a valid fn pointer.
    let f: fn(u64) -> i32 = unsafe { core::mem::transmute(p) };
    u8::try_from(f(sp)).ok().filter(|d| *d < 16)
}

/// PKRS for a domain scope entered from a stack keyed to
/// `stack_domain`: FRAME-side `kernel_domain`, the target
/// `driver_domain`, the TCB key, and the caller's own stack key.
/// The stack key is not optional widening: scope entry is routinely
/// reached from a third domain's stack (a USERSPACE_K syscall stack
/// entering the KEYS scope, a driver task entering a module/BPF
/// scope), and a scope that denies the stack it runs on faults on
/// its first push — the same invariant trap entry's union and
/// syscall entry's stack-domain admission already encode. Pure, so
/// tests pin the encoding.
#[inline]
pub const fn pkrs_for_scope(kernel_domain: u8, driver_domain: u8, stack_domain: Option<u8>) -> u64 {
    let mut mask =
        (1u16 << (kernel_domain & 0xF)) | (1u16 << (driver_domain & 0xF)) | (1u16 << FRAME_TCB_KEY);
    if let Some(domain) = stack_domain {
        mask |= 1u16 << (domain & 0xF);
    }
    pkrs_for_keys(mask)
}

/// `saved` with the key of the stack that the caller runs on admitted, for
/// rights that were captured on another stack (a task polled in a nested round
/// on a system call's stack): without it the next push would fault.
#[inline]
#[must_use]
pub fn admit_current_stack(saved: SavedPkrs) -> SavedPkrs {
    SavedPkrs(pkrs_admitting(saved.0, current_stack_domain()))
}

/// `pkrs` with `stack_domain` readable and writable. Pure, so tests pin the
/// encoding.
#[inline]
pub const fn pkrs_admitting(pkrs: u64, stack_domain: Option<u8>) -> u64 {
    match stack_domain {
        Some(domain) => pkrs & !(0b11u64 << (2 * (domain & 0xF) as u32)),
        None => pkrs,
    }
}

/// Enter a domain scope: save the current PKRS, then write a new
/// PKRS that DENIES access to every domain except the two passed in,
/// the TCB key (see [`FRAME_TCB_KEY`]) and the key of the stack the
/// caller is running on ([`pkrs_for_scope`]). Returns the saved
/// state for restoration by `exit_domain`.
///
/// This is the canonical "I'm about to run driver code / touch driver
/// memory" call: the kernel's FRAME domain (0) stays reachable so
/// the caller can still access its own stack, globals, and the IDT;
/// the target driver's domain is allowed so its heap / buffers work;
/// every other domain faults.
///
/// Order matches `save() + set_rights(...)` but does it in a single
/// MSR write (atomic vs. IRQs arriving mid-sequence).
///
/// # Safety
/// CR4.PKS must be enabled. `kernel_domain` and `driver_domain` must
/// each be in 0..=15.
#[inline]
pub unsafe fn enter_domain(kernel_domain: u8, driver_domain: u8) -> SavedPkrs {
    debug_assert!(kernel_domain < 16 && driver_domain < 16);
    // SAFETY: CR4.PKS is on.
    let saved = unsafe { rdmsr(IA32_PKRS) };
    let new_pkrs = pkrs_for_scope(kernel_domain, driver_domain, current_stack_domain());
    // SAFETY: see save.
    unsafe {
        wrmsr(IA32_PKRS, new_pkrs);
    }
    SavedPkrs(saved)
}

/// PKRS for a crossing that must reach several named keys at once
/// — an ioctl user copy, whose kernel buffer belongs to the device
/// instance's domain while the user pages, fd table and credentials
/// belong to the caller's — plus the executing stack's key, per
/// [`pkrs_for_scope`]. Pure, so tests pin the encoding.
#[inline]
pub const fn pkrs_for_union(allow_mask: u16, stack_domain: Option<u8>) -> u64 {
    let mut mask = allow_mask;
    if let Some(domain) = stack_domain {
        mask |= 1u16 << (domain & 0xF);
    }
    pkrs_for_keys(mask)
}

/// Enter the union scope of [`pkrs_for_union`]: save PKRS, then
/// allow exactly `allow_mask` plus the caller's stack key. The
/// matching [`exit_domain`] restores the saved value. Callers name
/// every key they widen to; this is a crossing primitive, not a
/// relax.
///
/// # Safety
/// CR4.PKS must be enabled. `allow_mask` must name only keys the
/// caller already holds rights to plus the one buffer key the
/// crossing exists for; this primitive must never be used to
/// widen into a domain the caller could not otherwise enter
/// (KEYS/CAPS/BPF in particular).
#[inline]
pub unsafe fn enter_union(allow_mask: u16) -> SavedPkrs {
    // SAFETY: CR4.PKS is on.
    let saved = unsafe { rdmsr(IA32_PKRS) };
    // SAFETY: see save.
    unsafe {
        wrmsr(
            IA32_PKRS,
            pkrs_for_union(allow_mask, current_stack_domain()),
        );
    }
    SavedPkrs(saved)
}

/// Enter the IRQ-handler scope for `domain` ([`pkrs_for_irq`]):
/// save PKRS, then allow FRAME, the TCB key, `domain`, and the key
/// of the stack the caller runs on (the hardirq stack is TCB-keyed,
/// so this is a no-op there; a synchronous scope entry from a
/// domain-keyed task stack keeps its stack, per [`pkrs_for_scope`]).
/// The matching [`exit_domain`] restores the trap-entry rights, so
/// handlers chain without leaking each other's domain.
///
/// # Safety
/// CR4.PKS must be enabled and `domain` in 0..=15.
#[inline]
pub unsafe fn enter_irq_scope(domain: u8) -> SavedPkrs {
    debug_assert!(domain < 16);
    // SAFETY: CR4.PKS is on.
    let saved = unsafe { rdmsr(IA32_PKRS) };
    // SAFETY: see save.
    unsafe {
        wrmsr(
            IA32_PKRS,
            pkrs_for_scope(FRAME_KEY, domain, current_stack_domain()),
        );
    }
    SavedPkrs(saved)
}

/// Exit a domain scope; restore the PKRS value captured by
/// `enter_domain`. Alias for `restore`, named for call-site symmetry.
///
/// # Safety
/// CPL=0 with CR4.PKS enabled (same precondition as `save`/`restore`).
/// `saved` must be the value returned by the matching `enter_domain`.
#[inline]
pub unsafe fn exit_domain(saved: SavedPkrs) {
    // SAFETY: same as restore.
    unsafe {
        restore(saved);
    }
}

/// PKRS value that allows only `domain` and denies every other key,
/// FRAME (0) included. Pure, so the encoding is host-testable
/// without touching the MSR.
#[inline]
pub const fn pkrs_for_only(domain: u8) -> u64 {
    0xFFFF_FFFFu64 & !(0b11u64 << (2 * domain as u32))
}

/// Enter a FRAME-closed domain scope (#4165 slice 4): save PKRS,
/// then install [`pkrs_for_frame_closed`] — `domain` read-write,
/// the TCB key read-only, FRAME key 0 denied, so ordinary kernel
/// memory (stack, globals, shared heap — all key 0) faults inside
/// the scope while the CPU can still read the IDT/GDT/TSS to
/// deliver a trap into it.
///
/// This is the mechanism, not a policy: callers must gate on
/// `narf_lib::boundary::FrameCloseGate` (per-domain slab + stack,
/// TCB tagging, trap-entry switch, fault containment, enumerated
/// ABI crossings, boundary types) through
/// `BuiltinDomainScope::enter_gated`, which verifies the
/// executing stack's key and the live trap-table tagging and
/// swaps domain-keyed trap stacks into the TSS first. Entering
/// this scope directly with a FRAME stack faults on the first
/// push, and a trap taken inside it without that swap faults on
/// the CPU's trap-frame push onto the read-only TCB stacks.
/// The pilot dispatch enters here through that gate, with the
/// built-in fault guard armed so a deliberate FRAME load inside
/// is contained and quarantines the domain.
///
/// # Safety
/// CR4.PKS must be enabled and `domain` in 0..=15. The caller must
/// not touch FRAME-keyed memory (including its own stack) between
/// this call and the matching [`exit_domain`], must run on a
/// stack keyed to `domain`, and must have domain-keyed trap
/// stacks installed in the TSS (or keep interrupts masked, which
/// still does not hold off an NMI or a machine check).
#[inline]
pub unsafe fn enter_domain_only(domain: u8) -> SavedPkrs {
    debug_assert!(domain < 16);
    // SAFETY: CR4.PKS is on (caller contract).
    let saved = unsafe { rdmsr(IA32_PKRS) };
    // SAFETY: see save.
    unsafe {
        wrmsr(IA32_PKRS, pkrs_for_frame_closed(domain));
    }
    SavedPkrs(saved)
}

#[cfg(feature = "kernel-test")]
mod tests {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    fn rights(pkrs: u64, key: u8) -> DomainRights {
        DomainRights::decode((pkrs >> (2 * key as u32)) & 0b11)
    }

    /// The scoped rights encodings (#4011 S5): trap = FRAME+TCB,
    /// IRQ = FRAME+TCB+declared domain, closed = domain RW + TCB
    /// read-only + FRAME denied, and trap entry never widens past
    /// interrupted ∪ {FRAME, TCB}. Pure encodings, so this pins
    /// the asm formula in trap_entry.S without PKS hardware.
    fn smoke_pks_scoped_rights_encodings() -> TestResult {
        // Trap scope.
        let trap = pkrs_for_trap();
        if rights(trap, FRAME_KEY) != DomainRights::ALLOW_ALL
            || rights(trap, FRAME_TCB_KEY) != DomainRights::ALLOW_ALL
            || rights(trap, 9) != DomainRights::DENY_ALL
            || rights(trap, 14) != DomainRights::DENY_ALL
        {
            return TestResult::Fail("trap scope is not FRAME+TCB only");
        }
        // IRQ scope for a declared domain; FRAME declaration is trap.
        let irq = pkrs_for_irq(9);
        if rights(irq, 9) != DomainRights::ALLOW_ALL
            || rights(irq, 10) != DomainRights::DENY_ALL
            || pkrs_for_irq(FRAME_KEY) != trap
        {
            return TestResult::Fail("irq scope is not FRAME+TCB+domain");
        }
        // Closed scope: domain RW, TCB read-only, FRAME denied.
        let closed = pkrs_for_frame_closed(9);
        if rights(closed, 9) != DomainRights::ALLOW_ALL
            || rights(closed, FRAME_TCB_KEY) != DomainRights::READ_ONLY
            || rights(closed, FRAME_KEY) != DomainRights::DENY_ALL
            || rights(closed, 10) != DomainRights::DENY_ALL
        {
            return TestResult::Fail("closed scope is not domain RW + TCB RO");
        }
        // The bits as the CPU has them: AD is the lower one of a key, WD
        // the upper one. Read-only is WD alone.
        if closed >> (2 * FRAME_TCB_KEY as u32) != 0b10
            || DomainRights::READ_ONLY.encode() != 0b10
            || DomainRights::DENY_ALL.encode() != 0b11
        {
            return TestResult::Fail("read-only is not write-disable alone");
        }
        // Trap entry over all-allow FRAME context is unchanged.
        if pkrs_for_trap_entry(pkrs_for_neutral_frame()) != pkrs_for_neutral_frame() {
            return TestResult::Fail("trap entry over all-allow changed rights");
        }
        // Trap entry over a domain scope keeps exactly that domain.
        let scope = pkrs_for_keys((1u16 << FRAME_KEY) | (1u16 << 9) | (1u16 << FRAME_TCB_KEY));
        if pkrs_for_trap_entry(scope) != scope {
            return TestResult::Fail("trap entry over domain scope widened it");
        }
        // Trap entry over a closed scope widens FRAME+TCB to RW,
        // keeps the domain, and still denies every other domain.
        let entered = pkrs_for_trap_entry(closed);
        if entered != pkrs_for_irq(9) {
            return TestResult::Fail("trap entry over closed scope is not FRAME+TCB+domain");
        }
        // A read-only interrupted key becomes read-write for the
        // handler; a denied key stays denied.
        let mut ro = pkrs_for_trap();
        ro |= 0b10 << (2 * 9); // key 9 read-only, rest as trap
        ro &= !(0b01 << (2 * 9));
        if rights(pkrs_for_trap_entry(ro), 9) != DomainRights::ALLOW_ALL
            || rights(pkrs_for_trap_entry(ro), 10) != DomainRights::DENY_ALL
        {
            return TestResult::Fail("trap entry RO/deny handling is wrong");
        }
        // Scope entry from a third domain's stack (USERSPACE_K = 8
        // entering KEYS = 6) keeps the stack key and nothing else
        // beyond FRAME + target + TCB; without a stack domain it is
        // exactly the old FRAME+target+TCB encoding.
        let scoped = pkrs_for_scope(FRAME_KEY, 6, Some(8));
        if rights(scoped, FRAME_KEY) != DomainRights::ALLOW_ALL
            || rights(scoped, 6) != DomainRights::ALLOW_ALL
            || rights(scoped, 8) != DomainRights::ALLOW_ALL
            || rights(scoped, FRAME_TCB_KEY) != DomainRights::ALLOW_ALL
            || rights(scoped, 9) != DomainRights::DENY_ALL
            || pkrs_for_scope(FRAME_KEY, 6, None) != pkrs_for_irq(6)
            || pkrs_for_scope(FRAME_KEY, 6, Some(6)) != pkrs_for_irq(6)
        {
            return TestResult::Fail("scope entry does not union exactly the stack key");
        }
        // An ioctl copy crossing (FRAME + caller USERSPACE_K +
        // instance DRIVER_2 + TCB, from a USERSPACE_K stack) allows
        // exactly those keys and denies the neighbouring driver.
        let union = pkrs_for_union(
            (1u16 << FRAME_KEY) | (1u16 << 8) | (1u16 << 11) | (1u16 << FRAME_TCB_KEY),
            Some(8),
        );
        if rights(union, FRAME_KEY) != DomainRights::ALLOW_ALL
            || rights(union, 8) != DomainRights::ALLOW_ALL
            || rights(union, 11) != DomainRights::ALLOW_ALL
            || rights(union, FRAME_TCB_KEY) != DomainRights::ALLOW_ALL
            || rights(union, 10) != DomainRights::DENY_ALL
            || rights(union, 12) != DomainRights::DENY_ALL
        {
            return TestResult::Fail("union scope does not allow exactly its named keys");
        }
        TestResult::Pass
    }
    kernel_test_in!("arch/pks", smoke_pks_scoped_rights_encodings);
}
