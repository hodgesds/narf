// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! BPF hardware-domain confinement.
//!
//! Runs a program's execution inside the BPF PKS domain
//! ([`DomainId::BPF`]) via the framekernel's `enter_domain` primitive.
//! FRAME (domain 0) stays reachable, so the interpreter's own stack, the
//! kfunc shims, the maps on the kernel heap, and — critically — the `#PF`
//! handler all keep working; every *other* subsystem's domain (the
//! capability table, the scheduler, the driver domains) is denied. A
//! verifier or JIT escape that stores outside the program's own memory
//! into one of those domains takes a protection-key `#PF` instead of
//! corrupting it. That is hardware defense-in-depth *under* the verifier:
//! today a verified-but-wrong program is an arbitrary-Ring-0 primitive;
//! confined, its blast radius is the domains `enter_domain` leaves open.
//!
//! The program's own memory is keyed to this domain: the per-CPU
//! stack, the arena window, the JIT text window, map storage (the
//! map-store window) and sleepable heap stacks all carry
//! `DomainId::BPF` on PKS, direct-map aliases included (arena
//! granules and map storage carry an MTE tag on aarch64), so a
//! foreign domain scope cannot reach them through any kernel VA
//! and neutral FRAME state cannot either — FRAME-side consumers
//! copy through scoped accessors, the Frame-mediated map-sharing
//! decision in `bpf/specification/domain-confinement.md` §5. PK
//! bits are written into leaves unconditionally, inert until
//! `CR4.PKS` is set, so nothing needs re-keying when PKS goes
//! live. A non-probe fault in native code is contained by the
//! extable (exact prologue entries, whole-body abort range
//! covering the epilogues) and stops the program as
//! `Trap::DomainFault`; an enforcement fault in the interpreter
//! or a kfunc shim is contained by [`run_guarded`]'s trampoline
//! and stops the program the same way.
//!
//! FRAME stays read-*write*, not read-only: a read-only FRAME would fault
//! the interpreter's own stack writes and the `#PF` handler's, cascading
//! to a triple fault. Protection of a subsystem's state therefore comes
//! from that subsystem tagging its pages into its own domain (so they are
//! not FRAME); the fence denies those domains to BPF. The strength grows
//! as that tagging lands — the mechanism here is complete regardless.
//!
//! Backed by whichever hardware domain primitive the platform provides.
//! On x86_64 that is **PKS** (Intel SPR+, per-page protection keys) or, when
//! PKS is absent, **PCID** (AMD / pre-SPR Intel), which swaps `CR3` to the BPF
//! domain's PML4 on entry — a byte-clone of the bootstrap tables, so every BPF
//! kernel-VA region (per-CPU stack, arena, JIT text) stays mapped, while the
//! domain's private VA range is its own. On aarch64 that is **MTE**
//! (`SCTLR_EL1`/`GCR_EL1` save/restore around the run; tag-fault
//! enforcement reaches only memory the allocator actually tagged,
//! and FRAME is untagged). Each is entered through the
//! same unified `enter_domain` seam. Where no primitive is live the guard is
//! inert and execution is unconfined exactly as before. As with PKS, the
//! *mechanism* is complete on every backend; the isolation *strength* grows as
//! subsystems move their state into private domains.

use core::future::Future;

/// An active confinement scope. While it lives, supervisor data accesses
/// are gated to the FRAME and BPF domains; [`Drop`] restores the prior
/// protection-key rights.
#[derive(Debug)]
#[must_use = "confinement ends the moment the guard is dropped"]
pub struct Confined {
    /// Domain this CPU was in before the guard, restored on drop. Scopes nest
    /// -- a BPF program can run from inside a module's `init()` -- so this
    /// restores rather than resetting to FRAME. With it go the
    /// shared-allocation windows that were open around the program.
    prev_domain: narf_arch::AllocRouting,
    /// The saved domain state to restore on exit, or `None` when no backend is
    /// live (then this guard is inert). On x86_64 the unified `Pks` enforcer's
    /// `SavedState` opaquely carries either a PKRS value (PKS) or a `CR3` value
    /// (PCID); on aarch64 it is the saved `SCTLR_EL1`/`GCR_EL1`.
    #[cfg(target_arch = "x86_64")]
    saved: Option<narf_arch::x86_64::pks::SavedPkrs>,
    #[cfg(target_arch = "aarch64")]
    saved: Option<narf_arch::aarch64::mte::SavedMteState>,
    /// A saved hardware rights register belongs to the CPU that captured it.
    /// Prevent a guard from crossing an executor migration by construction.
    _not_send: core::marker::PhantomData<*mut ()>,
    /// What a helper or kfunc keeps is the kernel's: a socket's queue, a
    /// map's reference, a timer. The BPF domain has nothing of its own on
    /// the kernel heap (map values, arenas, text and stacks have windows of
    /// their own), so heap memory allocated while a program runs is shared.
    /// Taken before the domain is left.
    shared: Option<narf_lib::shared_alloc::SharedAllocScope>,
    /// The program does not see where the one that it interrupted was called.
    /// Before the next field, which keeps the guard on its CPU.
    _run: crate::perf::Run,
    /// Prevent an arbitrary stackful tick from migrating the continuation
    /// between capture and restore. Sleepable execution drops this at each
    /// poll boundary, so it remains fully schedulable while parked.
    _preempt: narf_scheduler::PreemptGuard,
    /// Releases a BPF-transferred lock guard if this run/poll terminates
    /// abnormally before the program reaches its typed release kfunc.
    guard_cleanup: Option<crate::types::GuardCleanupScope>,
}

/// Enter the BPF domain for the lifetime of the returned guard.
///
/// Cheap: one `RDMSR` + one `WRMSR` under PKS (no TLB effect), a single
/// `CR3` swap with the no-flush bit under PCID, a pair of system-register
/// reads under MTE, and a plain construction when no backend is live.
#[inline]
pub fn enter() -> Confined {
    // Record the scope before narrowing: the reported domain is BPF for the
    // whole guard ([`is_open`]). `current_domain()`, which says whose memory an
    // allocation is, is FRAME all the same, for the window opened below.
    let prev_domain = narf_scheduler::enter_domain_scope(narf_lib::id::DomainId::BPF.raw());
    let preempt = narf_scheduler::preempt_disable();
    let run = crate::perf::Run::begin();
    let guard_cleanup = Some(crate::types::GuardCleanupScope::enter());
    let shared = Some(narf_lib::shared_alloc::SharedAllocScope::enter());
    #[cfg(target_arch = "x86_64")]
    {
        use narf_arch::x86_64::{pcid, pks, Pks};
        use narf_arch::DomainPrimitive;
        use narf_lib::id::DomainId;
        // PKS (SPR+) or PCID (AMD / pre-SPR) — `Pks::enter_domain` dispatches
        // between them. Only pay for it when one is actually live, so an
        // unconfined platform constructs an inert guard and nothing more.
        if pks::is_active() || pcid::is_active() {
            // SAFETY: BPF runs at CPL0. `Pks::enter_domain` keeps FRAME
            // reachable under PKS (so the interpreter stack, kfunc shims, and
            // `#PF` handler still work) or swaps `CR3` to the BPF domain's PML4
            // under PCID (a bootstrap byte-clone, so every BPF kernel-VA region
            // stays mapped). Balanced by `Pks::exit_domain` in `Drop`.
            let saved = unsafe { Pks::enter_domain(DomainId::FRAME.raw(), DomainId::BPF.raw()) };
            return Confined {
                prev_domain,
                saved: Some(saved),
                _not_send: core::marker::PhantomData,
                shared,
                _run: run,
                _preempt: preempt,
                guard_cleanup,
            };
        }
        Confined {
            prev_domain,
            saved: None,
            _not_send: core::marker::PhantomData,
            shared,
            _run: run,
            _preempt: preempt,
            guard_cleanup,
        }
    }
    #[cfg(target_arch = "aarch64")]
    {
        use narf_arch::aarch64::{mte, Mte};
        use narf_arch::DomainPrimitive;
        use narf_lib::id::DomainId;
        if mte::supported() {
            // SAFETY: BPF runs at EL1 and MTE is present. `Mte::enter_domain` is
            // a structural `SCTLR_EL1`/`GCR_EL1` save today (real tag-fault
            // enforcement pairs with the MTE-tag-aware allocator, a Stage-3
            // task); balanced by `Mte::exit_domain` in `Drop`.
            let saved = unsafe { Mte::enter_domain(DomainId::FRAME.raw(), DomainId::BPF.raw()) };
            return Confined {
                prev_domain,
                saved: Some(saved),
                _not_send: core::marker::PhantomData,
                shared,
                _run: run,
                _preempt: preempt,
                guard_cleanup,
            };
        }
        Confined {
            prev_domain,
            saved: None,
            _not_send: core::marker::PhantomData,
            shared,
            _run: run,
            _preempt: preempt,
            guard_cleanup,
        }
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    {
        // No domain primitive on this target; execution is unconfined.
        Confined {
            _not_send: core::marker::PhantomData,
            shared,
            _run: run,
            _preempt: preempt,
            guard_cleanup,
        }
    }
}

/// Whether the caller runs inside the BPF domain on this CPU.
#[must_use]
pub fn is_open() -> bool {
    narf_arch::current_routing().domain() == narf_lib::id::DomainId::BPF.raw()
}

/// Poll a sleepable BPF computation inside the BPF domain.
///
/// Confinement is entered and exited around each individual poll. A hardware
/// rights snapshot is CPU-local, so retaining [`Confined`] across `.await`
/// would restore one CPU's prior state after the future migrated to another.
/// This wrapper instead leaves every suspension point in neutral scheduler
/// state and re-enters on whichever CPU performs the next poll.
pub async fn run_sleepable<F: Future>(future: F) -> Option<F::Output> {
    let mut future = core::pin::pin!(future);
    let windows = narf_scheduler::domain_scope::CarriedWindows::new();
    core::future::poll_fn(|cx| {
        let _confined = enter();
        let _windows = windows.resume();
        match run_guarded(|| future.as_mut().poll(cx)) {
            Ok(core::task::Poll::Ready(out)) => core::task::Poll::Ready(Some(out)),
            Ok(core::task::Poll::Pending) => core::task::Poll::Pending,
            // Contained enforcement fault: the future's frames were
            // abandoned mid-poll and must never be polled again.
            Err(()) => core::task::Poll::Ready(None),
        }
    })
    .await
}

/// Run one synchronous BPF execution slice — interpreter drive,
/// native invoke, or one sleepable poll — under the domain-fault
/// trampoline, inside an already-open [`Confined`] scope (the
/// guard stays outside so its `Drop` — PKRS/CR3 restore, preempt
/// release, guard cleanup — still runs on the fault path).
///
/// Only enforcement faults are contained: `PF_PK`, a PCID
/// private/confined-slot refusal (including an unpopulated
/// arena/map-store page), or an MTE tag-check fault. The extable
/// is consulted before the trampoline hook, so JIT body faults
/// keep their own recovery; what reaches here is an interp/kfunc
/// fault, which stops the program as `Trap::DomainFault` at the
/// caller. Abandonment contract, as for modules: frames between
/// here and the fault are abandoned without unwinding, so inner
/// locks/captures may leak — strictly better than the panic this
/// replaces, and the program is not resumed. The armed range is
/// the whole address space because the faulting RIP is kernel
/// text (interp/kfunc shim), module text, or JIT text depending
/// on the slice; the gate is owner task + open BPF domain +
/// enforcement classification, not the RIP.
pub fn run_guarded<T>(f: impl FnOnce() -> T) -> Result<T, ()> {
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    {
        let owner = narf_scheduler::current_task_id().raw();
        #[cfg(target_arch = "x86_64")]
        {
            narf_arch::x86_64::domain_fault::run_guarded(
                owner,
                narf_lib::id::DomainId::BPF.raw(),
                1,
                u64::MAX,
                f,
            )
            .map_err(|_| ())
        }
        #[cfg(target_arch = "aarch64")]
        {
            narf_arch::aarch64::domain_fault::run_guarded(
                owner,
                narf_lib::id::DomainId::BPF.raw(),
                1,
                u64::MAX,
                f,
            )
            .map_err(|_| ())
        }
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    {
        Ok(f())
    }
}

impl Drop for Confined {
    #[inline]
    fn drop(&mut self) {
        // Run typed guard cleanup while the BPF domain and preemption guard are
        // still active. Normal release disarmed the slot; an abnormal program
        // termination leaves it armed and releases here.
        drop(self.guard_cleanup.take());
        drop(self.shared.take());
        narf_scheduler::exit_domain_scope(self.prev_domain);
        #[cfg(target_arch = "x86_64")]
        if let Some(saved) = self.saved {
            use narf_arch::DomainPrimitive;
            // SAFETY: `saved` is the value the matching `enter_domain` returned;
            // still CPL0 on the same backend that produced it.
            unsafe {
                narf_arch::x86_64::Pks::exit_domain(saved);
            }
        }
        #[cfg(target_arch = "aarch64")]
        if let Some(saved) = self.saved {
            use narf_arch::DomainPrimitive;
            // SAFETY: `saved` is the value the matching `enter_domain` returned;
            // still EL1 with MTE present.
            unsafe {
                narf_arch::aarch64::Mte::exit_domain(saved);
            }
        }
    }
}
