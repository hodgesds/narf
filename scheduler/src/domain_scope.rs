// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Synchronous domain scope for built-in code (#4011 S4).
//!
//! Module code enters its domain through `modules::domain::enter` and
//! BPF through `bpf::domain::enter`; built-in subsystems that wanted
//! the same narrowing each hand-rolled it (`block::encrypted`'s
//! `KeysScope` was the third copy of the same logical-scope +
//! hardware-rights + preemption-pin dance, with the aarch64 TCO
//! subtlety re-derived each time). This is that dance, once, for
//! built-in dispatch sites: workqueue work that declares a domain,
//! and synchronous subsystem sections like the KEYS crypto scope.
//!
//! What entering a built-in domain buys today, stated plainly: the
//! code runs with FRAME plus its own domain reachable and the other
//! fourteen denied (PKS), or on its domain's PCID clone with foreign
//! private slots and the BPF windows unmapped. FRAME stays open —
//! built-in text, stacks and the ordinary heap are FRAME — so this
//! is cross-domain isolation for built-in work, not frame
//! confinement (#4011 S5). A subsystem may only declare a domain
//! once its dispatch path is audited to not touch another domain's
//! tagged heap, private slot or confined window; the census in
//! `docs/BUILTIN_DOMAIN_SCOPING.md` records that audit per subsystem.
//!
//! The guard pins preemption for its whole lifetime: the hardware
//! rights state is per-CPU, so the scope must not migrate or suspend.
//! Async work therefore enters per poll (see `workqueue::Tracked`),
//! never across an await.

use narf_lib::boundary::{FrameCloseDecision, FrameCloseGate};
use narf_lib::id::DomainId;

/// An open built-in domain scope. Restores the previous logical
/// domain and hardware rights on drop, in that order reversed.
#[derive(Debug)]
#[must_use = "the domain scope ends when the guard is dropped"]
pub struct BuiltinDomainScope {
    /// Logical domain displaced on entry; `None` when already in the
    /// target domain (nested entry is a no-op, not an assertion —
    /// dispatch layers nest legitimately, e.g. a module LED shim
    /// entered from LED work already in its domain).
    previous: Option<u8>,
    saved: Option<<narf_arch::Domain as narf_arch::DomainPrimitive>::SavedState>,
    #[cfg(target_arch = "aarch64")]
    tco: Option<bool>,
    _preempt: crate::PreemptGuard,
    _not_send: core::marker::PhantomData<*mut ()>,
}

impl BuiltinDomainScope {
    /// Enter `domain`. FRAME is a no-op scope: frame code is already
    /// unscoped, and narrowing to FRAME+FRAME would deny the caller
    /// domains it legitimately held.
    pub fn enter(domain: DomainId) -> Self {
        use narf_arch::DomainPrimitive;

        let preempt = crate::preempt_disable();
        if domain == DomainId::FRAME || narf_arch::current_domain_byte() == domain.raw() {
            return Self {
                previous: None,
                saved: None,
                #[cfg(target_arch = "aarch64")]
                tco: None,
                _preempt: preempt,
                _not_send: core::marker::PhantomData,
            };
        }
        let previous = crate::enter_domain_scope(domain.raw());
        #[cfg(target_arch = "x86_64")]
        let active = narf_arch::x86_64::pks::is_active() || narf_arch::x86_64::pcid::is_active();
        #[cfg(target_arch = "aarch64")]
        let active = narf_arch::aarch64::mte::supported();
        #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
        let active = false;
        #[cfg(target_arch = "aarch64")]
        let tco = active.then(|| {
            // SAFETY: MTE is present, and preemption is pinned for
            // this scope. Exception entry sets TCO, which would mask
            // tag faults for the whole scope; clear it as module
            // entry does, and restore the observed value on drop.
            let observed = unsafe { narf_arch::aarch64::mte::tco() };
            // SAFETY: as above.
            unsafe { narf_arch::aarch64::mte::set_tco(false) };
            observed
        });
        let saved = if active {
            // SAFETY: a hardware backend is active, both domains are
            // valid, and preemption remains disabled until the
            // matching restoration in `Drop`. FRAME stays reachable
            // for built-in text, the kernel stack and the ordinary
            // heap; the other fourteen domains are denied.
            Some(unsafe { narf_arch::Domain::enter_domain(DomainId::FRAME.raw(), domain.raw()) })
        } else {
            None
        };
        Self {
            previous: Some(previous),
            saved,
            #[cfg(target_arch = "aarch64")]
            tco,
            _preempt: preempt,
            _not_send: core::marker::PhantomData,
        }
    }
    /// Enter `domain` under the FRAME-close gate (#4165 slice 4).
    ///
    /// `Disabled`/`Refused` enter the ordinary FRAME+domain scope
    /// and return the decision so the caller logs it — refusal is
    /// the expected verdict today (no prerequisite is met for
    /// built-in drivers; see `docs/BOUNDARY_DISCIPLINE.md`).
    /// `Close` attempts `enter_domain_only`; a backend that cannot
    /// express closure downgrades to the ordinary scope with
    /// [`FrameCloseDecision::BackendCannotClose`], never a silent
    /// FRAME-open scope claiming closure.
    ///
    /// # Safety
    /// When the gate returns `Close`, the caller asserts the
    /// prerequisite record is verified truth for this domain —
    /// in particular that code inside the scope does not touch
    /// FRAME-keyed memory (stack, globals, shared heap) except
    /// through enumerated crossings. A false record faults inside
    /// the scope; that is the enforcement working, and without
    /// built-in fault containment it panics, or triple faults while
    /// the trap tables and stacks are FRAME memory. Do not construct
    /// a `Close` gate from a flag alone.
    pub unsafe fn enter_gated(
        domain: DomainId,
        gate: FrameCloseGate,
    ) -> (Self, FrameCloseDecision) {
        use narf_arch::DomainPrimitive;
        let decision = gate.decide(domain);
        if decision != FrameCloseDecision::Close {
            return (Self::enter(domain), decision);
        }
        // Close: same pinning/logical-scope dance as `enter`, but
        // hardware rights allow only `domain`.
        let preempt = crate::preempt_disable();
        if narf_arch::current_domain_byte() == domain.raw() {
            // Already inside this domain: its rights were set by
            // the outer scope; do not narrow further here.
            return (
                Self {
                    previous: None,
                    saved: None,
                    #[cfg(target_arch = "aarch64")]
                    tco: None,
                    _preempt: preempt,
                    _not_send: core::marker::PhantomData,
                },
                FrameCloseDecision::BackendCannotClose,
            );
        }
        let previous = crate::enter_domain_scope(domain.raw());
        #[cfg(target_arch = "aarch64")]
        let tco = None;
        // SAFETY: caller asserted the gate record (see above);
        // preemption pinned until Drop restores rights.
        let saved = unsafe { narf_arch::Domain::enter_domain_only(domain.raw()) };
        match saved {
            Some(saved) => (
                Self {
                    previous: Some(previous),
                    saved: Some(saved),
                    #[cfg(target_arch = "aarch64")]
                    tco,
                    _preempt: preempt,
                    _not_send: core::marker::PhantomData,
                },
                FrameCloseDecision::Close,
            ),
            None => {
                crate::exit_domain_scope(previous);
                drop(preempt);
                (Self::enter(domain), FrameCloseDecision::BackendCannotClose)
            }
        }
    }
}

impl Drop for BuiltinDomainScope {
    fn drop(&mut self) {
        use narf_arch::DomainPrimitive;

        if let Some(saved) = self.saved {
            // SAFETY: matching entry above, still pinned to the same
            // CPU; restore caller rights before returning to its
            // logical domain.
            unsafe { narf_arch::Domain::exit_domain(saved) };
        }
        #[cfg(target_arch = "aarch64")]
        if let Some(tco) = self.tco {
            // SAFETY: restore this CPU's original PSTATE.TCO,
            // captured on entry.
            unsafe { narf_arch::aarch64::mte::set_tco(tco) };
        }
        if let Some(previous) = self.previous {
            crate::exit_domain_scope(previous);
        }
    }
}

#[cfg(feature = "kernel-test")]
mod tests {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    /// Entry reports the domain, nesting in the same domain is a
    /// no-op, a nested different domain restores the outer, and drop
    /// restores FRAME. Arch-neutral: the logical scope is recorded
    /// whether or not a hardware backend is live.
    fn smoke_builtin_domain_scope_nests_and_restores() -> TestResult {
        if narf_arch::current_domain_byte() != DomainId::FRAME.raw() {
            return TestResult::Fail("not in FRAME before any scope");
        }
        {
            let _outer = BuiltinDomainScope::enter(DomainId::DRIVER_3);
            if narf_arch::current_domain_byte() != DomainId::DRIVER_3.raw() {
                return TestResult::Fail("scope did not report its domain");
            }
            {
                let _same = BuiltinDomainScope::enter(DomainId::DRIVER_3);
                if narf_arch::current_domain_byte() != DomainId::DRIVER_3.raw() {
                    return TestResult::Fail("same-domain nesting changed the domain");
                }
            }
            if narf_arch::current_domain_byte() != DomainId::DRIVER_3.raw() {
                return TestResult::Fail("same-domain nesting restored past the outer scope");
            }
            {
                let _inner = BuiltinDomainScope::enter(DomainId::KEYS);
                if narf_arch::current_domain_byte() != DomainId::KEYS.raw() {
                    return TestResult::Fail("nested scope did not report its domain");
                }
            }
            if narf_arch::current_domain_byte() != DomainId::DRIVER_3.raw() {
                return TestResult::Fail("nested scope did not restore the outer domain");
            }
        }
        if narf_arch::current_domain_byte() != DomainId::FRAME.raw() {
            return TestResult::Fail("scope did not restore FRAME on drop");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "scheduler/domain",
        smoke_builtin_domain_scope_nests_and_restores
    );

    /// System calls run in USERSPACE_K and allocate from the shared heap,
    /// past what the quota of one domain's slab would allow all programs
    /// together; a driver domain keeps its own pages.
    fn smoke_syscall_allocations_have_no_domain_quota() -> TestResult {
        use alloc::vec::Vec;
        use narf_memory::slab::{self, domain};

        const SIZE: usize = 4096;
        const COUNT: usize = domain::DEFAULT_LIMIT_BYTES / SIZE + 1;
        let Ok(layout) = core::alloc::Layout::from_size_align(SIZE, 8) else {
            return TestResult::Fail("bad layout");
        };
        let mut blocks = Vec::with_capacity(COUNT + 1);
        domain::mark_domains_ready();
        let enabled = domain::enabled();
        domain::set_enabled(true);
        let mut refused = false;
        {
            let _syscall = BuiltinDomainScope::enter(DomainId::USERSPACE_K);
            for _ in 0..COUNT {
                match slab::alloc(layout) {
                    Ok(block) => blocks.push(block),
                    Err(_) => {
                        refused = true;
                        break;
                    }
                }
            }
        }
        let owned = |block| domain::owner(block).map(|(domain, _)| domain);
        let shared = blocks
            .iter()
            .all(|&block| owned(block) != Some(DomainId::USERSPACE_K));
        let driver = {
            let _driver = BuiltinDomainScope::enter(DomainId::DRIVER_4);
            slab::alloc(layout)
        };
        let segregated = driver.is_ok_and(|block| {
            let own = owned(block) == Some(DomainId::DRIVER_4);
            blocks.push(block);
            own
        });
        domain::set_enabled(enabled);
        for block in blocks {
            // SAFETY: from `slab::alloc` with this layout, freed once.
            unsafe { slab::dealloc(block, layout) };
        }
        if refused {
            return TestResult::Fail("a system call's allocation met a domain quota");
        }
        if !shared {
            return TestResult::Fail("a system call's allocation came from a domain's slab");
        }
        if !segregated {
            return TestResult::Fail("a driver's allocation did not come from its own slab");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "scheduler/domain",
        smoke_syscall_allocations_have_no_domain_quota
    );
}
