// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Framekernel domain fault containment (#4011 whole-issue).
//!
//! Enforcement was cross-domain only: a fault inside a driver
//! domain panicked the kernel. The containment rule this module
//! encodes: a fault attributable to a driver domain terminates
//! that domain (and its devices quiesce for restart), a fault
//! in the frame itself is a kernel bug and panics, and a fault
//! in a callback running on behalf of a domain is charged to
//! that domain, not the caller. Safety argument: containment
//! never resumes the faulting context; the domain is torn down
//! before any of its state is trusted again, so a contained
//! fault cannot become a confused-deputy path back into the
//! frame. Wiring the trap path to this decision remains the
//! remainder.

/// Which domain was executing when the fault hit.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FaultDomain {
    /// The frame/TCB itself.
    Frame,
    /// A driver protection domain.
    Driver(u16),
    /// A builtin running unscoped (no domain).
    Builtin,
}

/// What the trap path should do.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FaultAction {
    /// Panic: the TCB itself faulted.
    Panic,
    /// Terminate this domain; quiesce its devices; the rest of
    /// the system continues.
    TerminateDomain(u16),
    /// Panic, but record that an unscoped builtin faulted: the
    /// isolation gap, named rather than hidden.
    PanicUnscopedBuiltin,
}

/// Decide containment for a fault.
pub fn fault_action(domain: FaultDomain) -> FaultAction {
    match domain {
        FaultDomain::Frame => FaultAction::Panic,
        FaultDomain::Driver(id) => FaultAction::TerminateDomain(id),
        FaultDomain::Builtin => FaultAction::PanicUnscopedBuiltin,
    }
}

/// Restart policy after a domain termination.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RestartPolicy {
    /// Terminations so far for this domain.
    pub terminations: u32,
    /// Maximum restarts before the device stays down.
    pub max_restarts: u32,
}

impl RestartPolicy {
    /// May the domain restart after this termination?
    pub fn may_restart(&self) -> bool {
        self.terminations <= self.max_restarts
    }

    /// Record a termination.
    pub fn record_termination(&mut self) {
        self.terminations = self.terminations.saturating_add(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn containment_decisions() {
        assert_eq!(fault_action(FaultDomain::Frame), FaultAction::Panic);
        assert_eq!(
            fault_action(FaultDomain::Driver(9)),
            FaultAction::TerminateDomain(9)
        );
        assert_eq!(
            fault_action(FaultDomain::Builtin),
            FaultAction::PanicUnscopedBuiltin
        );
    }

    #[test]
    fn restart_budget() {
        let mut p = RestartPolicy {
            terminations: 0,
            max_restarts: 2,
        };
        assert!(p.may_restart());
        p.record_termination();
        p.record_termination();
        assert!(p.may_restart());
        p.record_termination();
        assert!(!p.may_restart(), "restart budget exhausted");
    }
}

// ── kernel smoke ─────────────────────────────────────────────────
#[cfg(any(test, feature = "kernel-test"))]
mod kernel_smoke {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    fn smoke_fault_containment() -> TestResult {
        if fault_action(FaultDomain::Driver(3)) != FaultAction::TerminateDomain(3) {
            return TestResult::Fail("fault containment wrong");
        }
        TestResult::Pass
    }
    kernel_test_in!("modules/domain", smoke_fault_containment);
}
