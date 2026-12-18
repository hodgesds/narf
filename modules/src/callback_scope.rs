// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Domain callback scoping validator (#4011 whole-issue).
//!
//! Callbacks registered by a driver domain run later on other
//! contexts; if they run unscoped, the domain's code executes
//! with frame reachability — the confused-deputy hole in the
//! enforcement story. This module is the scoping discipline as
//! a checked stack: entering a domain pushes a scope, callbacks
//! must run inside their owner's scope, nesting the same domain
//! is an assertion (enter/exit pairing), and exiting out of
//! order refuses. Safety argument: the validator only ever
//! narrows execution to the owning domain; it grants nothing.

use alloc::vec::Vec;

/// Why a scope operation was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ScopeError {
    /// Entering a domain already on the scope stack.
    NestedSameDomain,
    /// Exiting a domain that is not innermost.
    ExitOutOfOrder,
    /// Callback running outside its owner's scope.
    CallbackUnscoped,
    /// Scope stack depth exceeded.
    TooDeep,
}

/// Maximum domain nesting depth.
pub const MAX_DEPTH: usize = 8;

/// The domain scope stack for one execution context.
#[derive(Clone, Debug, Default)]
pub struct ScopeStack {
    stack: Vec<u16>,
}

impl ScopeStack {
    /// Empty stack: frame context.
    pub fn new() -> Self {
        Self::default()
    }

    /// Current innermost domain, if any.
    pub fn current(&self) -> Option<u16> {
        self.stack.last().copied()
    }

    /// Enter a domain scope.
    pub fn enter(&mut self, domain: u16) -> Result<(), ScopeError> {
        if self.stack.contains(&domain) {
            return Err(ScopeError::NestedSameDomain);
        }
        if self.stack.len() >= MAX_DEPTH {
            return Err(ScopeError::TooDeep);
        }
        self.stack.push(domain);
        Ok(())
    }

    /// Exit the innermost scope, which must be `domain`.
    pub fn exit(&mut self, domain: u16) -> Result<(), ScopeError> {
        match self.stack.last() {
            Some(top) if *top == domain => {
                self.stack.pop();
                Ok(())
            }
            _ => Err(ScopeError::ExitOutOfOrder),
        }
    }

    /// May a callback owned by `owner` run right now? Only
    /// inside the owner's scope (innermost), never unscoped.
    pub fn callback_may_run(&self, owner: u16) -> Result<(), ScopeError> {
        if self.current() == Some(owner) {
            Ok(())
        } else {
            Err(ScopeError::CallbackUnscoped)
        }
    }

    /// Depth of nesting.
    pub fn depth(&self) -> usize {
        self.stack.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enter_exit_pairing() {
        let mut s = ScopeStack::new();
        assert_eq!(s.current(), None);
        s.enter(9).expect("enter");
        s.enter(10).expect("nested other domain");
        assert_eq!(s.enter(9), Err(ScopeError::NestedSameDomain));
        assert_eq!(s.exit(9), Err(ScopeError::ExitOutOfOrder));
        s.exit(10).expect("exit inner");
        s.exit(9).expect("exit outer");
        assert_eq!(s.depth(), 0);
    }

    #[test]
    fn callback_scoping() {
        let mut s = ScopeStack::new();
        assert_eq!(s.callback_may_run(9), Err(ScopeError::CallbackUnscoped));
        s.enter(9).expect("enter");
        assert!(s.callback_may_run(9).is_ok());
        assert_eq!(s.callback_may_run(10), Err(ScopeError::CallbackUnscoped));
    }
}

// ── kernel smoke ─────────────────────────────────────────────────
#[cfg(any(test, feature = "kernel-test"))]
mod kernel_smoke {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    fn smoke_callback_scope() -> TestResult {
        let mut s = ScopeStack::new();
        if s.callback_may_run(1).is_ok() {
            return TestResult::Fail("unscoped callback admitted");
        }
        TestResult::Pass
    }
    kernel_test_in!("modules/domain", smoke_callback_scope);
}
