// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Compatibility-evaluator execution bounds. Linux reference:
//! b90c984d615e8ce2af96f5b1411a962d83fed2ad,
//! drivers/acpi/acpica/dscontrol.c::{acpi_ds_exec_begin_control_op,
//! acpi_ds_exec_end_control_op}: an expired While aborts with
//! AE_AML_LOOP_TIMEOUT. NARF's existing bounded-evaluation pattern is
//! aml/src/strict.rs::Context at 6ea169acad35 in
//! https://github.com/hodgesds/narf. Sharing the budget across compatibility
//! frames follows aml/specification/synchronization.md §3.1's owner lifetime.

use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

use crate::AmlError;

/// Shared by every compatibility frame and public reentry of one owner.
/// Neither a nested method nor a new While gets fresh fuel. Start the clock
/// at the first step, so time spent waiting to enter does not consume it.
#[derive(Debug)]
pub(crate) struct ExecutionBudget {
    remaining: AtomicU32,
    deadline_ns: AtomicU64,
}

const STEPS: u32 = 65_536;
const TIME_NS: u64 = 30_000_000_000;

impl ExecutionBudget {
    pub(crate) fn new() -> Self {
        Self {
            remaining: AtomicU32::new(STEPS),
            deadline_ns: AtomicU64::new(0),
        }
    }

    pub(crate) fn step(&self) -> Result<(), AmlError> {
        let now = narf_time::monotonic_ns();
        let mut deadline = self.deadline_ns.load(Ordering::Relaxed);
        if deadline == 0 {
            let end = now.saturating_add(TIME_NS);
            deadline = match self.deadline_ns.compare_exchange(
                0,
                end,
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(_) => end,
                Err(existing) => existing,
            };
        }
        self.check_at(now, deadline)?;
        self.remaining
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |left| {
                left.checked_sub(1)
            })
            .map(|_| ())
            .map_err(|_| AmlError::ExecutionLimit)
    }

    /// Also check on completion: the final opcode may itself wait for I/O.
    pub(crate) fn check_deadline(&self) -> Result<(), AmlError> {
        self.check_at(
            narf_time::monotonic_ns(),
            self.deadline_ns.load(Ordering::Relaxed),
        )
    }

    fn check_at(&self, now: u64, deadline: u64) -> Result<(), AmlError> {
        if deadline != 0 && now >= deadline {
            self.remaining.store(0, Ordering::Relaxed);
            return Err(AmlError::ExecutionLimit);
        }
        Ok(())
    }

    #[cfg(feature = "kernel-test")]
    pub(crate) fn set_limits_for_test(&self, steps: u32, deadline_ns: u64) {
        self.remaining.store(steps, Ordering::Relaxed);
        self.deadline_ns.store(deadline_ns, Ordering::Relaxed);
    }
}

#[cfg(feature = "kernel-test")]
mod tests {
    use super::*;
    use crate::Value;
    use narf_kernel_test::{kernel_test_in, TestResult};

    fn method(name: &[u8; 4], body: &[u8]) -> alloc::vec::Vec<u8> {
        let mut bytes = alloc::vec![0x14, (7 + body.len()) as u8, b'\\'];
        bytes.extend_from_slice(name);
        bytes.push(0);
        bytes.extend_from_slice(body);
        bytes
    }

    fn exhausted_loop_aborts_before_following_store() -> TestResult {
        // SAFETY: serialized kernel smoke owns the fixture namespace.
        let _namespace = unsafe { crate::__test_namespace_scope() };
        let mut bytes = alloc::vec![0x08, b'\\', b'M', b'A', b'R', b'K', 0];
        // While (One) {} Store (One, \\MARK) Return (One).
        bytes.extend_from_slice(&method(
            b"BUDG",
            &[0xA2, 2, 1, 0x70, 1, b'\\', b'M', b'A', b'R', b'K', 0xA4, 1],
        ));
        if crate::__parse_body_for_test(&bytes, "\\").is_err() {
            return TestResult::Fail("parse budget fixture");
        }
        let Ok(scope) = crate::sync::evaluation_scope() else {
            return TestResult::Fail("enter fixture evaluation");
        };
        crate::sync::execution_budget().set_limits_for_test(8, 0);
        let result = crate::eval::evaluate_method_value("\\BUDG", &[]);
        let reentry = crate::eval::decode_value(&[1]);
        let unchanged = crate::find_node("\\MARK")
            .is_some_and(|node| node.value == Some(crate::NameValue::Integer(0)));
        drop(scope);
        if result != Err(AmlError::ExecutionLimit) || !unchanged {
            return TestResult::Fail("exhaustion continued past While or fabricated success");
        }
        if reentry != Err(AmlError::ExecutionLimit)
            || crate::eval::decode_value(&[1]) != Ok(Value::Integer(1))
        {
            return TestResult::Fail("public reentry reset fuel or next evaluation inherited it");
        }
        TestResult::Pass
    }
    kernel_test_in!("aml/budget", exhausted_loop_aborts_before_following_store);

    fn helper_calls_share_budget_and_deadline() -> TestResult {
        // SAFETY: serialized kernel smoke owns the fixture namespace.
        let _namespace = unsafe { crate::__test_namespace_scope() };
        let mut bytes = method(b"LEAF", &[0xA4, 1]);
        let mut body = alloc::vec::Vec::new();
        for _ in 0..4 {
            body.extend_from_slice(b"\\LEAF");
        }
        body.extend_from_slice(&[0xA4, 1]);
        bytes.extend_from_slice(&method(b"CALL", &body));
        if crate::__parse_body_for_test(&bytes, "\\").is_err() {
            return TestResult::Fail("parse helper fixture");
        }
        let Ok(scope) = crate::sync::evaluation_scope() else {
            return TestResult::Fail("enter helper evaluation");
        };
        let budget = crate::sync::execution_budget();
        budget.set_limits_for_test(12, 0);
        if crate::eval::evaluate_method_value("\\CALL", &[]) != Err(AmlError::ExecutionLimit) {
            return TestResult::Fail("a helper call reset the shared fuel");
        }
        budget.set_limits_for_test(STEPS, 1);
        let expired = crate::eval::evaluate_method_value("\\LEAF", &[]);
        drop(scope);
        if expired != Err(AmlError::ExecutionLimit) {
            return TestResult::Fail("a helper ignored the expired evaluation deadline");
        }
        TestResult::Pass
    }
    kernel_test_in!("aml/budget", helper_calls_share_budget_and_deadline);
}
