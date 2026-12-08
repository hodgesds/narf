// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! `smp_call_function_single` semantics of [`super::call_on_cpu`].

use narf_kernel_test::{kernel_test_in, TestResult};

use super::{call_on_cpu, CallError};

/// The CPU the function ran on, plus `arg` in the high half.
fn whoami(arg: u64) -> u64 {
    (arg << 32) | crate::percpu::current_cpu() as u64
}

/// Each online CPU runs the function itself (inline on the caller's own
/// CPU), returns its value, and an offline or out-of-range target is
/// refused without running anything.
fn smp_call_runs_on_the_target() -> TestResult {
    let here = crate::percpu::current_cpu() as u32;
    if call_on_cpu(here, whoami, 7) != Ok((7 << 32) | u64::from(here)) {
        return TestResult::Fail("a local call must run inline and return its value");
    }
    if call_on_cpu(crate::percpu::MAX_CPUS as u32, whoami, 0) != Err(CallError::Offline) {
        return TestResult::Fail("an out-of-range CPU must be refused");
    }
    let online = crate::smp::online_bitmap();
    if let Some(off) = (0..64u32).find(|c| online & (1u64 << c) == 0) {
        if call_on_cpu(off, whoami, 0) != Err(CallError::Offline) {
            return TestResult::Fail("an offline CPU must be refused");
        }
    }
    for cpu in 0..64u32 {
        if online & (1u64 << cpu) == 0 || cpu == here {
            continue;
        }
        match call_on_cpu(cpu, whoami, u64::from(cpu) + 1) {
            Ok(r) if r == ((u64::from(cpu) + 1) << 32) | u64::from(cpu) => {}
            Err(CallError::Unavailable) if !crate::smp::barrier_poke_installed() => {}
            _ => return TestResult::Fail("a remote call must run on its target"),
        }
    }
    TestResult::Pass
}
kernel_test_in!("lib/smp_call", smp_call_runs_on_the_target);
