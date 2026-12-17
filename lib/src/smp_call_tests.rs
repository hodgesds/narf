// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! `smp_call_function_single` semantics of [`super::call_on_cpu`], and
//! `smp_call_function_many` of [`super::call_on_many`].

use core::sync::atomic::{AtomicU64, Ordering};

use narf_kernel_test::{kernel_test_in, TestResult};

use super::{call_on_cpu, call_on_many, CallError};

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
    if let Some(off) = (!online).first() {
        if call_on_cpu(off as u32, whoami, 0) != Err(CallError::Offline) {
            return TestResult::Fail("an offline CPU must be refused");
        }
    }
    for cpu in online.iter().map(|c| c as u32) {
        if cpu == here {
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

/// One bit per CPU that ran [`mark_cpu`] (the low 64 CPUs).
static RAN: AtomicU64 = AtomicU64::new(0);

fn mark_cpu(arg: u64) -> u64 {
    let cpu = crate::percpu::current_cpu();
    if cpu < 64 {
        RAN.fetch_or((1 << cpu) | arg, Ordering::Relaxed);
    }
    0
}

/// Every online target runs the function once before the call returns, the
/// caller's own CPU inline among them; offline CPUs are skipped.
fn smp_call_many_runs_on_every_target() -> TestResult {
    let online = crate::smp::online_bitmap();
    let targets = online.below(64) | (!online).below(64);
    RAN.store(0, Ordering::Relaxed);
    match call_on_many(&targets, mark_cpu, 0) {
        Ok(()) => {}
        Err(CallError::Unavailable) if !crate::smp::barrier_poke_installed() => {
            return TestResult::Pass;
        }
        Err(_) => return TestResult::Fail("a call to every online CPU must run"),
    }
    if RAN.load(Ordering::Relaxed) != online.below(64).low_u64() {
        return TestResult::Fail("exactly the online targets must have run the call");
    }
    RAN.store(0, Ordering::Relaxed);
    if call_on_many(&crate::cpumask::CpuMask::EMPTY, mark_cpu, 0) != Ok(())
        || RAN.load(Ordering::Relaxed) != 0
    {
        return TestResult::Fail("no targets run nothing");
    }
    TestResult::Pass
}
kernel_test_in!("lib/smp_call", smp_call_many_runs_on_every_target);
