// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// NARF writable attributes: filesystem/src/sysfs.rs. Linux sysfs attributes:
// fs/sysfs/file.c. See LICENSES.md for Linux kernel credits.

//! NARF administrator interface for the baseline CPU policy. Linux's
//! vulnerabilities directory remains a read-only description of the hardware.
//!
//! Writing `protected` re-applies the baseline. Writing `disabled` lowers
//! it, and is the operator asserting that the machine is single-tenant:
//! every workload that can run on these CPUs belongs to one trust domain
//! (for example a local gaming setup) that permits the weaker policy, the
//! operator accepts the loss of the cross-workload isolation the protected
//! baseline provides, and the operator will write `protected` again before
//! running mutually untrusted workloads. The assertion is recorded in the
//! live per-CPU state: the file reads `disabled` until a later `protected`
//! write succeeds. `CAP_SYS_ADMIN` is required for either write. The file
//! alone cannot establish the assertion — it records what the operator
//! asserts.

use super::{kobject_add_writable_attr, Arc, FsError, Kobject};
use alloc::string::String;
use narf_arch::speculation::{self, Policy, State};
use narf_interrupts::speculation as system;

fn status(mut online: u64, state_of: impl Fn(usize) -> State) -> &'static str {
    let mut common = None;
    while online != 0 {
        let cpu = online.trailing_zeros() as usize;
        online &= online - 1;
        let state = state_of(cpu);
        if common.is_some_and(|prior| prior != state) {
            return "mixed\n";
        }
        common = Some(state);
    }
    match common {
        Some(State::Protected) => "protected\n",
        Some(State::Disabled) => "disabled\n",
        Some(State::Unsupported) => "unsupported\n",
        Some(State::Failed) => "failed\n",
        Some(State::Unconfigured) | None => "unconfigured\n",
    }
}

/// Parse a policy write: one trailing newline is stripped, anything else is
/// rejected. The decision table is pure so the store's dispatch is testable
/// without touching hardware.
fn parse_policy(input: &[u8]) -> Result<Policy, FsError> {
    match input.strip_suffix(b"\n").unwrap_or(input) {
        b"protected" => Ok(Policy::Protected),
        b"disabled" => Ok(Policy::Disabled),
        _ => Err(FsError::InvalidData),
    }
}

fn map_error(e: system::Error) -> FsError {
    match e {
        system::Error::Busy => FsError::Busy,
        system::Error::Unsupported => FsError::Unsupported,
        system::Error::Failed => FsError::Io(narf_block::BlockError::IOError),
    }
}

/// Whether every online CPU already runs the protected baseline.
fn all_protected(mut online: u64) -> bool {
    while online != 0 {
        let cpu = online.trailing_zeros() as usize;
        online &= online - 1;
        if speculation::state(cpu) != State::Protected {
            return false;
        }
    }
    true
}

fn store(input: &[u8], online: fn() -> u64) -> Result<(), FsError> {
    // CAP_SYS_ADMIN in the initial user namespace, checked on every write.
    if !crate::caller_capable(21) {
        return Err(FsError::OperationNotPermitted);
    }
    match parse_policy(input)? {
        Policy::Protected => {
            // Reassert the baseline when every online CPU already runs it,
            // exactly as before. When any CPU runs Disabled, restore the
            // baseline instead: reapply_protected() refuses a set that is
            // not fully protected, so without this a disabled machine could
            // never come back via this file.
            if all_protected(online()) {
                system::reapply_protected().map_err(map_error)
            } else {
                // SAFETY: restoring the stronger policy. The transport
                // requires only that the caller own the machine policy for
                // the transition, which the CAP_SYS_ADMIN check above
                // establishes; the transition is synchronous and rolls back
                // the CPUs already touched on failure.
                unsafe { system::apply_all(Policy::Protected) }.map_err(map_error)
            }
        }
        Policy::Disabled => {
            // SAFETY: CAP_SYS_ADMIN was checked above, and writing
            // `disabled` is defined (module docs, filesystem spec §3) as
            // the operator asserting single-tenant operation: every
            // workload on these CPUs belongs to one trust domain that
            // permits the weaker policy until a later `protected` write
            // restores it. The transition is synchronous and rolls back
            // the CPUs already touched on failure.
            unsafe { system::apply_all(Policy::Disabled) }.map_err(map_error)
        }
    }
}

pub(super) fn populate(cpu_dir: &Arc<Kobject>, online: fn() -> u64) {
    kobject_add_writable_attr(
        cpu_dir,
        "speculation_control",
        move || String::from(status(online(), speculation::state)),
        move |input| store(input, online),
    );
}

fn report_mixed() -> narf_kernel_test::TestResult {
    use narf_kernel_test::TestResult;
    if status(0b1010, |cpu| {
        if cpu == 3 {
            State::Disabled
        } else {
            State::Protected
        }
    }) != "mixed\n"
        || status(0b0010, |_| State::Disabled) != "disabled\n"
        || status(0, |_| State::Protected) != "unconfigured\n"
    {
        return TestResult::Fail("CPU policy report did not follow the online mask");
    }
    TestResult::Pass
}
narf_kernel_test::kernel_test_in!("filesystem/sysfs/speculation_control", report_mixed);

fn speculation_control_parse() -> narf_kernel_test::TestResult {
    use narf_kernel_test::TestResult;
    if parse_policy(b"protected") != Ok(Policy::Protected)
        || parse_policy(b"protected\n") != Ok(Policy::Protected)
        || parse_policy(b"disabled") != Ok(Policy::Disabled)
        || parse_policy(b"disabled\n") != Ok(Policy::Disabled)
    {
        return TestResult::Fail("valid policy writes did not parse");
    }
    for bad in [
        b"" as &[u8],
        b"\n",
        b"DISABLED",
        b"Disabled",
        b"disabled ",
        b"disabled \n",
        b"off",
        b"auto",
        b"protected\n\n",
    ] {
        if parse_policy(bad) != Err(FsError::InvalidData) {
            return TestResult::Fail("invalid policy write was not rejected");
        }
    }
    TestResult::Pass
}
narf_kernel_test::kernel_test_in!(
    "filesystem/sysfs/speculation_control",
    speculation_control_parse
);

/// Write `disabled` through the sysfs file and read it back, then restore
/// `protected`. Skips when the environment cannot perform the transition
/// (no supported controls, no applied baseline, topology not fully online,
/// or the test caller lacks CAP_SYS_ADMIN); the transport's own rollback
/// test covers failure behaviour. The baseline is restored on every path
/// after a successful disable.
fn speculation_control_disable_roundtrip() -> narf_kernel_test::TestResult {
    use super::{flat_cpu_locations, populate_cpu_devices_with, Kobject};
    use narf_kernel_test::TestResult;
    use narf_lib::smp;
    if !crate::caller_capable(21) {
        return TestResult::Skip("speculation_control store needs CAP_SYS_ADMIN");
    }
    let root = Kobject::new_root("sys");
    let cpu_dir = populate_cpu_devices_with(
        &root,
        &flat_cpu_locations(smp::cpu_count().max(1)),
        smp::online_bitmap,
    );
    let show = || cpu_dir.attr_show("speculation_control");
    match show().as_deref() {
        Some("unsupported\n") => return TestResult::Skip("CPU has no speculation controls"),
        Some("unconfigured\n") => return TestResult::Skip("CPUs have no applied baseline"),
        Some("failed\n") => return TestResult::Skip("baseline transition previously failed"),
        Some(_) => {}
        None => return TestResult::Fail("speculation_control attribute missing"),
    }
    // Invalid input is rejected before any transport call.
    if cpu_dir.attr_store("speculation_control", b"bogus\n") != Some(Err(FsError::InvalidData)) {
        return TestResult::Fail("invalid policy write was not rejected");
    }
    match cpu_dir.attr_store("speculation_control", b"disabled\n") {
        Some(Ok(())) => {}
        Some(Err(FsError::Unsupported)) => {
            return TestResult::Skip("CPU does not support the policy transition");
        }
        Some(Err(FsError::Busy)) => {
            return TestResult::Skip("topology not fully online or transition in flight");
        }
        Some(Err(_)) => return TestResult::Fail("disable write failed"),
        None => return TestResult::Fail("speculation_control attribute missing"),
    }
    let disabled = show();
    // Restore the baseline even if the read-back check fails.
    let restore = cpu_dir.attr_store("speculation_control", b"protected\n");
    if disabled.as_deref() != Some("disabled\n") {
        return TestResult::Fail("disabled write did not read back as disabled");
    }
    if restore != Some(Ok(())) {
        return TestResult::Fail("protected restore failed after disable");
    }
    if show().as_deref() != Some("protected\n") {
        return TestResult::Fail("protected restore did not read back as protected");
    }
    TestResult::Pass
}
narf_kernel_test::kernel_test_in!(
    "filesystem/sysfs/speculation_control",
    speculation_control_disable_roundtrip
);
