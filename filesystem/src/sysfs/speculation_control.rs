// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// NARF writable attributes: filesystem/src/sysfs.rs. Linux sysfs attributes:
// fs/sysfs/file.c. See LICENSES.md for Linux kernel credits.

//! NARF administrator interface for the baseline CPU policy. Linux's
//! vulnerabilities directory remains a read-only description of the hardware.

use super::{kobject_add_writable_attr, Arc, FsError, Kobject};
use alloc::string::String;
use narf_arch::speculation::{self, State};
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

fn store(input: &[u8]) -> Result<(), FsError> {
    // CAP_SYS_ADMIN in the initial user namespace, checked on every write.
    if !crate::caller_capable(21) {
        return Err(FsError::OperationNotPermitted);
    }
    match input.strip_suffix(b"\n").unwrap_or(input) {
        b"protected" => {}
        // Lowering the policy requires an isolation guarantee from the
        // workload owner. A writable host file alone cannot establish it.
        b"disabled" => return Err(FsError::OperationNotPermitted),
        _ => return Err(FsError::InvalidData),
    }
    system::reapply_protected().map_err(|e| match e {
        system::Error::Busy => FsError::Busy,
        system::Error::Unsupported => FsError::Unsupported,
        system::Error::Failed => FsError::Io(narf_block::BlockError::IOError),
    })
}

pub(super) fn populate(cpu_dir: &Arc<Kobject>, online: fn() -> u64) {
    kobject_add_writable_attr(
        cpu_dir,
        "speculation_control",
        move || String::from(status(online(), speculation::state)),
        store,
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
