// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! `cpu<N>/online` as userspace writes and reads it, and on x86_64 a cpufreq
//! policy whose CPU is offline.

use alloc::string::String;

use narf_filesystem::sysfs::kobject_add_attr;
use narf_kernel_test::{kernel_test_in, TestResult};

use super::*;
#[cfg(target_arch = "x86_64")]
use crate::cpufreq::{self, Backend};

/// What `write` answers once the CPU is off. On aarch64 that may be later than
/// Linux waits for it (`cpu_psci_cpu_kill`), if the machine is slow. Until then the
/// firmware says that the CPU is on, which is `-EINVAL`.
fn start_when_off(write: impl Fn() -> Option<Result<(), FsError>>) -> Option<Result<(), FsError>> {
    let mut answer = None;
    let _ = narf_scheduler::responsive_spin_until(
        || {
            answer = write();
            answer != Some(Err(FsError::InvalidData))
        },
        narf_time::Deadline::after_ms(20_000),
    );
    answer
}

/// `online_store` and `online_show` on a real CPU.
fn smoke_sysfs_cpu_goes_offline_and_comes_back() -> TestResult {
    let before = narf_lib::smp::online_bitmap();
    let Some(cpu) = before.last().filter(|&cpu| hotpluggable(CpuId(cpu as u32))) else {
        return TestResult::Skip("no CPU of this machine can go offline");
    };
    let root = Kobject::new_root("cpu");
    add(&root, cpu as u32);
    let device = root
        .get_child(&format!("cpu{cpu}"))
        .expect("the directory was just made");
    let write = |data: &[u8]| device.attr_store("online", data);
    let shows = |text: &str| device.attr_show("online").as_deref() == Some(text);

    let invalid = write(b"2\n");
    let was_online = shows("1\n") && write(b"1\n") == Some(Ok(()));
    let down = write(b"0\n");
    let is_down = shows("0\n") && !narf_lib::smp::is_online(cpu as u32);
    let down_again = write(b"off");
    let up = start_when_off(|| write(b"on\n"));
    let is_up = shows("1\n") && narf_lib::smp::online_bitmap() == before;

    if invalid != Some(Err(FsError::InvalidData)) || !was_online {
        return TestResult::Fail("online is not read or written as a bool");
    }
    if down != Some(Ok(())) || !is_down {
        return TestResult::Fail("a 0 did not take the CPU down");
    }
    if down_again != Some(Ok(())) {
        return TestResult::Fail("a CPU that is offline cannot be taken offline");
    }
    if up != Some(Ok(())) || !is_up {
        return TestResult::Fail("a 1 did not bring the CPU back");
    }
    TestResult::Pass
}
kernel_test_in!(
    "power/cpu_online",
    smoke_sysfs_cpu_goes_offline_and_comes_back
);

/// A CPU that cannot be stopped shows no `online`.
fn smoke_sysfs_cpu_without_hotplug_has_no_online() -> TestResult {
    let root = Kobject::new_root("cpu");
    let device = get_or_create_child(&root, "cpu1");
    kobject_add_attr(&device, "online", || String::from("1\n"));
    remove(&root, 1);
    if device.attr_show("online").is_some() || device.attr_store("online", b"0\n").is_some() {
        return TestResult::Fail("a CPU that cannot go offline has an online file");
    }
    let errors = [
        (HotPlugError::Busy, FsError::Busy),
        (HotPlugError::Unsupported, FsError::OperationNotSupported),
        (HotPlugError::Denied, FsError::OperationNotPermitted),
        (HotPlugError::Firmware, FsError::InvalidData),
    ];
    if errors
        .iter()
        .any(|(error, errno)| fs_error(*error) != *errno)
    {
        return TestResult::Fail("a refusal of the firmware has the wrong errno");
    }
    TestResult::Pass
}
kernel_test_in!(
    "power/cpu_online",
    smoke_sysfs_cpu_without_hotplug_has_no_online
);

/// A policy of a CPU that is offline refuses with `-EBUSY`, and has what it had
/// when the CPU is back (`policy_is_inactive`).
#[cfg(target_arch = "x86_64")]
fn smoke_cpufreq_policy_waits_for_its_cpu() -> TestResult {
    // No CPU of the test machine has this number.
    const CPU: u32 = 63;
    if narf_lib::smp::cpu_count() > CPU {
        return TestResult::Skip("needs a CPU number that is not in use");
    }
    cpufreq::__reset_for_test();
    crate::cpufreq_boost::__reset_for_test();
    cpufreq::__force_backend_for_test(Backend::IntelHwp);
    cpufreq::__seed_slot_for_test(CPU, 8, 24, 40);
    let root = Kobject::new_root("cpu");
    crate::sysfs_bridge::register_cpufreq_cpu(&root, CPU);
    let policy = root
        .get_child("cpufreq")
        .and_then(|dir| dir.get_child(&format!("policy{CPU}")))
        .expect("the policy was just made");
    let governor = || policy.attr_show_result("scaling_governor");
    let busy = Err(FsError::Busy);

    let set = policy.attr_store("scaling_governor", b"powersave");
    cpufreq::__set_offline_for_test(CPU, true);
    let refused = policy.attr_store("scaling_governor", b"performance");
    let hidden = governor();
    cpufreq::__set_offline_for_test(CPU, false);
    let kept = governor();
    cpufreq::__reset_for_test();
    crate::cpufreq_boost::__reset_for_test();

    if set != Some(Ok(())) || kept.as_deref() != Ok("powersave\n") {
        return TestResult::Fail("the policy did not outlast its CPU");
    }
    if refused != Some(Err(FsError::Busy)) || hidden != busy {
        return TestResult::Fail("the policy of an offline CPU is not busy");
    }
    TestResult::Pass
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!("power/cpu_online", smoke_cpufreq_policy_waits_for_its_cpu);
