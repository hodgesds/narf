// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! `drivers/cpufreq/cpufreq.c`'s boost files over the amd-pstate and
//! intel_pstate `set_boost` / `no_turbo` limits.

use narf_filesystem::sysfs::Kobject;
use narf_filesystem::FsError;
use narf_kernel_test::{kernel_test_in, TestResult};

use super::*;
use crate::cpufreq;

/// Two synthetic policies, on CPUs the test does not run on.
const A: usize = 62;
const B: usize = 63;

fn reset() {
    cpufreq::__reset_for_test();
    super::__reset_for_test();
}

/// `kstrtobool` and `sscanf("%u")` as the stores read them.
fn cpufreq_boost_parsers() -> TestResult {
    for (input, want) in [
        (&b"1"[..], Ok(true)),
        (b"y\n", Ok(true)),
        (b"on", Ok(true)),
        (b"enable", Ok(true)),
        (b"0", Ok(false)),
        (b"off", Ok(false)),
        (b"N", Ok(false)),
        (b"o", Err(FsError::InvalidData)),
        (b"", Err(FsError::InvalidData)),
        (b"2", Err(FsError::InvalidData)),
    ] {
        if kstrtobool(input) != want {
            return TestResult::Fail("kstrtobool differs from lib/kstrtox.c");
        }
    }
    if scan_uint(b" 7\n") != Some(7)
        || scan_uint(b"-1").is_some()
        || scan_uint(b"+1").is_some()
        || scan_uint(b"4294967297") != Some(1)
    {
        return TestResult::Fail("sscanf %u differs");
    }
    TestResult::Pass
}
kernel_test_in!("power/cpufreq_boost", cpufreq_boost_parsers);

/// amd-pstate: the global trigger sets every supporting policy and caps
/// `cpuinfo_max_freq` while off; a policy write needs the driver's boost
/// on and a supporting policy; with no supporting policy the global write
/// fails and the flag is put back.
fn cpufreq_boost_amd_pstate_trigger() -> TestResult {
    reset();
    cpufreq::__force_backend_for_test(Backend::AmdCppc);
    cpufreq::__seed_slot_for_test(A as u32, 20, 100, 200);
    cpufreq::__seed_slot_for_test(B as u32, 20, 100, 200);
    __set_driver_boost_for_test(true);
    __set_policy_for_test(A, true, true);
    __set_policy_for_test(B, false, false);
    let r = (|| {
        if trigger_state(false).is_err()
            || boost_enabled()
            || policy_boost(A)
            || !cpufreq::turbo_capped(A as u32)
            || cpufreq::turbo_capped(B as u32)
        {
            return Err("boost off must cap the supporting policy only");
        }
        if set_local_boost(A, true) != Err(FsError::InvalidData) {
            return Err("a policy write with the driver's boost off must be EINVAL");
        }
        if trigger_state(true).is_err() || !policy_boost(A) || cpufreq::turbo_capped(A as u32) {
            return Err("boost on must lift the cap");
        }
        if set_local_boost(B, false) != Err(FsError::InvalidData) {
            return Err("a policy without boost support must be EINVAL");
        }
        if set_local_boost(A, false) != Ok(())
            || policy_boost(A)
            || !cpufreq::turbo_capped(A as u32)
            || !boost_enabled()
        {
            return Err("a policy write must change that policy only");
        }
        __set_policy_for_test(A, false, false);
        if trigger_state(false) != Err(BoostError::NotSupported) || !boost_enabled() {
            return Err("with no supporting policy the trigger must fail and restore");
        }
        // The files: cpufreq/boost and the policy's boost, no intel_pstate.
        let cpu_dir = Kobject::new_root("cpu");
        register_global(&cpu_dir);
        let Some(global) = cpu_dir.get_child("cpufreq") else {
            return Err("amd-pstate must have cpufreq/boost");
        };
        if global.attr_show("boost").as_deref() != Some("1\n")
            || global.attr_store("boost", b"0") != Some(Err(FsError::InvalidData))
            || global.attr_store("boost", b"maybe") != Some(Err(FsError::InvalidData))
            || cpu_dir.get_child("intel_pstate").is_some()
        {
            return Err("cpufreq/boost must show %d and refuse a failed trigger");
        }
        __set_policy_for_test(A, true, true);
        let policy = Kobject::new_root("policy62");
        register_policy(&policy, A as u32);
        if policy.attr_show("boost").as_deref() != Some("1\n")
            || policy.attr_store("boost", b"0\n") != Some(Ok(()))
            || policy.attr_show("boost").as_deref() != Some("0\n")
            || global.attr_store("boost", b"1") != Some(Ok(()))
            || policy.attr_show("boost").as_deref() != Some("1\n")
        {
            return Err("the policy's boost must follow its writes and the global one");
        }
        Ok(())
    })();
    reset();
    match r {
        Ok(()) => TestResult::Pass,
        Err(e) => TestResult::Fail(e),
    }
}
kernel_test_in!("power/cpufreq_boost", cpufreq_boost_amd_pstate_trigger);

/// intel_pstate: no `boost` files; `no_turbo` caps every online CPU while
/// set, and a BIOS turbo-disable forbids clearing it.
fn cpufreq_boost_intel_no_turbo() -> TestResult {
    reset();
    cpufreq::__force_backend_for_test(Backend::IntelHwp);
    cpufreq::__seed_slot_for_test(A as u32, 8, 24, 40);
    __set_driver_boost_for_test(false);
    __set_policy_for_test(A, false, false);
    let r = (|| {
        let cpu_dir = Kobject::new_root("cpu");
        register_global(&cpu_dir);
        let Some(dir) = cpu_dir.get_child("intel_pstate") else {
            return Err("intel_pstate must have its directory");
        };
        if cpu_dir
            .get_child("cpufreq")
            .is_some_and(|d| d.attr_names().contains(&"boost"))
        {
            return Err("intel_pstate has no cpufreq/boost");
        }
        let policy = Kobject::new_root("policy62");
        register_policy(&policy, A as u32);
        if policy.attr_names().contains(&"boost") {
            return Err("intel_pstate has no policy boost");
        }
        if dir.attr_show("status").as_deref() != Some("active\n") {
            return Err("status must read active");
        }
        if dir.attr_store("no_turbo", b" 5\n") != Some(Ok(()))
            || dir.attr_show("no_turbo").as_deref() != Some("1\n")
            || !cpufreq::turbo_capped(A as u32)
        {
            return Err("no_turbo=1 must cap every online CPU");
        }
        if dir.attr_store("no_turbo", b"x") != Some(Err(FsError::InvalidData)) {
            return Err("no_turbo without a number must be EINVAL");
        }
        let cleared = dir.attr_store("no_turbo", b"0");
        if turbo_is_disabled() {
            if cleared != Some(Err(FsError::OperationNotPermitted)) {
                return Err("with turbo disabled by the BIOS, clearing no_turbo is EPERM");
            }
        } else if cleared != Some(Ok(())) || cpufreq::turbo_capped(A as u32) || no_turbo() {
            return Err("no_turbo=0 must lift the cap");
        }
        // `store_hwp_dynamic_boost`: `kstrtouint` and `!!input`.
        for (input, stored, shown) in [
            (&b"2\n"[..], Ok(()), "1\n"),
            (b"-1", Err(FsError::InvalidData), "1\n"),
            (b"1 ", Err(FsError::InvalidData), "1\n"),
            (b"0", Ok(()), "0\n"),
        ] {
            if dir.attr_store("hwp_dynamic_boost", input) != Some(stored)
                || dir.attr_show("hwp_dynamic_boost").as_deref() != Some(shown)
            {
                return Err("hwp_dynamic_boost is not read and written as in Linux");
            }
        }
        Ok(())
    })();
    reset();
    match r {
        Ok(()) => TestResult::Pass,
        Err(e) => TestResult::Fail(e),
    }
}
kernel_test_in!("power/cpufreq_boost", cpufreq_boost_intel_no_turbo);
