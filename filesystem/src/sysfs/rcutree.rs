// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! `/sys/module/rcutree/parameters/`: the `rcutree.` parameters
//! (`kernel/rcu/tree.c`) that `narf_rcu::params` reads. Registering one applies
//! its values on the boot command line.

use alloc::format;

use narf_rcu::params::{Param, PARAMS};

use crate::fsopts::kstrtou64;
use crate::FsError;

/// `param_set_int`, `param_set_long` or `param_set_ulong`, as the parameter's
/// range has it. Anything else is `-EINVAL`.
fn parse(param: &Param, buf: &[u8]) -> Result<i128, FsError> {
    let (first, last) = param.range;
    let text = core::str::from_utf8(buf).map_err(|_| FsError::InvalidData)?;
    // `kstrtoull` takes no minus, and `kstrtoll` takes one.
    let value = match text.strip_prefix('-') {
        Some(rest) if first < 0 => kstrtou64(rest, 0).map(|v| -i128::from(v)),
        _ => kstrtou64(text, 0).map(i128::from),
    };
    value
        .filter(|value| (first..=last).contains(value))
        .ok_or(FsError::InvalidData)
}

pub(super) fn add_params() {
    for param in &PARAMS {
        super::add_builtin_param_rw(
            "rcutree",
            param.name,
            param.mode,
            move || format!("{}\n", (param.get)()),
            move |buf| parse(param, buf).map(param.set),
        );
    }
}

/// The files show and set the values RCU uses, with the types and limits of
/// `tree.c`.
fn smoke_sysfs_rcutree_params() -> narf_kernel_test::TestResult {
    use narf_kernel_test::TestResult;
    add_params();
    let Some(params) =
        super::find_module_kobject("rcutree").and_then(|module| module.get_child("parameters"))
    else {
        return TestResult::Fail("no /sys/module/rcutree/parameters");
    };
    let show = |name: &str| params.attr_show(name);
    let store = |name: &str, text: &str| params.attr_store(name, text.as_bytes());
    let refused = Some(Err(FsError::InvalidData));

    let delays = narf_rcu::params::__test_swap_jiffies([u64::MAX; 3]);
    let mut saved = [0; 6];
    for (saved, param) in saved.iter_mut().zip(&PARAMS) {
        *saved = (param.get)();
    }
    let result = (|| {
        for (name, value, shown) in [
            ("blimit", "0x20", "32\n"),
            ("qhimark", "-1", "-1\n"),
            ("qlowmark", "7\n", "7\n"),
            ("qovld", "0", "0\n"),
            ("rcu_divisor", "3", "3\n"),
            ("rcu_resched_ns", "5000000", "5000000\n"),
            // Held between 0 or 1 jiffy and a second.
            ("jiffies_till_first_fqs", "5000", "1000\n"),
            ("jiffies_till_next_fqs", "0", "1\n"),
        ] {
            if store(name, value) != Some(Ok(())) || show(name).as_deref() != Some(shown) {
                return Err("a parameter does not take or show its value");
            }
        }
        // The first scan and two more.
        if show("jiffies_to_sched_qs").as_deref() != Some("1002\n") {
            return Err("jiffies_to_sched_qs does not follow the scan delays");
        }
        if show("jiffies_till_sched_qs").as_deref() != Some("18446744073709551615\n")
            || store("jiffies_till_sched_qs", "50") != Some(Ok(()))
            || show("jiffies_to_sched_qs").as_deref() != Some("50\n")
        {
            return Err("jiffies_till_sched_qs does not replace the calculated delay");
        }
        if store("jiffies_till_first_fqs", "-1") != refused
            || store("rcu_divisor", "0x80000000") != refused
            || store("blimit", "many") != refused
        {
            return Err("a value its C type cannot hold was accepted");
        }
        for (name, mode) in [("blimit", 0o444), ("jiffies_till_first_fqs", 0o644)] {
            if params.attr_mode(name) != Some(mode) {
                return Err("a parameter has another mode than in Linux");
            }
        }
        Ok(())
    })();
    for (saved, param) in saved.iter().zip(&PARAMS) {
        (param.set)(*saved);
    }
    let _ = narf_rcu::params::__test_swap_jiffies(delays);
    match result {
        Ok(()) => TestResult::Pass,
        Err(why) => TestResult::Fail(why),
    }
}
narf_kernel_test::kernel_test_in!("filesystem/sysfs/kernel", smoke_sysfs_rcutree_params);
