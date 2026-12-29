// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! `/proc/sys/net/ipv4/nexthop_compat_mode`: whether rtnetlink shows a route through
//! a next hop object also with what that says. Each network namespace has its own
//! (`ipv4_net_table`, net/ipv4/sysctl_net_ipv4.c).

use alloc::string::String;

use narf_filesystem::FsError;
use narf_lib::sysctl::multipath::{nexthop_compat_mode, set_nexthop_compat_mode};

fn show(ns: u64) -> String {
    let on = if nexthop_compat_mode(ns) {
        "1\n"
    } else {
        "0\n"
    };
    String::from(on)
}

/// `proc_dou8vec_minmax` from 0 to 1.
fn store(ns: u64, text: &str) -> Result<(), FsError> {
    let on = match text.parse::<u32>() {
        Ok(value @ (0 | 1)) => value == 1,
        _ => return Err(FsError::InvalidData),
    };
    set_nexthop_compat_mode(ns, on);
    Ok(())
}

/// Install the file (from `init_per_task_state`, which runs at boot and in
/// the kernel-test harness).
pub(crate) fn install() {
    crate::net_sysctl::NetSysctl {
        path: "net/ipv4/nexthop_compat_mode",
        read: show,
        write: store,
        append: None,
    }
    .register();
}

/// The file takes 0 and 1 for its own namespace, which starts with 1, and nothing
/// else.
#[cfg(any(test, feature = "kernel-test"))]
fn smoke_nexthop_compat_mode_is_the_namespaces() -> narf_kernel_test::TestResult {
    use narf_kernel_test::TestResult;
    const NET: u64 = 0x6e73_729c;
    if show(NET) != "1\n" || show(NET + 1) != "1\n" {
        return TestResult::Fail("a namespace does not start with nexthop_compat_mode 1");
    }
    let taken = store(NET, "0").is_ok() && store(NET, "2").is_err() && store(NET, "").is_err();
    let shown = (show(NET), show(NET + 1));
    let back = store(NET, "1").is_ok() && show(NET) == "1\n";
    narf_lib::sysctl::multipath::remove_namespace(NET);
    if !taken || !back || shown != (String::from("0\n"), String::from("1\n")) {
        return TestResult::Fail("nexthop_compat_mode does not take what it should");
    }
    TestResult::Pass
}
#[cfg(any(test, feature = "kernel-test"))]
narf_kernel_test::kernel_test_in!(
    "userspace/nexthop_compat",
    smoke_nexthop_compat_mode_is_the_namespaces
);
