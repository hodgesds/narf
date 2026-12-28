// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source: net/ipv4/sysctl_net_ipv4.c (ipv4_net_table).
// Linux kernel credits: see LICENSES.md.

//! Linux syscall ABI conformance — the `net.ipv4.tcp_*` keys of
//! `narf_lib::sysctl::tcp_net`.

use alloc::format;

use crate::abi_proc2_tests::read_proc_file;
use crate::abi_test_support::*;

const O_WRONLY: u64 = 1;

/// What `net.ipv4.tcp_<name>` reads as.
fn value(name: &str) -> Result<u32, &'static str> {
    let path = format!("/proc/sys/net/ipv4/tcp_{name}\0");
    let mut buf = [0u8; 16];
    let len = read_proc_file(path.as_bytes(), &mut buf)?;
    core::str::from_utf8(&buf[..len])
        .ok()
        .and_then(|text| text.trim_end().parse().ok())
        .ok_or("a key does not read as a number")
}

/// The length of `text`, or the errno.
fn set(name: &str, text: &str) -> i64 {
    let path = format!("/proc/sys/net/ipv4/tcp_{name}\0");
    let fd = match call_open(path.as_ptr() as u64, O_WRONLY) {
        Some(fd) if fd >= 0 => fd as u64,
        Some(errno) => return errno,
        None => return i64::MIN,
    };
    let args = a2(fd, text.as_ptr() as u64, text.len() as u64);
    let written = call(Syscall::Write.raw(), args).unwrap_or(i64::MIN);
    let _ = call(Syscall::Close.raw(), a0(fd));
    written
}

/// Every key is there with Linux's default, takes what it should and refuses what
/// Linux refuses.
fn smoke_abi_tcp_net_keys() -> TestResult {
    with_setup(|| {
        for (name, default, taken, refused) in [
            ("shrink_window", 0, 1, 2),
            ("workaround_signed_windows", 0, 255, 256),
            ("app_win", 31, 0, 32),
            ("rfc1337", 0, 255, 256),
            ("tw_reuse", 2, 0, 3),
            ("tw_reuse_delay", 1_000, 60_000, 60_001),
            ("pingpong_thresh", 1, 255, 0),
            ("comp_sack_nr", 44, 0, 256),
        ] {
            if value(name)? != default {
                return Err("a TCP key has another default");
            }
            let set_to = set(name, &format!("{taken}\n"));
            let after = value(name);
            let too_much = set(name, &format!("{refused}\n"));
            let _ = set(name, &format!("{default}\n"));
            if set_to < 2 || after != Ok(taken) || too_much != EINVAL {
                return Err("a TCP key does not take what it should");
            }
        }
        // An `int`, the default of which goes by the memory of the machine.
        let limit = value("max_tw_buckets")?;
        let set_to = set("max_tw_buckets", "5000\n");
        let after = value("max_tw_buckets");
        let _ = set("max_tw_buckets", &format!("{limit}\n"));
        if limit < 1 || set_to != 5 || after != Ok(5000) {
            return Err("tcp_max_tw_buckets does not take a number");
        }
        // Each an `unsigned long`.
        for (name, default) in [
            ("comp_sack_delay_ns", 1_000_000),
            ("comp_sack_slack_ns", 100_000),
        ] {
            let before = value(name)?;
            let set_to = set(name, "7\n");
            let after = value(name);
            let negative = set(name, "-1\n");
            let _ = set(name, &format!("{default}\n"));
            if before != default || (set_to, after, negative) != (2, Ok(7), EINVAL) {
                return Err("a time of SACK compression does not take a number");
            }
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi/tcp_net_sysctl", smoke_abi_tcp_net_keys);

/// Each network namespace has values of its own, which start at the defaults, and its
/// connections go by them.
#[cfg(feature = "container")]
fn smoke_abi_tcp_net_keys_are_the_namespaces() -> TestResult {
    use core::sync::atomic::Ordering;
    use narf_lib::sysctl::tcp_net::INITIAL;
    with_setup(|| {
        const CLONE_NEWNET: u64 = 0x4000_0000;
        if call(Syscall::Unshare.raw(), a0(CLONE_NEWNET)) != Some(0) {
            return Err("unshare(CLONE_NEWNET) failed");
        }
        if value("shrink_window")? != 0 || set("shrink_window", "1\n") != 2 {
            return Err("a namespace could not set its value");
        }
        if value("shrink_window")? != 1 || INITIAL.shrink_window.load(Ordering::Relaxed) != 0 {
            return Err("the write did not reach the namespace alone");
        }
        Ok(())
    })
}
#[cfg(feature = "container")]
kernel_test_in!(
    "syscall_abi/tcp_net_sysctl",
    smoke_abi_tcp_net_keys_are_the_namespaces
);
