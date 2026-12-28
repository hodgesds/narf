// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source: net/netfilter/nf_conntrack_standalone.c
// (nf_ct_sysctl_table), net/sysctl_net.c (net_ctl_permissions).
// Linux kernel credits: see LICENSES.md.

//! Linux syscall ABI conformance — `net.netfilter.nf_conntrack_*`.

use alloc::format;

use crate::abi_proc2_tests::read_proc_file;
use crate::abi_test_support::*;

const O_WRONLY: u64 = 1;

/// What the key `name` reads as.
fn value(name: &str) -> Result<u32, &'static str> {
    let path = format!("/proc/sys/net/netfilter/nf_conntrack_{name}\0");
    let mut buf = [0u8; 16];
    let len = read_proc_file(path.as_bytes(), &mut buf)?;
    core::str::from_utf8(&buf[..len])
        .ok()
        .and_then(|text| text.trim_end().parse().ok())
        .ok_or("a key does not read as a number")
}

/// The length of `text`, or the errno.
fn set(name: &str, text: &str) -> i64 {
    let path = format!("/proc/sys/net/netfilter/nf_conntrack_{name}\0");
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

/// Every key is there, takes what it should and refuses what Linux refuses.
fn smoke_abi_conntrack_keys() -> TestResult {
    with_setup(|| {
        for name in [
            "checksum",
            "tcp_loose",
            "tcp_be_liberal",
            "tcp_ignore_invalid_rst",
            "tcp_max_retrans",
            "generic_timeout",
            "icmp_timeout",
            "icmpv6_timeout",
            "udp_timeout",
            "udp_timeout_stream",
            "tcp_timeout_syn_sent",
            "tcp_timeout_syn_recv",
            "tcp_timeout_established",
            "tcp_timeout_fin_wait",
            "tcp_timeout_close_wait",
            "tcp_timeout_last_ack",
            "tcp_timeout_time_wait",
            "tcp_timeout_close",
            "tcp_timeout_max_retrans",
            "tcp_timeout_unacknowledged",
        ] {
            let before = value(name)?;
            let written = set(name, "1\n");
            let after = value(name);
            let refused = set(name, "2147484\n");
            let _ = set(name, &format!("{before}\n"));
            if written != 2 || after != Ok(1) || refused != EINVAL {
                return Err("a conntrack key does not take what it should");
            }
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi/conntrack_sysctl", smoke_abi_conntrack_keys);

/// `net_ctl_set_ownership`: the keys of a network namespace are its root's, also
/// when that got its ids after the network namespace was there, as with
/// `unshare --map-root-user --net`. The host's values stay as they are.
#[cfg(feature = "container")]
fn smoke_abi_conntrack_keys_belong_to_the_namespaces_root() -> TestResult {
    use core::sync::atomic::Ordering;
    use narf_lib::sysctl::conntrack::INITIAL;
    with_setup(|| {
        const CLONE_NEWUSER: u64 = 0x1000_0000;
        const CLONE_NEWNET: u64 = 0x4000_0000;
        const ID: u64 = 1000;
        if call(Syscall::Setresgid.raw(), a2(ID, ID, ID)) != Some(0) {
            return Err("cannot change the group");
        }
        drop_to_unprivileged_uid()?;
        if set("udp_timeout", "77\n") != EACCES {
            return Err("anybody may set the host's value");
        }
        if call(Syscall::Unshare.raw(), a0(CLONE_NEWUSER | CLONE_NEWNET)) != Some(0) {
            return Err("unshare(CLONE_NEWUSER | CLONE_NEWNET) failed");
        }
        let root = || {
            alloc::vec![crate::namespaces::IdMapEntry {
                inner_start: 0,
                outer_start: ID as u32,
                count: 1,
            }]
        };
        let user = crate::namespaces::current_user_ns(FAKE_TASK);
        user.write_uid_map(root())
            .and_then(|()| user.write_gid_map(root()))
            .map_err(|()| "mapping the caller's ids failed")?;
        let host = INITIAL.udp.load(Ordering::Relaxed);
        if value("udp_timeout")? != 30 || set("udp_timeout", "77\n") != 3 {
            return Err("the namespace's root could not set its value");
        }
        if value("udp_timeout")? != 77 || INITIAL.udp.load(Ordering::Relaxed) != host {
            return Err("the write did not reach the namespace alone");
        }
        if set("max", "5\n") >= 0 {
            return Err("a namespace may change the size of every table");
        }
        Ok(())
    })
}
#[cfg(feature = "container")]
kernel_test_in!(
    "syscall_abi/conntrack_sysctl",
    smoke_abi_conntrack_keys_belong_to_the_namespaces_root
);
