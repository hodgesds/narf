// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source: net/core/sysctl_net_core.c (netns_core_table),
// net/unix/sysctl_net_unix.c, net/unix/af_unix.c (unix_create1).
// Linux kernel credits: see LICENSES.md.

//! Linux syscall ABI conformance — `net.core.optmem_max` and `net.unix.max_dgram_qlen`
//! of each network namespace.

use alloc::format;

use narf_filesystem::procfs::net_values::NetValue::{self, OptmemMax, UnixMaxDgramQlen};

use crate::abi_proc2_tests::read_proc_file;
use crate::abi_test_support::*;

const O_WRONLY: u64 = 1;
const CLONE_NEWNET: u64 = 0x4000_0000;

fn path(name: &str) -> alloc::string::String {
    format!("/proc/sys/net/{name}\0")
}

fn value(name: &str) -> Result<u32, &'static str> {
    let mut buf = [0u8; 16];
    let len = read_proc_file(path(name).as_bytes(), &mut buf)?;
    core::str::from_utf8(&buf[..len])
        .ok()
        .and_then(|text| text.trim_end().parse().ok())
        .ok_or("a key does not read as a number")
}

/// The length of `text`, or the errno.
fn set(name: &str, text: &str) -> i64 {
    let path = path(name);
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

/// How many datagrams a new AF_UNIX socket takes from one that it is not connected to
/// before a send has to wait.
fn takes() -> Result<u32, &'static str> {
    const AF_UNIX: u64 = 1;
    const SOCK_DGRAM_NONBLOCK: u64 = 2 | 0o4000;
    let socket = || {
        let args = a2(AF_UNIX, SOCK_DGRAM_NONBLOCK, 0);
        let fd = call(Syscall::SocketOpen.raw(), args).filter(|fd| *fd >= 0);
        fd.map(|fd| fd as u64).ok_or("no socket")
    };
    let (from, to) = (socket()?, socket()?);
    let address = *b"\x01\0\0narf-net-values";
    let args = |fd| a2(fd, address.as_ptr() as u64, address.len() as u64);
    if call(Syscall::SocketBind.raw(), args(to)) != Some(0)
        || call(Syscall::SocketConnect.raw(), args(from)) != Some(0)
    {
        return Err("bind or connect failed");
    }
    let mut taken = 0;
    while taken < 64 {
        let args = a2(from, b"x".as_ptr() as u64, 1);
        if call(Syscall::Write.raw(), args) != Some(1) {
            break;
        }
        taken += 1;
    }
    for fd in [from, to] {
        let _ = call(Syscall::Close.raw(), a0(fd));
    }
    Ok(taken)
}

/// Linux: `sysctl_core_init` registers `net_core_table` for the initial network
/// namespace alone, and `sysctl_core_net_init` the four buffer sizes for the others
/// too, where nobody writes them (`sysctl_perm`).
fn smoke_abi_net_core_keys_of_the_initial_namespace() -> TestResult {
    const ENOENT: i64 = -2;
    const EACCES: i64 = -13;
    let hosts = [
        "core/netdev_max_backlog",
        "core/default_qdisc",
        "core/dev_weight",
        "core/rps_sock_flow_entries",
        "core/mem_pcpu_rsv",
        "core/devconf_inherit_init_net",
    ];
    let sizes = [
        "core/rmem_max",
        "core/wmem_max",
        "core/rmem_default",
        "core/wmem_default",
    ];
    let open = |name: &str| {
        let path = path(name);
        let fd = call_open(path.as_ptr() as u64, 0).unwrap_or(i64::MIN);
        if fd >= 0 {
            let _ = call(Syscall::Close.raw(), a0(fd as u64));
        }
        fd.min(0)
    };
    with_setup(|| {
        if hosts.iter().chain(&sizes).any(|name| open(name) != 0) {
            return Err("the initial namespace does not have a key");
        }
        let has = sizes.map(value);
        if call(Syscall::Unshare.raw(), a0(CLONE_NEWNET)) != Some(0) {
            return Err("unshare(CLONE_NEWNET) failed");
        }
        if hosts.iter().any(|name| open(name) != ENOENT) {
            return Err("another namespace has a key of the initial one");
        }
        for (name, has) in sizes.into_iter().zip(has) {
            if value(name)? != has? {
                return Err("another namespace does not read the size of a buffer");
            }
            if set(name, "212992\n") != EACCES {
                return Err("another namespace opened the size of a buffer to write it");
            }
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/net_values",
    smoke_abi_net_core_keys_of_the_initial_namespace
);

/// The keys of a new network namespace have Linux's values, whatever the host has, and
/// what is written there stays there. A socket goes by those of its namespace.
fn smoke_abi_net_values_of_a_namespace() -> TestResult {
    let keys: [(&str, NetValue, u32); 2] = [
        ("core/optmem_max", OptmemMax, 128 * 1024),
        ("unix/max_dgram_qlen", UnixMaxDgramQlen, 10),
    ];
    let before = keys.map(|(_, which, _)| which.get(0));
    let result = with_setup(|| {
        for (name, which, _) in keys {
            if set(name, "3000\n") != 5 || value(name)? != 3000 || which.get(0) != 3000 {
                return Err("the host's value was not set");
            }
        }
        if call(Syscall::Unshare.raw(), a0(CLONE_NEWNET)) != Some(0) {
            return Err("unshare(CLONE_NEWNET) failed");
        }
        for (name, _, at_first) in keys {
            if value(name)? != at_first {
                return Err("a new network namespace begins with the host's value");
            }
        }
        // `unix_recvq_full`: one more than the number.
        if takes()? != 11 {
            return Err("a socket does not go by the number of its namespace");
        }
        for (name, which, _) in keys {
            if set(name, "2\n") != 2 || value(name)? != 2 || which.get(0) != 3000 {
                return Err("the write did not reach the namespace alone");
            }
            if set(name, "-1\n") != EINVAL {
                return Err("a negative number was taken");
            }
        }
        if takes()? != 3 {
            return Err("a new socket does not go by the new number");
        }
        Ok(())
    });
    for ((_, which, _), before) in keys.into_iter().zip(before) {
        which.set(0, before);
    }
    result
}
kernel_test_in!(
    "syscall_abi/net_values",
    smoke_abi_net_values_of_a_namespace
);
