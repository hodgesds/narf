// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source: net/ipv4/ping.c (ping_init_sock),
// net/ipv4/sysctl_net_ipv4.c (ipv4_ping_group_range).
// Linux kernel credits: see LICENSES.md.

//! Linux syscall ABI conformance — `net.ipv4.ping_group_range` and the ICMP
//! echo sockets it governs.

use alloc::string::String;

use narf_net::icmp_sock::{ping_group_range, set_ping_group_range, NO_PING_GROUPS};

use crate::abi_proc2_tests::read_proc_file;
use crate::abi_test_support::*;

const AF_INET: u64 = 2;
const SOCK_DGRAM: u64 = 2;
const IPPROTO_ICMP: u64 = 1;
const O_WRONLY: u64 = 1;
const FILE: &[u8] = b"/proc/sys/net/ipv4/ping_group_range\0";

fn sysctl_read() -> Result<String, &'static str> {
    let mut buf = [0u8; 64];
    let n = read_proc_file(FILE, &mut buf)?;
    Ok(String::from_utf8_lossy(&buf[..n]).into_owned())
}

/// The length of `value`, or the errno.
fn sysctl_write(value: &str) -> i64 {
    let fd = match call_open(FILE.as_ptr() as u64, O_WRONLY) {
        Some(fd) if fd >= 0 => fd as u64,
        Some(errno) => return errno,
        None => return i64::MIN,
    };
    let args = a2(fd, value.as_ptr() as u64, value.len() as u64);
    let written = call(Syscall::Write.raw(), args).unwrap_or(i64::MIN);
    let _ = call(Syscall::Close.raw(), a0(fd));
    written
}

/// Run `body` with no group allowed in the initial namespace, as at boot, and
/// put its range back.
fn from_the_default(body: impl FnOnce() -> Result<(), &'static str>) -> TestResult {
    let before = ping_group_range(0);
    set_ping_group_range(0, NO_PING_GROUPS);
    let result = with_setup(body);
    set_ping_group_range(0, before);
    result
}

/// `socket(AF_INET, SOCK_DGRAM, IPPROTO_ICMP)`: 0, or the errno.
fn ping_socket() -> i64 {
    match call(
        Syscall::SocketOpen.raw(),
        a2(AF_INET, SOCK_DGRAM, IPPROTO_ICMP),
    ) {
        Some(fd) if fd >= 0 => {
            let _ = call(Syscall::Close.raw(), a0(fd as u64));
            0
        }
        Some(errno) => errno,
        None => i64::MIN,
    }
}

/// `ping_init_sock`: a ping socket is for tasks whose effective or
/// supplementary groups are in the range, and nobody is by default. No
/// capability takes the place of the group.
fn smoke_abi_ping_socket_needs_a_group_in_the_range() -> TestResult {
    from_the_default(|| {
        const GID: u64 = 1000;
        if ping_socket() != EACCES {
            return Err("a ping socket without a configured range is not EACCES");
        }
        if sysctl_write("0 0\n") < 0 || ping_socket() != 0 {
            return Err("the effective group in the range was refused");
        }
        if sysctl_write("1000 1001\n") < 0 || ping_socket() != EACCES {
            return Err("a group outside the range was let in");
        }
        let groups = [GID as u32];
        if call(Syscall::Setgroups.raw(), a1(1, groups.as_ptr() as u64)) != Some(0) {
            return Err("setgroups() failed");
        }
        if ping_socket() != 0 {
            return Err("a supplementary group in the range was refused");
        }
        if call(Syscall::Setgroups.raw(), a1(0, 0)) != Some(0)
            || call(Syscall::Setresgid.raw(), a2(GID, GID, GID)) != Some(0)
        {
            return Err("cannot change the groups");
        }
        drop_to_unprivileged_uid()?;
        if ping_socket() != 0 {
            return Err("an unprivileged task with its group in the range was refused");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/ping_group",
    smoke_abi_ping_socket_needs_a_group_in_the_range
);

/// `ipv4_ping_group_range`: what is stored reads back, an upper bound below
/// the lower one means nobody, and bad values change nothing.
fn smoke_abi_ping_group_range_file() -> TestResult {
    from_the_default(|| {
        if sysctl_read()? != "1\t0\n" {
            return Err("the default is not the empty range");
        }
        if sysctl_write("0 4294967294\n") < 0 || sysctl_read()? != "0\t4294967294\n" {
            return Err("the range of all groups was not stored");
        }
        for bad in ["\n", "x 5\n", "5 4294967295\n", "-1 5\n"] {
            if sysctl_write(bad) != EINVAL {
                return Err("a bad range was not refused with EINVAL");
            }
        }
        if sysctl_read()? != "0\t4294967294\n" {
            return Err("a refused range was stored");
        }
        if sysctl_write("100\n") < 0 || sysctl_read()? != "100\t4294967294\n" {
            return Err("one number does not set the lower bound alone");
        }
        if sysctl_write("20 10\n") < 0 || sysctl_read()? != "1\t0\n" {
            return Err("bounds out of order do not mean nobody");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi/ping_group", smoke_abi_ping_group_range_file);

/// `net_ctl_set_ownership`: the file belongs to root of the user namespace that
/// owns the network namespace, which can set it without any authority over the
/// host. A descriptor stays with the namespace it was opened in.
#[cfg(feature = "container")]
fn smoke_abi_ping_group_range_belongs_to_the_namespaces_root() -> TestResult {
    from_the_default(|| {
        const CLONE_NEWUSER: u64 = 0x1000_0000;
        const CLONE_NEWNET: u64 = 0x4000_0000;
        const ID: u64 = 1000;
        let open = || call_open(FILE.as_ptr() as u64, O_WRONLY).unwrap_or(i64::MIN);
        let write = |fd: i64, text: &[u8]| {
            let args = a2(fd as u64, text.as_ptr() as u64, text.len() as u64);
            let written = call(Syscall::Write.raw(), args);
            let _ = call(Syscall::Close.raw(), a0(fd as u64));
            written
        };
        if call(Syscall::Setresgid.raw(), a2(ID, ID, ID)) != Some(0) {
            return Err("cannot change the group");
        }
        drop_to_unprivileged_uid()?;
        if call(Syscall::Unshare.raw(), a0(CLONE_NEWUSER)) != Some(0) {
            return Err("unshare(CLONE_NEWUSER) failed");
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
        if open() != EACCES || call_access(FILE.as_ptr() as u64, 2) != Some(EACCES) {
            return Err("a user namespace's root may set the value of the host's network");
        }
        if call(Syscall::Unshare.raw(), a0(CLONE_NEWNET)) != Some(0) {
            return Err("unshare(CLONE_NEWNET) failed");
        }
        if call_access(FILE.as_ptr() as u64, 2) != Some(0) {
            return Err("access(2) refuses the namespace's root");
        }
        let fd = open();
        if fd < 0 || write(fd, b"0 0\n") != Some(4) || ping_socket() != 0 {
            return Err("the namespace's root could not set the range");
        }
        let earlier = open();
        if earlier < 0 || call(Syscall::Unshare.raw(), a0(CLONE_NEWNET)) != Some(0) {
            return Err("a second unshare(CLONE_NEWNET) failed");
        }
        let _ = write(earlier, b"0 0\n");
        // `from_kgid_munged`: nobody is 1 to 0 of the host, which this user
        // namespace has no groups for.
        if sysctl_read()? != "65534\t65534\n" || ping_socket() != EACCES {
            return Err("a descriptor of another namespace changed this one");
        }
        if ping_group_range(0) != NO_PING_GROUPS {
            return Err("the writes reached the initial namespace");
        }
        Ok(())
    })
}
#[cfg(feature = "container")]
kernel_test_in!(
    "syscall_abi/ping_group",
    smoke_abi_ping_group_range_belongs_to_the_namespaces_root
);

/// The range belongs to the network namespace, and a new one starts with
/// nobody.
#[cfg(feature = "container")]
fn smoke_abi_ping_group_range_is_per_namespace() -> TestResult {
    from_the_default(|| {
        const CLONE_NEWNET: u64 = 0x4000_0000;
        if sysctl_write("0 0\n") < 0 {
            return Err("cannot set the range");
        }
        if call(Syscall::Unshare.raw(), a0(CLONE_NEWNET)) != Some(0) {
            return Err("unshare(CLONE_NEWNET) failed");
        }
        if sysctl_read()? != "1\t0\n" || ping_socket() != EACCES {
            return Err("a new namespace does not start with nobody");
        }
        if sysctl_write("0 5\n") < 0 || ping_socket() != 0 {
            return Err("the namespace does not go by its own range");
        }
        if ping_group_range(0) != (0, 0) {
            return Err("the write reached another namespace");
        }
        Ok(())
    })
}
#[cfg(feature = "container")]
kernel_test_in!(
    "syscall_abi/ping_group",
    smoke_abi_ping_group_range_is_per_namespace
);
