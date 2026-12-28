// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source: net/ipv6/af_inet6.c (__inet6_bind),
// net/ipv6/sysctl_net_ipv6.c.
// Linux kernel credits: see LICENSES.md.

//! Linux syscall ABI conformance — what `net.ipv6.*` means to sockets.

use alloc::format;
use alloc::vec::Vec;

use crate::abi_test_support::*;

const AF_INET6: u16 = 10;
const SOCK_STREAM: u64 = 1;
const SOCK_DGRAM: u64 = 2;
const O_WRONLY: u64 = 1;
const EADDRNOTAVAIL: i64 = -99;

/// Write `text` to `/proc/sys/net/ipv6/<name>`: its length, or the errno.
fn set(name: &str, text: &str) -> i64 {
    let path = format!("/proc/sys/net/ipv6/{name}\0");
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

/// `2001:db8:0:76::9`, port `port`, which no device here has.
fn elsewhere(port: u16) -> Vec<u8> {
    let mut addr = alloc::vec![0u8; 28];
    addr[..2].copy_from_slice(&AF_INET6.to_ne_bytes());
    addr[2..4].copy_from_slice(&port.to_be_bytes());
    addr[8..16].copy_from_slice(&[0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0x76]);
    addr[23] = 9;
    addr
}

/// What a bind of a new socket of type `kind` to an address that is not this host's
/// answers.
fn bind_elsewhere(kind: u64) -> Option<i64> {
    let fd = call(Syscall::SocketOpen.raw(), a2(AF_INET6.into(), kind, 0))?;
    let fd = u64::try_from(fd).ok()?;
    let addr = elsewhere(31_976);
    let args = a2(fd, addr.as_ptr() as u64, addr.len() as u64);
    let answer = call(Syscall::SocketBind.raw(), args);
    let _ = call(Syscall::Close.raw(), a0(fd));
    answer
}

/// `ipv6_can_nonlocal_bind`: with `net.ipv6.ip_nonlocal_bind`, a socket may be bound to an
/// address that this host has not.
fn smoke_abi_ipv6_nonlocal_bind() -> TestResult {
    with_setup(|| {
        let refused = [SOCK_STREAM, SOCK_DGRAM].map(bind_elsewhere);
        let written = set("ip_nonlocal_bind", "1\n");
        let taken = [SOCK_STREAM, SOCK_DGRAM].map(bind_elsewhere);
        let restored = set("ip_nonlocal_bind", "0\n");
        if written != 2 || restored != 2 {
            return Err("net.ipv6.ip_nonlocal_bind cannot be set");
        }
        if refused != [Some(EADDRNOTAVAIL); 2] {
            return Err("a bind to an address of nobody here is not EADDRNOTAVAIL");
        }
        if taken != [Some(0); 2] {
            return Err("ip_nonlocal_bind does not let a socket have any address");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi/ipv6_sysctl", smoke_abi_ipv6_nonlocal_bind);
