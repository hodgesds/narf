// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source: net/core/sock.c (sk_setsockopt, SO_TXREHASH), net/ipv4/af_inet.c
// (inet_create), net/ipv6/ip6_output.c (ip6_autoflowlabel) of v7.4.
// Linux kernel credits: see LICENSES.md.

//! What sockets say of their transmit hash and their flow labels.

use super::*;

/// Write `value` to the file `path`, which ends with a zero.
fn write(path: &[u8], value: &str) -> Result<(), &'static str> {
    let fd = call_open(path.as_ptr() as u64, 1).filter(|fd| *fd >= 0);
    let fd = fd.ok_or("cannot open a file of the flow labels or the transmit hash")? as u64;
    let args = a2(fd, value.as_ptr() as u64, value.len() as u64);
    let written = call(Syscall::Write.raw(), args);
    sockopt_close(&[fd]);
    match written {
        Some(n) if n > 0 => Ok(()),
        _ => Err("a value was refused"),
    }
}

/// `inet_create`, `sk_setsockopt`: `net.core.txrehash` is what `SO_TXREHASH` of a new TCP
/// socket is, and what -1 sets.
fn smoke_abi_txrehash_follows_its_sysctl() -> TestResult {
    const TXREHASH: &[u8] = b"/proc/sys/net/core/txrehash\0";
    let get = |fd| sockopt_get_int(fd, SOL_SOCKET, so::SO_TXREHASH);
    let checks = || -> Result<(), &'static str> {
        let first = sockopt_socket(AF_INET6, SOCK_STREAM)?;
        write(TXREHASH, "0")?;
        let second = sockopt_socket(AF_INET, SOCK_STREAM)?;
        if (get(first)?, get(second)?) != (1, 0) {
            return Err("SO_TXREHASH of a new socket is not net.core.txrehash");
        }
        let set = |value| sockopt_set_int(first, SOL_SOCKET, so::SO_TXREHASH, value);
        if set(-1)? != 0 || get(first)? != 0 {
            return Err("SO_TXREHASH -1 does not take net.core.txrehash");
        }
        if set(1)? != 0 || get(first)? != 1 || set(2)? != EINVAL || set(-2)? != EINVAL {
            return Err("SO_TXREHASH takes other values than Linux");
        }
        sockopt_close(&[first, second]);
        Ok(())
    };
    with_setup(|| {
        let result = checks();
        write(TXREHASH, "1")?;
        result
    })
}
kernel_test_in!(
    "syscall_abi/dual-stack",
    smoke_abi_txrehash_follows_its_sysctl
);

/// `ip6_autoflowlabel`: `IPV6_AUTOFLOWLABEL` reads what `net.ipv6.auto_flowlabels` says until
/// the socket sets it.
fn smoke_abi_autoflowlabel_follows_its_sysctl() -> TestResult {
    const AUTO: &[u8] = b"/proc/sys/net/ipv6/auto_flowlabels\0";
    const IPV6_AUTOFLOWLABEL: u64 = 70;
    let get = |fd| sockopt_get_int(fd, so::IPPROTO_IPV6, IPV6_AUTOFLOWLABEL);
    let checks = || -> Result<(), &'static str> {
        let socket = sockopt_socket(AF_INET6, SOCK_STREAM)?;
        for (mode, on) in [("0", 0), ("1", 1), ("2", 0), ("3", 1)] {
            write(AUTO, mode)?;
            if get(socket)? != on {
                return Err("IPV6_AUTOFLOWLABEL does not say what net.ipv6.auto_flowlabels does");
            }
        }
        if write(AUTO, "4").is_ok() {
            return Err("net.ipv6.auto_flowlabels takes a mode that does not exist");
        }
        if sockopt_set_int(socket, so::IPPROTO_IPV6, IPV6_AUTOFLOWLABEL, 0)? != 0
            || get(socket)? != 0
        {
            return Err("IPV6_AUTOFLOWLABEL of the socket does not count");
        }
        sockopt_close(&[socket]);
        Ok(())
    };
    with_setup(|| {
        let result = checks();
        write(AUTO, "1")?;
        result
    })
}
kernel_test_in!(
    "syscall_abi/dual-stack",
    smoke_abi_autoflowlabel_follows_its_sysctl
);
