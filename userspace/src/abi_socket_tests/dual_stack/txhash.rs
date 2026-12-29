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

/// `ipv6_table_template`: `net.ipv6.flowlabel_reflect` takes 0 to 7. `__ip6_make_skb`: a
/// datagram within the host has the label of its flow, unless its socket wants none.
fn smoke_abi_datagrams_have_flow_labels() -> TestResult {
    const REFLECT: &[u8] = b"/proc/sys/net/ipv6/flowlabel_reflect\0";
    const IPV6_FLOWINFO: i32 = 11;
    const IPV6_AUTOFLOWLABEL: u64 = 70;
    const PORT: u16 = 46_387;
    with_setup(|| {
        write(REFLECT, "7")?;
        let refused = write(REFLECT, "8").is_err();
        write(REFLECT, "0")?;
        if !refused {
            return Err("net.ipv6.flowlabel_reflect takes 8");
        }
        let rx = bound(At::Inet6(LOOP6), SOCK_DGRAM, PORT)?;
        let tx = socket_for(At::Inet6(LOOP6), SOCK_DGRAM)?;
        if sockopt_set_int(rx, so::IPPROTO_IPV6, IPV6_FLOWINFO as u64, 1)? != 0 {
            return Err("IPV6_FLOWINFO was refused");
        }
        let to = sockaddr(At::Inet6(LOOP6), PORT);
        // The first word of the header without the version, 0 for no message of it.
        let label = || -> Result<u32, &'static str> {
            if send_to(tx, b"narf", &to, &[]) != Some(4) {
                return Err("a datagram was refused");
            }
            let got = receive(rx)?.ok_or("the datagram did not arrive")?;
            let word = got.control.iter().find(|c| c.1 == IPV6_FLOWINFO);
            let word = word.and_then(|c| c.2.first_chunk::<4>());
            Ok(word.map_or(0, |word| u32::from_be_bytes(*word)))
        };
        let (first, second) = (label()?, label()?);
        let off = sockopt_set_int(tx, so::IPPROTO_IPV6, IPV6_AUTOFLOWLABEL, 0)?;
        let without = label()?;
        sockopt_close(&[rx, tx]);
        if first == 0 || first != second {
            return Err("two datagrams of one flow do not have one label");
        }
        if off != 0 || without != 0 {
            return Err("IPV6_AUTOFLOWLABEL 0 does not turn the label off");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/dual-stack",
    smoke_abi_datagrams_have_flow_labels
);
