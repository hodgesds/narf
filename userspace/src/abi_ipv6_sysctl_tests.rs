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
const IPPROTO_IPV6: u64 = 41;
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

/// `getsockopt` of `name` at IPPROTO_IPV6 into `value`: what it answers.
fn ask(fd: u64, name: u64, value: &mut [u8]) -> i64 {
    let mut len = value.len() as u32;
    let args = SyscallArgs {
        arg0: fd,
        arg1: IPPROTO_IPV6,
        arg2: name,
        arg3: value.as_mut_ptr() as u64,
        arg4: core::ptr::from_mut(&mut len) as u64,
        ..Default::default()
    };
    let answer = call(Syscall::SocketGetSockOpt.raw(), args);
    answer.unwrap_or(i64::MIN)
}

/// `setsockopt` of `name` at IPPROTO_IPV6 to `value`, which the kernel may write to.
fn tell(fd: u64, name: u64, value: &mut [u8]) -> i64 {
    let at = value.as_mut_ptr() as u64;
    let args = a4(fd, IPPROTO_IPV6, name, at, value.len() as u64);
    call(Syscall::SocketSetSockOpt.raw(), args).unwrap_or(i64::MIN)
}

/// `ipv6_flowlabel_opt`: a program asks for a flow label and is told which it has, which
/// `/proc/net/ip6_flowlabel` lists. `flowlabel_consistency` keeps it from having those of its
/// peers, and `auto_flowlabels` says what `IPV6_AUTOFLOWLABEL` is until it is set.
fn smoke_abi_ipv6_flow_labels() -> TestResult {
    const MANAGER: u64 = 32;
    const AUTO: u64 = 70;
    const PUT: u8 = 1;
    const ANY: u8 = 255;
    const EPERM: i64 = -1;
    const ENOENT: i64 = -2;
    const EINVAL: i64 = -22;
    const ENOPROTOOPT: i64 = -92;
    // `struct in6_flowlabel_req` with `action`, `share` and `flags`.
    let request = |action: u8, share: u8, flags: u16| {
        let mut raw = [0u8; 32];
        raw[..2].copy_from_slice(&[0x20, 1]);
        (raw[20], raw[21]) = (action, share);
        raw[22..24].copy_from_slice(&flags.to_ne_bytes());
        raw
    };
    let socket = |kind: u64| {
        let fd = call(Syscall::SocketOpen.raw(), a2(AF_INET6.into(), kind, 0));
        fd.and_then(|fd| u64::try_from(fd).ok()).ok_or("no socket")
    };
    let try_all = |datagrams: u64, stream: u64| {
        let mut made = request(0, ANY, 1);
        if tell(datagrams, MANAGER, &mut made[..31]) != EINVAL {
            return Err("a request that is too short is taken");
        }
        if tell(datagrams, MANAGER, &mut made) != 0 || made[16..20] == [0; 4] {
            return Err("a program is not told which label it has");
        }
        let label = u32::from_be_bytes([made[16], made[17], made[18], made[19]]);
        let table = crate::flow_label_files::render(0);
        let line = format!("\n{label:05X} 255 0      1      6      ");
        if !core::str::from_utf8(&table).is_ok_and(|table| table.contains(&line)) {
            return Err("a label is not in /proc/net/ip6_flowlabel");
        }
        made[20] = PUT;
        let gone = [
            tell(datagrams, MANAGER, &mut made),
            tell(datagrams, MANAGER, &mut made),
        ];
        if gone != [0, -3] {
            return Err("a label is not given back once");
        }
        // `IPV6_FL_F_REFLECT`.
        let mut reflect = request(0, 0, 4);
        if tell(stream, MANAGER, &mut reflect) != EPERM {
            return Err("flowlabel_consistency lets a socket have the labels of its peers");
        }
        if ask(stream, MANAGER, &mut request(0, 0, 0)) != ENOENT {
            return Err("a socket has a label unasked");
        }
        if set("flowlabel_consistency", "0\n") != 2
            || tell(datagrams, MANAGER, &mut reflect) != ENOPROTOOPT
            || tell(stream, MANAGER, &mut reflect) != 0
            || ask(stream, MANAGER, &mut request(0, 0, 0)) != 0
        {
            return Err("a TCP socket cannot have the labels of its peers");
        }
        let mut auto = [0u8; 4];
        let asked = ask(stream, AUTO, &mut auto);
        if (asked, i32::from_ne_bytes(auto)) != (0, 1) {
            return Err("packets have no labels unasked");
        }
        if set("auto_flowlabels", "2\n") != 2 || ask(stream, AUTO, &mut auto) != 0 || auto != [0; 4]
        {
            return Err("auto_flowlabels does not say what IPV6_AUTOFLOWLABEL is");
        }
        Ok(())
    };
    with_setup(|| {
        let (datagrams, stream) = (socket(SOCK_DGRAM)?, socket(SOCK_STREAM)?);
        let outcome = try_all(datagrams, stream);
        let _ = set("flowlabel_consistency", "1\n");
        let _ = set("auto_flowlabels", "1\n");
        for fd in [datagrams, stream] {
            let _ = call(Syscall::Close.raw(), a0(fd));
        }
        outcome
    })
}
kernel_test_in!("syscall_abi/ipv6_sysctl", smoke_abi_ipv6_flow_labels);

/// The counter `name` in `/proc/net/snmp6`.
fn counter(name: &str) -> Option<u64> {
    let path = b"/proc/net/snmp6\0";
    let fd = u64::try_from(call_open(path.as_ptr() as u64, 0)?).ok()?;
    let mut text = alloc::vec![0u8; 16384];
    let mut len = 0;
    loop {
        let rest = &mut text[len..];
        let args = a2(fd, rest.as_mut_ptr() as u64, rest.len() as u64);
        match call(Syscall::Read.raw(), args) {
            Some(n @ 1..) => len += n as usize,
            _ => break,
        }
    }
    let _ = call(Syscall::Close.raw(), a0(fd));
    let text = core::str::from_utf8(&text[..len]).ok()?;
    let mut lines = text.lines().map(str::split_whitespace);
    let value = lines.find_map(|mut words| (words.next()? == name).then(|| words.next())?)?;
    value.parse().ok()
}

/// `udpv6_recvmsg`: a datagram counts as one that came in when a program has read it, and
/// not before.
fn smoke_abi_ipv6_datagrams_count_when_they_are_read() -> TestResult {
    const PORT: u16 = 31_977;
    const MSG_PEEK: u64 = 2;
    const NAMES: [&str; 3] = ["Udp6OutDatagrams", "Udp6InDatagrams", "Udp6NoPorts"];
    let to = |port: u16| {
        let mut addr = elsewhere(port);
        addr[8..24].copy_from_slice(&[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        addr
    };
    let steps = |fd: u64| {
        let addr = to(PORT);
        let args = a2(fd, addr.as_ptr() as u64, addr.len() as u64);
        if call(Syscall::SocketBind.raw(), args) != Some(0) {
            return Err("bind to ::1 failed");
        }
        let send = |port: u16| {
            let (addr, text) = (to(port), b"narf");
            let args = SyscallArgs {
                arg0: fd,
                arg1: text.as_ptr() as u64,
                arg2: text.len() as u64,
                arg3: 0,
                arg4: addr.as_ptr() as u64,
                arg5: addr.len() as u64,
            };
            call(Syscall::SocketSend.raw(), args) == Some(4)
        };
        let read = |flags: u64| {
            let mut text = [0u8; 8];
            let args = a4(fd, text.as_mut_ptr() as u64, text.len() as u64, flags, 0);
            call(Syscall::SocketRecv.raw(), args) == Some(4)
        };
        let start = NAMES.map(counter);
        // How many more they are since the start.
        let more = || {
            let mut more = [0; 3];
            for ((more, name), start) in more.iter_mut().zip(NAMES).zip(start) {
                *more = counter(name)?.checked_sub(start?)?;
            }
            Some(more)
        };
        if !send(PORT) || !read(MSG_PEEK) || more() != Some([1, 0, 0]) {
            return Err("a datagram that nobody has read is counted as one that came in");
        }
        if !read(0) || more() != Some([1, 1, 0]) {
            return Err("a datagram is not counted when it is read");
        }
        if !send(PORT + 1) || more() != Some([2, 1, 1]) {
            return Err("a datagram to a port that nobody has is not counted");
        }
        Ok(())
    };
    // The files of `/proc/net`, which are not there yet where only tests run.
    narf_filesystem::procfs::net::register_all();
    with_setup(|| {
        let args = a2(AF_INET6.into(), SOCK_DGRAM, 0);
        let fd = call(Syscall::SocketOpen.raw(), args).and_then(|fd| u64::try_from(fd).ok());
        let fd = fd.ok_or("no socket")?;
        let outcome = steps(fd);
        let _ = call(Syscall::Close.raw(), a0(fd));
        outcome
    })
}
kernel_test_in!(
    "syscall_abi/ipv6_sysctl",
    smoke_abi_ipv6_datagrams_count_when_they_are_read
);

/// `udpv6_sendmsg`, `__ip6_datagram_connect`, `tcp_v6_connect`: with `IPV6_FLOWINFO_SEND` an
/// address names the flow label, which has to be one of the socket's while somebody has one
/// for himself.
fn smoke_abi_ipv6_flowinfo_send() -> TestResult {
    const MANAGER: u64 = 32;
    const FLOWINFO_SEND: u64 = 33;
    const EXCLUSIVE: u8 = 1;
    const EINVAL: i64 = -22;
    const OWN: u32 = 0x1_2345;
    let to = |label: u32| {
        let mut addr = elsewhere(31_978);
        addr[4..8].copy_from_slice(&label.to_be_bytes());
        addr[8..24].copy_from_slice(&[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        addr
    };
    let connect = |fd: u64, label: u32| {
        let addr = to(label);
        let args = a2(fd, addr.as_ptr() as u64, addr.len() as u64);
        call(Syscall::SocketConnect.raw(), args)
    };
    let send = |fd: u64, label: u32| {
        let addr = to(label);
        let args = SyscallArgs {
            arg0: fd,
            arg1: b"narf".as_ptr() as u64,
            arg2: 4,
            arg4: addr.as_ptr() as u64,
            arg5: addr.len() as u64,
            ..SyscallArgs::default()
        };
        call(Syscall::SocketSend.raw(), args)
    };
    let steps = |fd: u64, stream: u64| {
        let mut request = [0u8; 32];
        request[..2].copy_from_slice(&[0x20, 1]);
        request[16..20].copy_from_slice(&OWN.to_be_bytes());
        request[21] = EXCLUSIVE;
        request[22..24].copy_from_slice(&1u16.to_ne_bytes());
        if tell(fd, MANAGER, &mut request) != 0 {
            return Err("a socket is refused a label");
        }
        if send(fd, OWN + 1) != Some(4) {
            return Err("a label in an address counts without IPV6_FLOWINFO_SEND");
        }
        for fd in [fd, stream] {
            if tell(fd, FLOWINFO_SEND, &mut 1i32.to_ne_bytes()) != 0 {
                return Err("IPV6_FLOWINFO_SEND is refused");
            }
        }
        if send(fd, OWN + 1) != Some(EINVAL) || send(fd, OWN) != Some(4) {
            return Err("a send goes by another label than those of its socket");
        }
        if connect(stream, OWN) != Some(EINVAL) || connect(fd, OWN + 1) != Some(EINVAL) {
            return Err("a connection has a label that is not its socket's");
        }
        let (mut name, mut len) = ([0u8; 28], 28u32);
        let args = a2(fd, name.as_mut_ptr() as u64, (&raw mut len) as u64);
        if connect(fd, OWN) != Some(0) || call(Syscall::SocketGetPeerName.raw(), args) != Some(0) {
            return Err("a socket cannot connect with its own label");
        }
        if name[4..8] != OWN.to_be_bytes() {
            return Err("the name of the peer does not have the label");
        }
        Ok(())
    };
    with_setup(|| {
        let open = |kind: u64| {
            let fd = call(Syscall::SocketOpen.raw(), a2(AF_INET6.into(), kind, 0));
            fd.and_then(|fd| u64::try_from(fd).ok()).ok_or("no socket")
        };
        let (fd, stream) = (open(SOCK_DGRAM)?, open(SOCK_STREAM)?);
        let outcome = steps(fd, stream);
        for fd in [fd, stream] {
            let _ = call(Syscall::Close.raw(), a0(fd));
        }
        // The label would stay for some seconds, and keep others from labels of theirs.
        narf_net::ipv6::flowlabel::__forget_unused_for_test(0);
        outcome
    })
}
kernel_test_in!("syscall_abi/ipv6_sysctl", smoke_abi_ipv6_flowinfo_send);
