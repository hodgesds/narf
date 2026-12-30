// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source (v7.1-rc5): net/unix/af_unix.c (unix_create1,
// unix_stream_sendmsg, unix_dgram_sendmsg), mm/memcontrol.c
// Linux kernel credits: see LICENSES.md.

//! The memory of a queued AF_UNIX message is charged to the memory cgroup of
//! the task that sent it, that of a UDP datagram to the one of the socket it
//! waits at. What a program has the network keep is charged to its own, and so is
//! a new process.

use alloc::vec;
use core::sync::atomic::{AtomicU64, Ordering};

use narf_lib::sysctl::ipv4;
use narf_lib::tcb_arena::TcbArc;
use narf_memory::SockMemcg;
use narf_net::sk_mem::{ProtoMem, SkMem, TCP_MEM, UDP_MEM};

use crate::abi_test_support::*;
use crate::socket::{
    SockAddr, SockError, SocketFile, SocketOp, SocketOpResult, AF_INET, AF_INET6, AF_NETLINK,
    AF_UNIX, SOCK_DGRAM, SOCK_RAW, SOCK_SEQPACKET, SOCK_STREAM,
};

const GROUP: &[u8] = b"/sys/fs/cgroup/t_sockmem\0";
const CONTROL: &[u8] = b"/sys/fs/cgroup/cgroup.subtree_control\0";
const CURRENT: &[u8] = b"/sys/fs/cgroup/t_sockmem/memory.current\0";
const MAX: &[u8] = b"/sys/fs/cgroup/t_sockmem/memory.max\0";

fn check(ok: bool, msg: &'static str) -> Result<(), &'static str> {
    ok.then_some(()).ok_or(msg)
}

fn write_file(path: &[u8], text: &[u8]) -> Result<(), &'static str> {
    let fd = call_open(path.as_ptr() as u64, u64::from(crate::fd::O_WRONLY))
        .filter(|fd| *fd >= 0)
        .ok_or("opening a cgroup file for writing failed")?;
    let written = call(
        Syscall::Write.raw(),
        a2(fd as u64, text.as_ptr() as u64, text.len() as u64),
    );
    let _ = call(Syscall::Close.raw(), a0(fd as u64));
    check(
        written == Some(text.len() as i64),
        "writing a cgroup file failed",
    )
}

/// `memory.current` of the test cgroup, without what the CPUs keep of it.
fn current() -> Result<usize, &'static str> {
    narf_memory::kmem::__drain_for_test();
    let fd = call_open(CURRENT.as_ptr() as u64, u64::from(crate::fd::O_RDONLY))
        .filter(|fd| *fd >= 0)
        .ok_or("opening memory.current failed")?;
    let mut buf = [0u8; 32];
    let read = call(
        Syscall::Read.raw(),
        a2(fd as u64, buf.as_mut_ptr() as u64, buf.len() as u64),
    );
    let _ = call(Syscall::Close.raw(), a0(fd as u64));
    let len = read
        .filter(|len| *len > 0)
        .ok_or("reading memory.current failed")? as usize;
    core::str::from_utf8(&buf[..len])
        .ok()
        .and_then(|text| text.trim().parse().ok())
        .ok_or("memory.current did not hold a number")
}

/// Send as the task in the test cgroup. All else here is done by no task.
fn send(
    socket: &TcbArc<SocketFile>,
    buf: &[u8],
    addr: Option<&SockAddr>,
) -> Result<u64, SockError> {
    narf_memory::install_cgroup_pid_provider(|| Some(FAKE_TASK));
    let sent = socket.dispatch_op(SocketOp::Send {
        buf,
        flags: 0,
        addr: addr.cloned(),
    });
    narf_memory::install_cgroup_pid_provider(|| None);
    match sent {
        SocketOpResult::Ok(n) => Ok(n),
        SocketOpResult::Err(error) => Err(error),
        _ => Err(SockError::InvalidArg),
    }
}

fn receive(socket: &TcbArc<SocketFile>, buf: &mut [u8]) -> Result<usize, SockError> {
    match socket.dispatch_op(SocketOp::Recv { buf, flags: 0 }) {
        SocketOpResult::Received { n, .. } => Ok(n),
        SocketOpResult::Err(error) => Err(error),
        _ => Err(SockError::InvalidArg),
    }
}

/// `from` sends to `to`: charged while it waits, given back when it is
/// received, and refused with nothing queued when the cgroup has no memory.
fn charged_while_queued(
    from: &TcbArc<SocketFile>,
    to: &TcbArc<SocketFile>,
    addr: Option<&SockAddr>,
) -> Result<(), &'static str> {
    const LEN: usize = 10_000;
    // What a pair may keep for the next message.
    const KEPT: usize = 8192;
    let before = current()?;
    let mut buf = vec![0x5au8; LEN];
    check(
        send(from, &buf, addr).ok() == Some(LEN as u64),
        "a message was not sent below memory.max",
    )?;
    check(
        current()? >= before + LEN,
        "a queued message is not charged to the cgroup of its sender",
    )?;
    check(
        receive(to, &mut buf).ok() == Some(LEN),
        "the message was not received whole",
    )?;
    let after = current()?;
    check(
        after <= before + KEPT,
        "a received message is still charged to the cgroup",
    )?;
    write_file(MAX, b"0")?;
    let refused = send(from, &buf, addr);
    write_file(MAX, b"max")?;
    check(
        refused == Err(SockError::NoBufs),
        "a message past memory.max is not ENOBUFS",
    )?;
    check(
        receive(to, &mut buf) == Err(SockError::WouldBlock) && current()? == after,
        "a refused message was queued or stayed charged",
    )
}

fn unix_messages() -> Result<(), &'static str> {
    let before = current()?;
    for kind in [SOCK_STREAM, SOCK_SEQPACKET, SOCK_DGRAM] {
        let (a, b) = SocketFile::unix_pair(kind);
        charged_while_queued(&a, &b, None)?;
        // What nobody receives goes with the sockets.
        check(send(&a, b"x", None) == Ok(1), "a small message failed")?;
        drop((a, b));
        check(
            current()? == before,
            "a closed pair stayed charged to the cgroup",
        )?;
    }

    // A stream sends as much as there is memory for.
    let (a, b) = SocketFile::unix_pair(SOCK_STREAM);
    write_file(MAX, b"65536")?;
    let sent = send(&a, &vec![0u8; 100_000], None);
    write_file(MAX, b"max")?;
    check(
        matches!(sent, Ok(1..=65_536)),
        "a stream did not send what memory.max has room for",
    )?;
    drop((a, b));

    let receiver = SocketFile::new(AF_UNIX, SOCK_DGRAM);
    let addr = SockAddr {
        family: AF_UNIX,
        body: b"\0narf-test-dgram-memory".to_vec(),
    };
    check(
        matches!(
            receiver.dispatch_op(SocketOp::Bind { addr: addr.clone() }),
            SocketOpResult::Ok(0)
        ),
        "could not bind the receiver",
    )?;
    let sender = SocketFile::new(AF_UNIX, SOCK_DGRAM);
    let outcome = charged_while_queued(&sender, &receiver, Some(&addr));
    receiver.unregister();
    outcome?;
    check(
        current()? == before,
        "a datagram stayed charged to the cgroup",
    )
}

/// `GFP_KERNEL_ACCOUNT` of an AF_UNIX socket: what its messages take is charged
/// to the cgroup of the sender until they are received, whoever does that, and
/// a send that the cgroup has no memory for is -ENOBUFS.
fn smoke_unix_messages_are_charged_to_the_senders_cgroup() -> TestResult {
    in_test_group(unix_messages)
}
kernel_test_in!(
    "userspace/socket",
    smoke_unix_messages_are_charged_to_the_senders_cgroup
);

/// The `sock` line of the test cgroup's `memory.stat`.
fn sock_stat() -> Result<usize, &'static str> {
    stat("sock")
}

/// The line `key` of the test cgroup's `memory.stat`.
fn stat(key: &str) -> Result<usize, &'static str> {
    const STAT: &[u8] = b"/sys/fs/cgroup/t_sockmem/memory.stat\0";
    let fd = call_open(STAT.as_ptr() as u64, u64::from(crate::fd::O_RDONLY))
        .filter(|fd| *fd >= 0)
        .ok_or("opening memory.stat failed")?;
    let mut buf = vec![0u8; 4096];
    let read = call(
        Syscall::Read.raw(),
        a2(fd as u64, buf.as_mut_ptr() as u64, buf.len() as u64),
    );
    let _ = call(Syscall::Close.raw(), a0(fd as u64));
    let len = read
        .filter(|len| *len > 0)
        .ok_or("reading memory.stat failed")? as usize;
    core::str::from_utf8(&buf[..len])
        .ok()
        .and_then(|text| {
            text.lines()
                .find_map(|line| line.strip_prefix(key)?.strip_prefix(' '))
        })
        .and_then(|bytes| bytes.parse().ok())
        .ok_or("memory.stat has no such line")
}

/// Make a socket as the task in the test cgroup.
fn open_socket(domain: u16, kind: u32) -> TcbArc<SocketFile> {
    narf_memory::install_cgroup_pid_provider(|| Some(FAKE_TASK));
    let socket = SocketFile::new(domain, kind);
    narf_memory::install_cgroup_pid_provider(|| None);
    socket
}

/// Run `f` while all sockets of `proto` hold more than the last of its `limits`.
fn without_memory<T>(
    proto: &'static ProtoMem,
    limits: &[AtomicU64; 3],
    f: impl FnOnce() -> T,
) -> T {
    // More pages than a CPU gathers before it counts them.
    let mut others = SkMem::new(proto, 0, SockMemcg::default());
    others.hold_anyway(1024 * 4096);
    let kept = limits
        .each_ref()
        .map(|limit| limit.swap(1, Ordering::Relaxed));
    let result = f();
    for (limit, pages) in limits.iter().zip(kept) {
        limit.store(pages, Ordering::Relaxed);
    }
    result
}

fn udp_datagrams(domain: u16) -> Result<(), &'static str> {
    use narf_net::sk_mem::mib_in;
    const LEN: usize = 10_000;
    const PORT: u16 = 41_990;
    // `sockaddr_in` and `sockaddr_in6` without the family.
    let mut body = vec![0u8; if domain == AF_INET { 14 } else { 26 }];
    body[..2].copy_from_slice(&PORT.to_be_bytes());
    if domain == AF_INET {
        body[2..6].copy_from_slice(&[127, 0, 0, 1]);
    } else {
        body[21] = 1;
    }
    let addr = SockAddr {
        family: domain,
        body,
    };
    let receiver = open_socket(domain, SOCK_DGRAM);
    let outcome = (|| {
        check(
            matches!(
                receiver.dispatch_op(SocketOp::Bind { addr: addr.clone() }),
                SocketOpResult::Ok(0)
            ),
            "could not bind the receiver",
        )?;
        let sender = SocketFile::new(domain, SOCK_DGRAM);
        let mut buf = vec![0x5au8; LEN];
        let sent = send(&sender, &buf, Some(&addr));
        check(sent == Ok(LEN as u64), "a datagram was not sent")?;
        check(
            sock_stat()? >= LEN && current()? >= LEN,
            "a waiting datagram is not charged to the cgroup of its receiver",
        )?;
        check(
            receive(&receiver, &mut buf) == Ok(LEN) && sock_stat()? <= 4096,
            "a datagram that was received is still charged",
        )?;
        // What has arrived is charged past the limit.
        write_file(MAX, b"4096")?;
        let sent = send(&sender, &buf, Some(&addr));
        let held = sock_stat();
        let received = receive(&receiver, &mut buf);
        write_file(MAX, b"max")?;
        check(
            sent == Ok(LEN as u64) && held? >= LEN && received == Ok(LEN),
            "a datagram that arrived was dropped at memory.max",
        )?;
        let drops = || {
            let mib = mib_in(receiver.net_ns_id());
            if domain == AF_INET {
                mib.udp4.mem
            } else {
                mib.udp6.mem
            }
        };
        let before = drops();
        let sent = without_memory(&UDP_MEM, &ipv4::UDP_MEM, || {
            send(&sender, &buf, Some(&addr))
        });
        let count = drops() - before;
        sender.unregister();
        check(
            sent == Ok(LEN as u64) && count == 1,
            "a datagram without memory is not dropped as a MemErrors",
        )?;
        check(
            receive(&receiver, &mut buf) == Err(SockError::WouldBlock),
            "a datagram was queued past udp_mem[2]",
        )
    })();
    receiver.unregister();
    drop(receiver);
    outcome?;
    check(sock_stat()? == 0, "a closed socket is still charged")?;
    // Takes back what the CPUs keep for sockets.
    write_file(MAX, b"0")?;
    write_file(MAX, b"max")?;
    check(current()? == 0, "a closed socket stayed charged")
}

/// What waits at a UDP socket is charged to the cgroup of the task that made
/// it, as `sock`, whoever sent it, also past `memory.max`. Past `udp_mem[2]` it
/// is dropped and counted, and its sender hears nothing.
fn smoke_udp_datagrams_are_charged_to_the_receivers_cgroup() -> TestResult {
    in_test_group(|| {
        udp_datagrams(AF_INET)?;
        udp_datagrams(AF_INET6)
    })
}
kernel_test_in!(
    "userspace/socket",
    smoke_udp_datagrams_are_charged_to_the_receivers_cgroup
);

fn done(result: SocketOpResult) -> bool {
    matches!(result, SocketOpResult::Ok(0))
}

fn tcp_loopback() -> Result<(), &'static str> {
    const LEN: usize = 20_000;
    let addr = SockAddr {
        family: AF_INET,
        body: {
            let mut body = vec![0u8; 14];
            body[..2].copy_from_slice(&41_991u16.to_be_bytes());
            body[2..6].copy_from_slice(&[127, 0, 0, 1]);
            body
        },
    };
    let listener = SocketFile::new(AF_INET, SOCK_STREAM);
    let client = SocketFile::new(AF_INET, SOCK_STREAM);
    let outcome = (|| {
        check(
            done(listener.dispatch_op(SocketOp::Bind { addr: addr.clone() }))
                && done(listener.dispatch_op(SocketOp::Listen { backlog: 1 }))
                && done(client.dispatch_op(SocketOp::Connect { addr: addr.clone() })),
            "could not set a loopback connection up",
        )?;
        let mut buf = vec![0x5au8; LEN];
        check(
            send(&client, &buf[..100], None) == Ok(100) && sock_stat()? == 0,
            "a connection that nobody has accepted is charged",
        )?;
        narf_memory::install_cgroup_pid_provider(|| Some(FAKE_TASK));
        let accepted = listener.dispatch_op(SocketOp::Accept);
        narf_memory::install_cgroup_pid_provider(|| None);
        let SocketOpResult::Accepted { socket: server, .. } = accepted else {
            return Err("could not accept the connection");
        };
        check(
            sock_stat()? == 4096,
            "what an accepted connection holds is not charged to who accepts it",
        )?;
        check(
            send(&client, &buf, None) == Ok(LEN as u64) && sock_stat()? >= LEN,
            "waiting data is not charged to the cgroup of its reader",
        )?;
        check(
            receive(&server, &mut buf) == Ok(LEN) && receive(&server, &mut buf) == Ok(100),
            "the data was not received",
        )?;
        check(sock_stat()? <= 4096, "data that was read is still charged")?;
        // What has arrived is charged past the limit.
        write_file(MAX, b"4096")?;
        let sent = send(&client, &buf, None);
        let received = receive(&server, &mut buf);
        write_file(MAX, b"max")?;
        check(
            sent == Ok(LEN as u64) && received == Ok(LEN),
            "a stream stopped at the memory.max of its reader",
        )?;
        // Without memory a page at a time goes through.
        let mut read = vec![0u8; LEN];
        let (first, second, some, third) = without_memory(&TCP_MEM, &ipv4::TCP_MEM, || {
            (
                send(&client, &buf, None),
                send(&client, &buf, None),
                receive(&server, &mut read),
                send(&client, &buf, None),
            )
        });
        check(
            matches!(first, Ok(1..=4096))
                && second == Err(SockError::WouldBlock)
                && first == some.map(|n| n as u64)
                && matches!(third, Ok(1..=4096)),
            "a stream went on past tcp_mem[2], or stood still",
        )
    })();
    client.unregister();
    listener.unregister();
    drop((client, listener));
    outcome?;
    check(sock_stat()? == 0, "a closed connection is still charged")
}

/// What waits in a loopback TCP connection is charged to the cgroup of the task
/// that accepted the end that reads it, and stops at `tcp_mem[2]`.
fn smoke_tcp_loopback_is_charged_to_the_accepters_cgroup() -> TestResult {
    in_test_group(tcp_loopback)
}
kernel_test_in!(
    "userspace/socket",
    smoke_tcp_loopback_is_charged_to_the_accepters_cgroup
);

/// Run `f` as the task in the test cgroup.
fn as_member<T>(f: impl FnOnce() -> T) -> T {
    narf_memory::install_cgroup_pid_provider(|| Some(FAKE_TASK));
    let result = f();
    narf_memory::install_cgroup_pid_provider(|| None);
    result
}

/// A netlink message with an acknowledgement.
#[cfg(feature = "container")]
fn netlink_message(
    kind: u16,
    makes: bool,
    fixed: &[u8],
    attrs: &[(u16, &[u8])],
) -> alloc::vec::Vec<u8> {
    // NLM_F_REQUEST and NLM_F_ACK, and for what makes something NLM_F_EXCL and
    // NLM_F_CREATE.
    let flags: u16 = if makes { 0x605 } else { 5 };
    let mut message = vec![0u8; 16];
    message[4..6].copy_from_slice(&kind.to_ne_bytes());
    message[6..8].copy_from_slice(&flags.to_ne_bytes());
    message.extend_from_slice(fixed);
    for (kind, value) in attrs {
        message.extend_from_slice(&(value.len() as u16 + 4).to_ne_bytes());
        message.extend_from_slice(&kind.to_ne_bytes());
        message.extend_from_slice(value);
        message.resize(message.len().next_multiple_of(4), 0);
    }
    let len = message.len() as u32;
    message[..4].copy_from_slice(&len.to_ne_bytes());
    message
}

/// The errno in the last of `replies`, 0 or negative.
#[cfg(feature = "container")]
fn acknowledged(replies: Result<alloc::vec::Vec<alloc::vec::Vec<u8>>, ()>) -> i32 {
    replies
        .ok()
        .and_then(|replies| <[u8; 4]>::try_from(replies.last()?.get(16..20)?).ok())
        .map_or(i32::MIN, i32::from_ne_bytes)
}

/// The answer to one rtnetlink request in namespace `net` by the task in the
/// test cgroup, which administers it.
#[cfg(feature = "container")]
fn rtnetlink(net: u64, kind: u16, fixed: &[u8], attrs: &[(u16, &[u8])]) -> i32 {
    // The kinds of what makes something are multiples of four.
    let message = netlink_message(kind, kind % 4 == 0, fixed, attrs);
    let options = narf_net::netlink_route::ReplyOptions {
        net_admin: true,
        ..Default::default()
    };
    acknowledged(as_member(|| {
        narf_net::netlink_route::build_replies_with_options_in(net, &message, None, options)
    }))
}

/// `make` makes `what`, which is charged, `unmake` gives it back, and `make` is
/// `refused` when there is no memory for it.
#[cfg(feature = "container")]
fn charged_while_kept(
    what: &str,
    make: impl Fn() -> i32,
    unmake: impl Fn() -> i32,
    refused: i32,
) -> Result<(), &'static str> {
    // The verdict of a test is a `&'static str`; one that fails is said once.
    let fail = |why: core::fmt::Arguments<'_>| -> Result<(), &'static str> {
        let message: &'static str = alloc::format!("{what}: {why}").leak();
        Err(message)
    };
    // In bytes. An object that finds room in a page that is charged already does not
    // change `memory.current`.
    let held = || stat("slab_unreclaimable");
    let before = held()?;
    let made = make();
    if made != 0 {
        return fail(format_args!("could not be made, {made}"));
    }
    let with = held()?;
    if with <= before {
        return fail(format_args!("not charged, {before} bytes and then {with}"));
    }
    let unmade = unmake();
    if unmade != 0 {
        return fail(format_args!("could not be taken away, {unmade}"));
    }
    let after = held()?;
    if after != before {
        return fail(format_args!(
            "stayed charged, {before} bytes and then {after}"
        ));
    }
    // No CPU has anything ready for the cgroup now, so that an object needs a page.
    let pages = current()?;
    write_file(MAX, alloc::format!("{pages}").as_bytes())?;
    let answer = make();
    write_file(MAX, b"max")?;
    if answer != refused {
        return fail(format_args!("past memory.max {answer} and not {refused}"));
    }
    let after = held()?;
    if after != before || current()? != pages {
        return fail(format_args!(
            "refused and charged, {before} bytes and then {after}"
        ));
    }
    Ok(())
}

#[cfg(feature = "container")]
fn network_objects() -> Result<(), &'static str> {
    use crate::namespaces::NetNamespace;
    const RTM_NEWLINK: u16 = 16;
    const RTM_DELLINK: u16 = 17;
    const RTM_SETLINK: u16 = 19;
    const RTM_NEWADDR: u16 = 20;
    const RTM_DELADDR: u16 = 21;
    const RTM_NEWROUTE: u16 = 24;
    const RTM_DELROUTE: u16 = 25;
    const RTM_NEWRULE: u16 = 32;
    const RTM_DELRULE: u16 = 33;
    const ENOBUFS: i32 = -105;
    const ENOMEM: i32 = -12;
    const NAME: (u16, &[u8]) = (3, b"memdummy0\0");
    // With the IFLA_INFO_KIND "dummy".
    const LINKINFO: (u16, &[u8]) = (18, b"\x09\0\x01\0dummy");
    let before = current()?;
    let memory = as_member(NetNamespace::memory).ok_or("no memory for a namespace")?;
    let namespace = NetNamespace::new_with_loopback_in(None, memory);
    check(
        current()? >= before + narf_net::NETWORK_NAMESPACE_MEMORY,
        "a network namespace is not charged",
    )?;
    let net = namespace.id();
    let ask = |kind: u16, fixed: &[u8], attrs: &[(u16, &[u8])]| rtnetlink(net, kind, fixed, attrs);

    // `struct ifinfomsg`.
    let link = [NAME, LINKINFO];
    let add_link = || ask(RTM_NEWLINK, &[0; 16], &link);
    let del_link = || ask(RTM_DELLINK, &[0; 16], &[NAME]);
    charged_while_kept("a device", add_link, del_link, ENOMEM)?;

    // `struct fib_rule_hdr` with FR_ACT_TO_TBL; FRA_PRIORITY and FRA_FWMARK.
    let rule = [2, 0, 0, 0, 100, 0, 0, 1, 0, 0, 0, 0];
    let which: [(u16, &[u8]); 2] = [(6, &[7, 0, 0, 0]), (10, &[9, 0, 0, 0])];
    let add_rule = || ask(RTM_NEWRULE, &rule, &which);
    let del_rule = || ask(RTM_DELRULE, &rule, &which);
    charged_while_kept("a rule", add_rule, del_rule, ENOMEM)?;

    check(add_link() == 0, "no device")?;
    let ifindex = narf_net::iface::ifindex_of("memdummy0")
        .ok_or("no device")?
        .to_ne_bytes();
    // `struct ifaddrmsg`; IFA_LOCAL.
    let mut on = [2, 24, 0, 0, 0, 0, 0, 0];
    on[4..].copy_from_slice(&ifindex);
    let addr4: [(u16, &[u8]); 1] = [(2, &[10, 73, 1, 2])];
    let add_addr = || ask(RTM_NEWADDR, &on, &addr4);
    let del_addr = || ask(RTM_DELADDR, &on, &addr4);
    charged_while_kept("an IPv4 address", add_addr, del_addr, ENOBUFS)?;
    on[..2].copy_from_slice(&[10, 64]);
    let ip6 = [0x20, 1, 0xd, 0xb8, 7, 3, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2];
    let addr6: [(u16, &[u8]); 1] = [(2, &ip6)];
    let add_addr = || ask(RTM_NEWADDR, &on, &addr6);
    let del_addr = || ask(RTM_DELADDR, &on, &addr6);
    charged_while_kept("an IPv6 address", add_addr, del_addr, ENOBUFS)?;

    // `struct rtmsg` for the main table, on the link; RTA_DST and RTA_OIF.
    let up = {
        let mut up = [0u8; 16];
        up[4..8].copy_from_slice(&ifindex);
        up[8] = 1;
        up[12] = 1;
        up
    };
    check(ask(RTM_SETLINK, &up, &[]) == 0, "the device is not up")?;
    let route = |family: u8, len: u8| [family, len, 0, 0, 254, 4, 253, 1, 0, 0, 0, 0];
    let to4: [(u16, &[u8]); 2] = [(1, &[10, 74, 0, 0]), (4, &ifindex)];
    let add_route = || ask(RTM_NEWROUTE, &route(2, 16), &to4);
    let del_route = || ask(RTM_DELROUTE, &route(2, 16), &to4);
    charged_while_kept("an IPv4 route", add_route, del_route, ENOBUFS)?;
    let net6 = [0x20, 1, 0xd, 0xb8, 7, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    let to6: [(u16, &[u8]); 2] = [(1, &net6), (4, &ifindex)];
    let add_route = || ask(RTM_NEWROUTE, &route(10, 64), &to6);
    let del_route = || ask(RTM_DELROUTE, &route(10, 64), &to6);
    charged_while_kept("an IPv6 route", add_route, del_route, ENOMEM)?;

    // What is left goes with the namespace.
    check(
        add_route() == 0 && add_rule() == 0,
        "could not make the objects again",
    )?;
    check(del_link() == 0, "could not take the device away")?;
    drop(namespace);
    check(
        current()? == before,
        "a namespace that ended is still charged",
    )
}

/// `GFP_KERNEL_ACCOUNT` and `SLAB_ACCOUNT`: a network namespace and the devices,
/// addresses, routes and rules in it are charged to the cgroup of the task that
/// makes them for as long as they are there, and refused with Linux's errno when
/// it has no memory.
#[cfg(feature = "container")]
fn smoke_network_configuration_is_charged_to_its_makers_cgroup() -> TestResult {
    in_test_group(network_objects)
}
#[cfg(feature = "container")]
kernel_test_in!(
    "userspace/socket",
    smoke_network_configuration_is_charged_to_its_makers_cgroup
);

fn socket_objects() -> Result<(), &'static str> {
    let before = current()?;
    let open = |domain: u16| {
        as_member(|| {
            let args = a2(u64::from(domain), u64::from(SOCK_DGRAM), 0);
            call(Syscall::SocketOpen.raw(), args)
        })
        .ok_or("no answer to socket")
    };
    for (domain, refused) in [(AF_UNIX, -12), (AF_INET, -12), (AF_INET6, -105)] {
        let fd = open(domain)?;
        let held = current()?;
        let _ = call(Syscall::Close.raw(), a0(fd as u64));
        check(
            fd >= 0 && held >= before + size_of::<SocketFile>(),
            "an open socket is not charged",
        )?;
        check(current()? == before, "a closed socket stayed charged")?;
        write_file(MAX, b"0")?;
        let answer = open(domain)?;
        write_file(MAX, b"max")?;
        check(answer == refused, "a socket past memory.max was made")?;
    }
    Ok(())
}

/// `SLAB_ACCOUNT` of the socket slabs: a socket is charged to the cgroup of the
/// task that opens it until it is closed.
fn smoke_sockets_are_charged_to_their_openers_cgroup() -> TestResult {
    in_test_group(socket_objects)
}
kernel_test_in!(
    "userspace/socket",
    smoke_sockets_are_charged_to_their_openers_cgroup
);

fn epoll_watches() -> Result<(), &'static str> {
    const EPOLL_CTL_ADD: u64 = 1;
    const EPOLL_CTL_DEL: u64 = 2;
    let epoll = call(Syscall::EpollCreate.raw(), a0(0)).ok_or("no epoll")?;
    let args = a2(u64::from(AF_UNIX), u64::from(SOCK_DGRAM), 0);
    let socket = call(Syscall::SocketOpen.raw(), args).ok_or("no socket")?;
    // `struct epoll_event` with EPOLLIN.
    let mut event = [0u8; 16];
    event[0] = 1;
    let ctl = |op: u64| {
        as_member(|| {
            let event = event.as_ptr() as u64;
            let args = a3(epoll as u64, op, socket as u64, event);
            call(Syscall::EpollCtl.raw(), args)
        })
    };
    let outcome = (|| {
        let before = current()?;
        // In bytes: `memory.current` is in whole pages.
        let slab = stat("slab_unreclaimable")?;
        check(ctl(EPOLL_CTL_ADD) == Some(0), "could not add a watch")?;
        check(stat("slab_unreclaimable")? > slab, "a watch is not charged")?;
        check(ctl(EPOLL_CTL_DEL) == Some(0), "could not delete a watch")?;
        check(
            stat("slab_unreclaimable")? == slab && current()? == before,
            "a deleted watch stayed charged",
        )?;
        write_file(MAX, b"0")?;
        let answer = ctl(EPOLL_CTL_ADD);
        write_file(MAX, b"max")?;
        check(answer == Some(-12), "a watch past memory.max was made")
    })();
    let _ = call(Syscall::Close.raw(), a0(socket as u64));
    let _ = call(Syscall::Close.raw(), a0(epoll as u64));
    outcome
}

/// `SLAB_ACCOUNT` of the watches of an epoll: each is charged to the cgroup of
/// the task that adds it until it is deleted.
fn smoke_epoll_watches_are_charged_to_their_makers_cgroup() -> TestResult {
    in_test_group(epoll_watches)
}
kernel_test_in!(
    "userspace/socket",
    smoke_epoll_watches_are_charged_to_their_makers_cgroup
);

/// A number of the `cgroup.stat` of the root.
fn root_stat(key: &str) -> Result<u64, &'static str> {
    const STAT: &[u8] = b"/sys/fs/cgroup/cgroup.stat\0";
    let fd = call_open(STAT.as_ptr() as u64, u64::from(crate::fd::O_RDONLY))
        .filter(|fd| *fd >= 0)
        .ok_or("opening cgroup.stat failed")?;
    let mut buf = [0u8; 1024];
    let read = call(
        Syscall::Read.raw(),
        a2(fd as u64, buf.as_mut_ptr() as u64, buf.len() as u64),
    );
    let _ = call(Syscall::Close.raw(), a0(fd as u64));
    let len = read
        .filter(|len| *len > 0)
        .ok_or("reading cgroup.stat failed")? as usize;
    let text = core::str::from_utf8(&buf[..len]).map_err(|_| "cgroup.stat is not text")?;
    let line = (text.lines()).find_map(|line| line.strip_prefix(key)?.strip_prefix(' '));
    line.and_then(|number| number.parse().ok())
        .ok_or("cgroup.stat lacks a number")
}

/// A socket keeps the cgroup of the task that made it from being gone after `rmdir`,
/// whatever its family and with no controller on, until it is closed; and a connection
/// that comes in keeps that of its listener (`cgroup_sk_alloc`, `cgroup_sk_clone`).
fn smoke_socket_keeps_its_cgroup_dying() -> TestResult {
    use narf_filesystem::cgroupfs::{attach_by_path, task_exited, task_released};
    const GROUP: &[u8] = b"/sys/fs/cgroup/t_sockdying\0";
    const DYING: &str = "nr_dying_descendants";

    let leave = || {
        task_exited(FAKE_TASK);
        task_released(FAKE_TASK);
    };
    with_setup(|| {
        for (domain, kind) in [
            (AF_UNIX, SOCK_DGRAM),
            (AF_NETLINK, SOCK_RAW),
            (AF_INET, SOCK_DGRAM),
            (AF_INET, SOCK_STREAM),
        ] {
            leave();
            let _ = call_rmdir(GROUP.as_ptr() as u64);
            check(
                call_mkdir(GROUP.as_ptr() as u64, 0o755) == Some(0),
                "mkdir of the test cgroup failed",
            )?;
            let placed = attach_by_path("/t_sockdying", FAKE_TASK);
            let mut socket = SocketFile::new(domain, kind);
            leave();
            let before = root_stat(DYING);
            let removed = call_rmdir(GROUP.as_ptr() as u64);
            check(
                placed.is_ok() && removed == Some(0),
                "a cgroup with a socket cannot be removed",
            )?;
            let before = before?;
            check(
                root_stat(DYING)? == before + 1,
                "a removed cgroup with a socket is not dying",
            )?;
            if kind == SOCK_STREAM {
                // Made by a task of the root now.
                let child = SocketFile::new(domain, kind);
                child.inherit_cgroup(&socket);
                socket = child;
                check(
                    root_stat(DYING)? == before + 1,
                    "a connection does not keep the cgroup of its listener",
                )?;
            }
            drop(socket);
            check(
                root_stat(DYING)? == before,
                "a removed cgroup is dying without a socket",
            )?;
        }
        Ok(())
    })
}
kernel_test_in!("userspace/socket", smoke_socket_keeps_its_cgroup_dying);

fn new_tasks() -> Result<(), &'static str> {
    const SIGCHLD: u64 = 17;
    const ENOMEM: i64 = -12;
    // Without one there is nothing to copy, which is ENOMEM as well.
    install_test_address_space()?;
    let before = current()?;
    write_file(MAX, b"0")?;
    // The generic system call table has no `fork`.
    #[cfg(target_arch = "x86_64")]
    let forked = as_member(|| call(Syscall::Fork.raw(), a0(0)));
    let cloned = as_member(|| call(Syscall::Clone.raw(), a1(SIGCHLD, 0)));
    write_file(MAX, b"max")?;
    // The reclaim that these asked for finds room.
    narf_memory::memcg::__run_requests_for_test();
    #[cfg(target_arch = "x86_64")]
    check(
        forked == Some(ENOMEM),
        "fork made a process past memory.max, or failed with another errno",
    )?;
    check(
        cloned == Some(ENOMEM),
        "clone made a process past memory.max, or failed with another errno",
    )?;
    check(
        current()? == before,
        "a refused process left a charge behind",
    )
}

/// `memcg_charge_kernel_stack`: the cgroup of the parent pays for the kernel stack of a new
/// process, so that there is none without memory for it.
fn smoke_new_task_is_charged_to_its_makers_cgroup() -> TestResult {
    in_test_group(new_tasks)
}
kernel_test_in!(
    "userspace/socket",
    smoke_new_task_is_charged_to_its_makers_cgroup
);

/// `path` can be opened by the task in the test cgroup only with room below `memory.max`,
/// and is charged for as long as it is open.
fn open_files() -> Result<(), &'static str> {
    const ENOMEM: i64 = -12;
    let open = || {
        as_member(|| call_open(MAX.as_ptr() as u64, u64::from(crate::fd::O_RDONLY)))
            .ok_or("open gave no result")
    };
    let close = |fd: i64| call(Syscall::Close.raw(), a0(fd as u64)) == Some(0);
    // What it finds on the way may stay in the caches.
    let first = open()?;
    check(first >= 0 && close(first), "a file did not open")?;
    let before = current()?;
    let slab = stat("slab_unreclaimable")?;
    let fd = open()?;
    check(fd >= 0, "a file did not open below memory.max")?;
    let held = stat("slab_unreclaimable")?;
    // No task of the cgroup closes it.
    check(close(fd), "closing the file failed")?;
    check(
        held >= slab + crate::fd::OPEN_FILE_BYTES as usize,
        "an open file is not charged to the cgroup of its opener",
    )?;
    check(
        stat("slab_unreclaimable")? == slab && current()? == before,
        "a closed file stayed charged",
    )?;
    write_file(MAX, b"0")?;
    let refused = open()?;
    write_file(MAX, b"max")?;
    narf_memory::memcg::__run_requests_for_test();
    check(refused == ENOMEM, "a file past memory.max is not ENOMEM")
}

/// Past `memory.max` a call that makes a file, a message queue, a pipe or a timer makes
/// nothing, and has the errno that Linux has for it.
fn new_files_past_the_limit() -> Result<(), &'static str> {
    const CLOCK_MONOTONIC: u64 = 1;
    let mut out = [0u32; 2];
    let to = out.as_mut_ptr() as u64;
    let mask = 0u64;
    let calls = [
        // `anon_inode_getfile`: ENOMEM.
        (Syscall::Eventfd, a1(0, 0), -12),
        (Syscall::EpollCreate, a0(0), -12),
        (Syscall::TimerfdCreate, a1(CLOCK_MONOTONIC, 0), -12),
        (
            Syscall::Signalfd,
            a3(u64::MAX, core::ptr::from_ref(&mask) as u64, 8, 0),
            -12,
        ),
        // `newque`: ENOMEM.
        (Syscall::Msgget, a1(0, 0o1600), -12),
        // `create_pipe_files`: ENFILE.
        (Syscall::Pipe2, a1(to, 0), -23),
        // `__shmem_get_inode`: ENOSPC.
        (Syscall::MemfdCreate, a1(c"memcg".as_ptr() as u64, 0), -28),
        // `alloc_posix_timer`: EAGAIN.
        (Syscall::TimerCreate, a2(CLOCK_MONOTONIC, 0, to), -11),
    ];
    let before = current()?;
    write_file(MAX, b"0")?;
    let refused =
        calls.map(|(syscall, args, errno)| as_member(|| call(syscall.raw(), args)) == Some(errno));
    write_file(MAX, b"max")?;
    narf_memory::memcg::__run_requests_for_test();
    check(
        refused.iter().all(|refused| *refused),
        "a call past memory.max did something, or has another errno",
    )?;
    check(
        current()? <= before,
        "a call that was refused left a charge behind",
    )
}

fn smoke_memcg_new_files_past_the_limit() -> TestResult {
    in_test_group(new_files_past_the_limit)
}
kernel_test_in!("userspace/socket", smoke_memcg_new_files_past_the_limit);

fn smoke_memcg_open_file_is_charged_to_its_opener() -> TestResult {
    in_test_group(open_files)
}
kernel_test_in!(
    "userspace/socket",
    smoke_memcg_open_file_is_charged_to_its_opener
);

/// The memory map of a program, each mapping in it and its descriptor table are charged to
/// the cgroup of the task that makes them, whoever takes them away.
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
fn tables_of_a_process() -> Result<(), &'static str> {
    use narf_memory::{AddressSpace, Region, RegionPerms, VirtAddr, VMA_BYTES};
    const BASE: u64 = 0x5e10_0000;
    let slab = || stat("slab_unreclaimable");
    let before = slab()?;
    // SAFETY: the kernel page tables and the direct map are up, and no CPU loads this
    // address space.
    let space = as_member(|| unsafe { AddressSpace::new_for_user() })
        .map_err(|_| "no memory for an address space")?;
    let empty = slab()?;
    check(
        empty >= before + size_of::<AddressSpace>(),
        "a memory map is not charged",
    )?;
    let map = |at: u64| {
        space.map_region(Region {
            base: VirtAddr::new(at),
            len: 4096,
            perms: RegionPerms::READ,
            phys: alloc::vec![narf_memory::PhysAddr::new(0)].into(),
        })
    };
    // Not next to each other, so that they stay two.
    let mapped = as_member(|| map(BASE).and_then(|()| map(BASE + 0x4000)));
    check(mapped.is_ok(), "mapping failed")?;
    check(
        slab()? == empty + 2 * VMA_BYTES as usize,
        "each mapping is not charged once",
    )?;
    check(
        space.unmap_region(VirtAddr::new(BASE)).is_ok() && slab()? == empty + VMA_BYTES as usize,
        "a mapping that is gone is still charged",
    )?;
    drop(space);
    check(
        slab()? == before,
        "a memory map that is gone is still charged",
    )
}

#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
fn smoke_memcg_mappings_are_charged_to_their_maker() -> TestResult {
    in_test_group(tables_of_a_process)
}
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
kernel_test_in!(
    "userspace/socket",
    smoke_memcg_mappings_are_charged_to_their_maker
);

/// What `make` makes is charged to the cgroup of the task, `least` bytes or more, until
/// `unmake` has taken it away, which no task of the cgroup does.
fn object_is_charged<T>(
    least: usize,
    make: impl FnOnce() -> Result<T, &'static str>,
    unmake: impl FnOnce(T) -> bool,
) -> Result<(), &'static str> {
    let before = stat("slab_unreclaimable")?;
    let object = as_member(make)?;
    let held = stat("slab_unreclaimable")?;
    check(unmake(object), "could not take the object away")?;
    check(
        held >= before + least,
        "an object is not charged to the cgroup of its maker",
    )?;
    check(
        stat("slab_unreclaimable")? == before,
        "an object that is gone is still charged",
    )
}

fn ipc_objects() -> Result<(), &'static str> {
    const IPC_CREAT: u64 = 0o1000;
    const IPC_RMID: u64 = 0;
    const LEN: usize = 1000;
    let made = |answer: Option<i64>| {
        answer
            .filter(|id| *id >= 0)
            .map(|id| id as u64)
            .ok_or("could not make the object")
    };
    let semaphores = || made(call(Syscall::Semget.raw(), a2(0, 20, IPC_CREAT | 0o600)));
    let queue = || made(call(Syscall::Msgget.raw(), a1(0, IPC_CREAT | 0o600)));
    object_is_charged(20 * 4, semaphores, |id| {
        call(Syscall::Semctl.raw(), a3(id, 0, IPC_RMID, 0)) == Some(0)
    })?;
    object_is_charged(1, queue, |id| {
        call(Syscall::Msgctl.raw(), a2(id, IPC_RMID, 0)) == Some(0)
    })?;
    // The message belongs to its sender, and goes with the queue.
    let id = queue()?;
    let mut message = vec![0u8; 8 + LEN];
    message[0] = 1;
    let sent = object_is_charged(
        LEN,
        || {
            let args = a3(id, message.as_ptr() as u64, LEN as u64, 0);
            made(call(Syscall::Msgsnd.raw(), args))
        },
        |_| call(Syscall::Msgctl.raw(), a2(id, IPC_RMID, 0)) == Some(0),
    );
    sent.map_err(|_| "a message is not charged to the cgroup of its sender")?;
    // As large as a program may make it.
    const SLOTS: usize = 256;
    object_is_charged(
        narf_filesystem::pipe_buffer::PipeBufs::array_bytes(SLOTS) as usize,
        || {
            let pipe = crate::pipe::pipe_pair();
            let size = crate::pipe::resize(&*pipe.0, (SLOTS * 4096) as u32);
            let grown = matches!(size, Some(Ok(_)));
            grown
                .then_some(pipe)
                .ok_or("could not make the pipe larger")
        },
        |pipe| {
            drop(pipe);
            true
        },
    )
}

fn smoke_memcg_ipc_is_charged_to_its_maker() -> TestResult {
    in_test_group(ipc_objects)
}
kernel_test_in!("userspace/socket", smoke_memcg_ipc_is_charged_to_its_maker);

/// Run `test` with [`FAKE_TASK`] in a memory cgroup of its own, and no task
/// current for a charge.
fn in_test_group(test: fn() -> Result<(), &'static str>) -> TestResult {
    let mut built_in = true;
    let result = with_setup(|| {
        narf_filesystem::cgroupfs::task_exited(FAKE_TASK);
        narf_filesystem::cgroupfs::task_released(FAKE_TASK);
        let _ = call_rmdir(GROUP.as_ptr() as u64);
        check(
            call_mkdir(GROUP.as_ptr() as u64, 0o755) == Some(0),
            "mkdir of the test cgroup failed",
        )?;
        let outcome = if write_file(CONTROL, b"+memory").is_ok() {
            let outcome = narf_filesystem::cgroupfs::attach_by_path("/t_sockmem", FAKE_TASK)
                .map_err(|_| "moving the test task into the cgroup failed")
                .and_then(|()| {
                    narf_memory::install_cgroup_pid_provider(|| None);
                    test()
                });
            narf_scheduler::install_memory_pid_provider();
            narf_filesystem::cgroupfs::task_exited(FAKE_TASK);
            narf_filesystem::cgroupfs::task_released(FAKE_TASK);
            let _ = write_file(CONTROL, b"-memory");
            outcome
        } else {
            built_in = false;
            Ok(())
        };
        let _ = call_rmdir(GROUP.as_ptr() as u64);
        outcome
    });
    if built_in {
        result
    } else {
        TestResult::Skip("the memory controller is not built in")
    }
}

#[cfg(feature = "container")]
fn namespaces() -> Result<(), &'static str> {
    use crate::namespaces::{room_for, UtsNamespace, CLONE_NEWNS, CLONE_NEWUTS};
    use crate::pid_ns::PidNamespace;

    fn gone<T>(object: T) -> bool {
        drop(object);
        true
    }

    object_is_charged(
        size_of::<UtsNamespace>(),
        || Ok(UtsNamespace::clone_from(&UtsNamespace::new_default())),
        gone,
    )?;
    object_is_charged(
        size_of::<PidNamespace>(),
        || Ok(PidNamespace::new_child(None, None)),
        gone,
    )?;
    // With what it copies.
    let mounts = narf_filesystem::initial_mount_ns().copy_bytes();
    object_is_charged(
        mounts as usize + 1,
        || {
            check(
                room_for(CLONE_NEWNS | CLONE_NEWUTS),
                "a cgroup without a limit has no room for a namespace",
            )?;
            Ok(narf_filesystem::MountNamespace::snapshot_global())
        },
        gone,
    )
}

#[cfg(feature = "container")]
fn smoke_memcg_namespaces_are_charged_to_their_maker() -> TestResult {
    in_test_group(namespaces)
}
#[cfg(feature = "container")]
kernel_test_in!(
    "userspace/socket",
    smoke_memcg_namespaces_are_charged_to_their_maker
);

/// An event of [`events_of_a_group`].
struct Noted(narf_memory::KernelCharge);

impl Noted {
    const BYTES: usize = 5000;
}

impl crate::fsnotify::group::Queued for Noted {
    fn overflow() -> Self {
        Self(narf_memory::KernelCharge::NONE)
    }

    fn is_overflow(&self) -> bool {
        self.0.bytes() == 0
    }

    fn bytes(&self) -> usize {
        Self::BYTES
    }

    fn hold(&mut self, memory: narf_memory::KernelCharge) {
        self.0 = memory;
    }

    fn merge_into(&self, _queue: &mut alloc::collections::VecDeque<Self>) -> bool {
        false
    }
}

fn events_of_a_group() -> Result<(), &'static str> {
    use crate::fsnotify::group::{Group, Put, Queue, Queued};

    let memory = as_member(Group::memory).ok_or("no room for a group")?;
    let queue = Queue::new(8, memory);
    let before = stat("slab_unreclaimable")?;
    // Whoever causes it is in no cgroup.
    let first = queue.put(Noted::overflow());
    let held = stat("slab_unreclaimable")?;
    write_file(MAX, alloc::format!("{}", current()?).as_bytes())?;
    let second = queue.put(Noted::overflow());
    let third = queue.put(Noted::overflow());
    write_file(MAX, b"max")?;
    let left = queue.close();
    check(
        first == Put::Queued && held == before + Noted::BYTES,
        "an event is not charged to the cgroup of who watches",
    )?;
    check(
        (second, third, left.len()) == (Put::Overflowed, Put::Lost, 2),
        "an event past memory.max does not make the queue overflow",
    )?;
    drop(left);
    check(
        stat("slab_unreclaimable")? == before,
        "an event that was read is still charged",
    )
}

fn smoke_memcg_events_are_charged_to_who_watches() -> TestResult {
    in_test_group(events_of_a_group)
}
kernel_test_in!(
    "userspace/socket",
    smoke_memcg_events_are_charged_to_who_watches
);
