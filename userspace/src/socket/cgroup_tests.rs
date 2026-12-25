// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source (v7.1-rc5): net/unix/af_unix.c (unix_create1,
// unix_stream_sendmsg, unix_dgram_sendmsg), mm/memcontrol.c
// Linux kernel credits: see LICENSES.md.

//! The memory of a queued AF_UNIX message is charged to the memory cgroup of
//! the task that sent it, that of a UDP datagram to the one of the socket it
//! waits at.

use alloc::sync::Arc;
use alloc::vec;

use crate::abi_test_support::*;
use crate::socket::{
    SockAddr, SockError, SocketFile, SocketOp, SocketOpResult, AF_INET, AF_INET6, AF_UNIX,
    SOCK_DGRAM, SOCK_SEQPACKET, SOCK_STREAM,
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

/// `memory.current` of the test cgroup.
fn current() -> Result<usize, &'static str> {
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
fn send(socket: &Arc<SocketFile>, buf: &[u8], addr: Option<&SockAddr>) -> Result<u64, SockError> {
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

fn receive(socket: &Arc<SocketFile>, buf: &mut [u8]) -> Result<usize, SockError> {
    match socket.dispatch_op(SocketOp::Recv { buf, flags: 0 }) {
        SocketOpResult::Received { n, .. } => Ok(n),
        SocketOpResult::Err(error) => Err(error),
        _ => Err(SockError::InvalidArg),
    }
}

/// `from` sends to `to`: charged while it waits, given back when it is
/// received, and refused with nothing queued when the cgroup has no memory.
fn charged_while_queued(
    from: &Arc<SocketFile>,
    to: &Arc<SocketFile>,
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
        .and_then(|text| text.lines().find_map(|line| line.strip_prefix("sock ")))
        .and_then(|bytes| bytes.parse().ok())
        .ok_or("memory.stat has no sock line")
}

/// Make a socket as the task in the test cgroup.
fn open_socket(domain: u16, kind: u32) -> Arc<SocketFile> {
    narf_memory::install_cgroup_pid_provider(|| Some(FAKE_TASK));
    let socket = SocketFile::new(domain, kind);
    narf_memory::install_cgroup_pid_provider(|| None);
    socket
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
        // No room for another.
        write_file(MAX, b"4096")?;
        let drops = || {
            let mib = mib_in(receiver.net_ns_id());
            if domain == AF_INET {
                mib.udp4.mem
            } else {
                mib.udp6.mem
            }
        };
        let before = drops();
        let sent = send(&sender, &buf, Some(&addr));
        let count = drops() - before;
        write_file(MAX, b"max")?;
        sender.unregister();
        check(
            sent == Ok(LEN as u64) && count == 1,
            "a datagram without memory is not dropped as a MemErrors",
        )?;
        check(
            receive(&receiver, &mut buf) == Err(SockError::WouldBlock),
            "a datagram was queued past memory.max",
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
/// it, as `sock`, whoever sent it. When that has no memory the datagram is
/// dropped and counted, and its sender hears nothing.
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
        // A page at a time is all that goes through without memory.
        write_file(MAX, b"4096")?;
        let first = send(&client, &buf, None);
        let second = send(&client, &buf, None);
        let some = receive(&server, &mut buf);
        let third = send(&client, &buf, None);
        write_file(MAX, b"max")?;
        check(
            matches!(first, Ok(1..=4096))
                && second == Err(SockError::WouldBlock)
                && first == some.map(|n| n as u64)
                && matches!(third, Ok(1..=4096)),
            "a stream went on past memory.max, or stood still",
        )
    })();
    client.unregister();
    listener.unregister();
    drop((client, listener));
    outcome?;
    check(sock_stat()? == 0, "a closed connection is still charged")
}

/// What waits in a loopback TCP connection is charged to the cgroup of the task
/// that accepted the end that reads it, and stops at its `memory.max`.
fn smoke_tcp_loopback_is_charged_to_the_accepters_cgroup() -> TestResult {
    in_test_group(tcp_loopback)
}
kernel_test_in!(
    "userspace/socket",
    smoke_tcp_loopback_is_charged_to_the_accepters_cgroup
);

/// Run `test` with [`FAKE_TASK`] in a memory cgroup of its own, and no task
/// current for a charge.
fn in_test_group(test: fn() -> Result<(), &'static str>) -> TestResult {
    let mut built_in = true;
    let result = with_setup(|| {
        narf_filesystem::cgroupfs::task_exited(FAKE_TASK);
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
