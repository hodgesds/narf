// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source (v7.1-rc5): net/unix/af_unix.c (unix_dgram_sendmsg,
// unix_writable), net/netlink/af_netlink.c (netlink_attachskb,
// netlink_overrun, netlink_dump, netlink_rcv_skb)
// Linux kernel credits: see LICENSES.md.

//! How much may wait in the queue of a socket, and that the sender goes on
//! when there is room again: AF_UNIX records against the sender's `SO_SNDBUF`,
//! netlink messages against the receiver's `SO_RCVBUF`.

use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU32, Ordering};
use core::task::Poll;
use narf_lib::tcb_arena::TcbArc;

use narf_filesystem::procfs::sys_net::{
    RMEM_DEFAULT, RMEM_MAX, UNIX_MAX_DGRAM_QLEN, WMEM_DEFAULT, WMEM_MAX,
};
use narf_filesystem::{FileOps, POLL_ERR, POLL_HUP, POLL_IN, POLL_OUT};
use narf_kernel_test::{kernel_test_in, TestResult};
use narf_net::netfilter::NetfilterAdminHandle;
use narf_net::netlink_dump::{messages, Callback, Dump, Reader, Skb, Walk};

use super::netlink_queue::{CurrentTask, RunningDump};
use super::send_room::SendRoom;
use super::sockopt::SO_MEMINFO;
use super::{
    SockAddr, SockError, SocketFile, SocketOp, SocketOpResult, AF_INET, AF_NETLINK, AF_UNIX,
    NETLINK_KOBJECT_UEVENT, NETLINK_ROUTE, SOCK_DGRAM, SOCK_RAW, SOCK_SEQPACKET, SOCK_STREAM,
    SOL_SOCKET, SO_RCVBUF, SO_SNDBUF, SO_SNDBUFFORCE,
};

fn verdict(result: Result<(), &'static str>) -> TestResult {
    match result {
        Ok(()) => TestResult::Pass,
        Err(message) => TestResult::Fail(message),
    }
}

fn check(ok: bool, msg: &'static str) -> Result<(), &'static str> {
    ok.then_some(()).ok_or(msg)
}

fn send(socket: &TcbArc<SocketFile>, buf: &[u8], addr: Option<SockAddr>) -> Result<u64, SockError> {
    match socket.dispatch_op(SocketOp::Send {
        buf,
        flags: 0,
        addr,
    }) {
        SocketOpResult::Ok(n) => Ok(n),
        SocketOpResult::Err(error) => Err(error),
        _ => Err(SockError::InvalidArg),
    }
}

fn receive(socket: &TcbArc<SocketFile>, buf: &mut [u8]) -> Result<usize, SockError> {
    match socket.dispatch_op(SocketOp::Recv { buf, flags: 0 }) {
        SocketOpResult::Received { n, .. } => Ok(n),
        SocketOpResult::ReceivedTruncated { full_len, .. } => Ok(full_len),
        SocketOpResult::Err(error) => Err(error),
        _ => Err(SockError::InvalidArg),
    }
}

/// Run `run` with a sysctl of `narf_filesystem::procfs::sys_net` set to `value`.
fn with_sysctl<T>(key: &AtomicU32, value: u32, run: impl FnOnce() -> T) -> T {
    let saved = key.swap(value, Ordering::Relaxed);
    let result = run();
    key.store(saved, Ordering::Relaxed);
    result
}

/// Send `buf` until there is no room; how often that went well.
fn fill(
    socket: &TcbArc<SocketFile>,
    buf: &[u8],
    addr: Option<&SockAddr>,
) -> Result<usize, SockError> {
    for sent in 0..2000 {
        match send(socket, buf, addr.cloned()) {
            Ok(_) => {}
            Err(SockError::WouldBlock) => return Ok(sent),
            Err(error) => return Err(error),
        }
    }
    Ok(2000)
}

fn writable(socket: &SocketFile) -> bool {
    socket.poll_readiness() & POLL_OUT != 0
}

/// The `truesize` of the smallest message.
const SMALL: usize = 768;

/// What x86_64 Linux takes of the smallest messages with the default
/// `SO_SNDBUF` of 212992, before -EAGAIN.
const DEFAULT_ROOM: usize = 278;

/// So many of them are at most a quarter of it, which is `unix_writable`.
const QUARTER: usize = 69;

/// Records without data are charged to their sender like others, a poll finds
/// it writable once a quarter is left, and one record is limited to
/// `SO_SNDBUF` less 32.
fn smoke_unix_records_are_charged_to_the_sender() -> TestResult {
    let connected = |kind| -> Result<(), &'static str> {
        let (sender, receiver) = SocketFile::unix_pair(kind);
        check(
            fill(&sender, b"", None).ok() == Some(DEFAULT_ROOM) && !writable(&sender),
            "a connected pair queued more or less than SO_SNDBUF allows",
        )?;
        for left in (0..DEFAULT_ROOM).rev() {
            check(
                receive(&receiver, &mut []).ok() == Some(0),
                "a record without data was lost",
            )?;
            check(
                writable(&sender) == (left <= QUARTER),
                "POLL_OUT does not follow what is still queued",
            )?;
        }
        let mut record = vec![0x5au8; 212_992 - 32 + 1];
        check(
            matches!(send(&sender, &record, None), Err(SockError::MsgSize)),
            "a record over SO_SNDBUF is not EMSGSIZE",
        )?;
        record.pop();
        let mut received = vec![0u8; record.len()];
        check(
            send(&sender, &record, None).ok() == Some(record.len() as u64)
                && receive(&receiver, &mut received).ok() == Some(record.len())
                && received == record,
            "the largest record did not arrive whole",
        )
    };
    verdict(connected(SOCK_SEQPACKET).and_then(|()| connected(SOCK_DGRAM)))
}
kernel_test_in!(
    "userspace/socket",
    smoke_unix_records_are_charged_to_the_sender
);

/// The same for datagrams to a name. A sender without room has a cell to wait
/// on, which opens when enough was received and when the receiver goes.
///
/// The receiver's own limit, `net.unix.max_dgram_qlen`, is out of the way.
fn smoke_unix_datagrams_are_charged_to_the_sender() -> TestResult {
    let run = || -> Result<(), &'static str> {
        let sender = SocketFile::new(AF_UNIX, SOCK_DGRAM);
        let receiver = SocketFile::new(AF_UNIX, SOCK_DGRAM);
        let addr = SockAddr {
            family: AF_UNIX,
            body: b"\0narf-test-dgram-charge".to_vec(),
        };
        check(
            matches!(
                receiver.dispatch_op(SocketOp::Bind { addr: addr.clone() }),
                SocketOpResult::Ok(0)
            ),
            "could not bind the receiver",
        )?;
        let outcome = (|| {
            check(
                matches!(
                    sender.dispatch_op(SocketOp::Connect { addr: addr.clone() }),
                    SocketOpResult::Ok(0)
                ),
                "could not connect the sender",
            )?;
            let room = sender.send_room.as_ref().ok_or("no room to send")?;
            let open = || room.cell().mask() & POLL_OUT != 0;
            check(open() && writable(&sender), "a new sender has no room")?;
            check(
                fill(&sender, b"", None).ok() == Some(DEFAULT_ROOM),
                "datagrams queued beyond or below SO_SNDBUF",
            )?;
            check(
                !open() && !writable(&sender),
                "a sender without room has nothing to wait on",
            )?;
            let other = SocketFile::new(AF_UNIX, SOCK_DGRAM);
            check(
                send(&other, b"x", Some(addr.clone())).is_ok(),
                "one sender's datagrams take the room of another",
            )?;
            for left in (0..DEFAULT_ROOM).rev() {
                check(
                    receive(&receiver, &mut []).ok() == Some(0),
                    "a datagram without data was lost",
                )?;
                check(
                    (open(), writable(&sender)) == (left <= QUARTER, left <= QUARTER),
                    "the sender was not woken when it had room, or too early",
                )?;
            }
            check(
                fill(&sender, b"", None).ok() == Some(DEFAULT_ROOM) && !open(),
                "a receive did not give all its room back",
            )
        })();
        receiver.unregister();
        outcome?;
        drop(receiver);
        check(
            sender
                .send_room
                .as_ref()
                .is_some_and(|room| room.writable() && room.cell().mask() & POLL_OUT != 0),
            "closing the receiver did not give the sender its room back",
        )
    };
    verdict(with_sysctl(&UNIX_MAX_DGRAM_QLEN, 512, run))
}
kernel_test_in!(
    "userspace/socket",
    smoke_unix_datagrams_are_charged_to_the_sender
);

/// A datagram socket with a name, for as long as `run` takes.
fn with_receiver(
    name: &[u8],
    run: impl FnOnce(&TcbArc<SocketFile>, SockAddr) -> Result<(), &'static str>,
) -> Result<(), &'static str> {
    let receiver = SocketFile::new(AF_UNIX, SOCK_DGRAM);
    let addr = SockAddr {
        family: AF_UNIX,
        body: name.to_vec(),
    };
    let bound = receiver.dispatch_op(SocketOp::Bind { addr: addr.clone() });
    check(
        matches!(bound, SocketOpResult::Ok(0)),
        "could not bind a receiver",
    )?;
    let outcome = run(&receiver, addr);
    receiver.unregister();
    outcome
}

/// Sends through one socket to two receivers that are full. One that fails is
/// no wake for the others. A receive, and a shutdown of either side, is one,
/// also for a send that has not gone to sleep yet when another one fails.
fn smoke_unix_datagram_sends_without_room_wake_nobody() -> TestResult {
    const QLEN: u32 = 512;
    const MANY: usize = QLEN as usize + 1;
    let run = |first: &TcbArc<SocketFile>,
               to_first: SockAddr,
               second: &TcbArc<SocketFile>,
               to_second: SockAddr|
     -> Result<(), &'static str> {
        let filler = SocketFile::new(AF_UNIX, SOCK_DGRAM);
        let set = filler.dispatch_op(SocketOp::SetSockOpt {
            level: SOL_SOCKET,
            name: SO_SNDBUFFORCE,
            value: &(1i32 << 20).to_ne_bytes(),
        });
        check(matches!(set, SocketOpResult::Ok(0)), "SO_SNDBUF failed")?;
        check(
            fill(&filler, b"", Some(&to_first)).ok() == Some(MANY)
                && fill(&filler, b"", Some(&to_second)).ok() == Some(MANY),
            "the receivers do not take 513 datagrams",
        )?;

        let sender = SocketFile::new(AF_UNIX, SOCK_DGRAM);
        let room = sender.send_room.as_ref().ok_or("no room to send")?;
        let wakes = Arc::new(AtomicU32::new(0));
        let _ = room
            .cell()
            .arm_persistent(1, POLL_OUT, &super::counting_waker(&wakes));
        let wakes = || wakes.load(Ordering::Relaxed);
        // Alone more than a quarter of SO_SNDBUF.
        let large = vec![0u8; 60_000];
        let no_room = |to: &SockAddr| {
            matches!(
                send(&sender, &large, Some(to.clone())),
                Err(SockError::WouldBlock)
            )
        };
        for _ in 0..3 {
            check(
                no_room(&to_first) && no_room(&to_second),
                "a full receiver took a datagram",
            )?;
        }
        check(wakes() == 0, "a send without room is a wake for others")?;

        let failed = SendRoom::last_wake();
        check(
            receive(first, &mut []).ok() == Some(0) && wakes() == 1,
            "a receive did not wake the sender",
        )?;
        check(
            no_room(&to_second) && wakes() == 1 && room.woken_since(failed),
            "the wake is lost to one send when another fails",
        )?;

        let shut = |socket: &TcbArc<SocketFile>, how| {
            let done = socket.dispatch_op(SocketOp::Shutdown { how });
            matches!(done, SocketOpResult::Ok(0))
        };
        check(
            shut(second, super::SHUT_RD) && wakes() == 2,
            "a receiver that is shut down did not wake the sender",
        )?;
        check(
            matches!(
                send(&sender, b"x", Some(to_second.clone())),
                Err(SockError::Pipe)
            ),
            "a datagram to a receiver that is shut down is not EPIPE",
        )?;
        check(
            send(&sender, b"x", Some(to_first.clone())).is_ok() && no_room(&to_first),
            "a receive did not make room for one datagram",
        )?;
        check(
            wakes() == 2 && shut(&sender, super::SHUT_WR) && wakes() == 3,
            "a shutdown did not wake the sender",
        )?;
        check(
            matches!(
                send(&sender, b"x", Some(to_first.clone())),
                Err(SockError::Pipe)
            ),
            "a datagram after shutdown(SHUT_WR) is not EPIPE",
        )
    };
    verdict(with_sysctl(&UNIX_MAX_DGRAM_QLEN, QLEN, || {
        with_receiver(b"\0narf-test-dgram-full-1", |first, to_first| {
            with_receiver(b"\0narf-test-dgram-full-2", |second, to_second| {
                run(first, to_first, second, to_second)
            })
        })
    }))
}
kernel_test_in!(
    "userspace/socket",
    smoke_unix_datagram_sends_without_room_wake_nobody
);

/// `unix_dgram_poll` of a socket with neither a name nor a peer goes by what
/// it sent and nobody received.
fn smoke_unix_unbound_datagram_socket_polls_its_room() -> TestResult {
    const WAITER: u64 = 0x5e4d;
    let run = || {
        with_receiver(b"\0narf-test-dgram-unbound", |receiver, to| {
            let sender = SocketFile::new(AF_UNIX, SOCK_DGRAM);
            let wakes = Arc::new(AtomicU32::new(0));
            let waker = super::counting_waker(&wakes);
            check(
                writable(&sender) && fill(&sender, b"", Some(&to)).ok() == Some(DEFAULT_ROOM),
                "a new socket has less room than SO_SNDBUF",
            )?;
            check(
                !writable(&sender)
                    && sender.arm_readiness(WAITER, POLL_OUT, &waker) == Some(Poll::Pending),
                "an unbound socket without room polls writable",
            )?;
            for left in (0..DEFAULT_ROOM).rev() {
                check(
                    receive(receiver, &mut []).ok() == Some(0)
                        && writable(&sender) == (left <= QUARTER)
                        && (wakes.load(Ordering::Relaxed) != 0) == (left <= QUARTER),
                    "POLL_OUT does not follow what is still queued",
                )?;
            }
            sender.disarm_readiness(WAITER);
            Ok(())
        })
    };
    verdict(with_sysctl(&UNIX_MAX_DGRAM_QLEN, 512, run))
}
kernel_test_in!(
    "userspace/socket",
    smoke_unix_unbound_datagram_socket_polls_its_room
);

/// `unix_create1` gives a socket the `net.unix.max_dgram_qlen` of the moment,
/// which bounds its queue from then on. A datagram of the socket it is connected
/// to does not wait for it (`unix_dgram_sendmsg`, `unix_dgram_poll`).
fn smoke_unix_datagram_backlog_is_the_sysctl_at_creation() -> TestResult {
    let connect = |from: &TcbArc<SocketFile>, to: SockAddr| {
        let done = from.dispatch_op(SocketOp::Connect { addr: to });
        check(matches!(done, SocketOpResult::Ok(0)), "connect failed")
    };
    let run = |receiver: &TcbArc<SocketFile>, to: SockAddr| -> Result<(), &'static str> {
        with_receiver(b"\0narf-test-dgram-backlog-2", |sender, back| {
            connect(sender, to)?;
            UNIX_MAX_DGRAM_QLEN.store(30, Ordering::Relaxed);
            check(
                fill(sender, b"x", None).ok() == Some(4) && !writable(sender),
                "a receiver does not take one more than its backlog",
            )?;
            check(
                receive(receiver, &mut [0u8; 1]).ok() == Some(1)
                    && fill(sender, b"x", None).ok() == Some(1),
                "a receive did not make room for one datagram",
            )?;
            connect(receiver, back)?;
            check(
                writable(sender)
                    && (0..8).all(|_| send(sender, b"x", None).is_ok())
                    && writable(sender),
                "a datagram waits for the queue of a socket connected to its sender",
            )
        })
    };
    verdict(with_sysctl(&UNIX_MAX_DGRAM_QLEN, 3, || {
        with_receiver(b"\0narf-test-dgram-backlog-1", run)
    }))
}
kernel_test_in!(
    "userspace/socket",
    smoke_unix_datagram_backlog_is_the_sysctl_at_creation
);

/// `sock_init_data` and `sk_setsockopt`: a new socket has
/// `net.core.{w,r}mem_default`, or the `tcp_{w,r}mem` ones if it is TCP, and
/// asks for `net.core.{w,r}mem_max` at most.
fn smoke_socket_buffers_follow_their_sysctls() -> TestResult {
    let get = |socket: &TcbArc<SocketFile>, name| {
        let mut value = [0u8; 4];
        let done = socket.dispatch_op(SocketOp::GetSockOpt {
            level: SOL_SOCKET,
            name,
            buf: &mut value,
        });
        matches!(done, SocketOpResult::OptValue { n: 4 }).then(|| u32::from_ne_bytes(value))
    };
    let ask = |socket: &TcbArc<SocketFile>, name| {
        let _ = socket.dispatch_op(SocketOp::SetSockOpt {
            level: SOL_SOCKET,
            name,
            value: &i32::MAX.to_ne_bytes(),
        });
        get(socket, name)
    };
    let sizes = |domain, kind| {
        let socket = SocketFile::new(domain, kind);
        (get(&socket, SO_SNDBUF), get(&socket, SO_RCVBUF))
    };
    let run = || -> Result<(), &'static str> {
        check(
            sizes(AF_UNIX, SOCK_DGRAM) == (Some(40_000), Some(30_000))
                && sizes(AF_INET, SOCK_DGRAM) == (Some(40_000), Some(30_000)),
            "a new socket does not have wmem_default and rmem_default",
        )?;
        let tcp = &narf_lib::sysctl::tcp::INITIAL;
        let (wmem, rmem) = (tcp.wmem[1].unsigned(), tcp.rmem[1].unsigned());
        check(
            sizes(AF_INET, SOCK_STREAM) == (Some(wmem), Some(rmem)),
            "a new TCP socket does not have tcp_wmem[1] and tcp_rmem[1]",
        )?;
        let (sender, _receiver) = SocketFile::unix_pair(SOCK_SEQPACKET);
        check(
            fill(&sender, b"", None).ok() == Some(40_000usize.div_ceil(SMALL)),
            "a send is not bound by wmem_default",
        )?;
        check(
            ask(&sender, SO_SNDBUF) == Some(100_000) && ask(&sender, SO_RCVBUF) == Some(80_000),
            "SO_SNDBUF and SO_RCVBUF go beyond wmem_max and rmem_max",
        )
    };
    verdict(with_sysctl(&WMEM_DEFAULT, 40_000, || {
        with_sysctl(&RMEM_DEFAULT, 30_000, || {
            with_sysctl(&WMEM_MAX, 50_000, || with_sysctl(&RMEM_MAX, 40_000, run))
        })
    }))
}
kernel_test_in!(
    "userspace/socket",
    smoke_socket_buffers_follow_their_sysctls
);

/// `unix_outq_len`: SIOCOUTQ is what an AF_UNIX socket is charged for all that
/// it sent and nobody received, until the last byte is, or the receiver goes.
fn smoke_unix_outq_is_what_waits_to_be_received() -> TestResult {
    // The ioctl stores through a user pointer, here to this stack.
    let _kernel_buffers = crate::handlers::kernel_buffers_guard();
    let outq = |socket: &TcbArc<SocketFile>| {
        let mut value = -1i32;
        let done = socket.ioctl(super::SIOCOUTQ, &mut value as *mut i32 as usize);
        done.ok().map(|_| value as usize)
    };
    let paired = |kind| -> Result<(), &'static str> {
        let (sender, receiver) = SocketFile::unix_pair(kind);
        check(outq(&sender) == Some(0), "a new socket has sent something")?;
        for sent in 1..=3 {
            check(
                send(&sender, b"abcd", None).is_ok() && outq(&sender) == Some(sent * SMALL),
                "what was sent is not in SIOCOUTQ",
            )?;
        }
        let mut meminfo = [0u8; 36];
        let _ = sender.dispatch_op(SocketOp::GetSockOpt {
            level: SOL_SOCKET,
            name: SO_MEMINFO,
            buf: &mut meminfo,
        });
        check(
            meminfo[8..12] == (3 * SMALL as u32).to_ne_bytes(),
            "what was sent is not in SO_MEMINFO",
        )?;
        check(
            receive(&receiver, &mut [0u8; 4]).ok() == Some(4)
                && outq(&sender) == Some(2 * SMALL)
                && outq(&receiver) == Some(0),
            "what was received is still in SIOCOUTQ",
        )?;
        drop(receiver);
        check(
            outq(&sender) == Some(0),
            "what a closed receiver discarded is still in SIOCOUTQ",
        )
    };
    let named = |receiver: &TcbArc<SocketFile>, to: SockAddr| {
        let sender = SocketFile::new(AF_UNIX, SOCK_DGRAM);
        check(
            send(&sender, b"abcd", Some(to)).is_ok() && outq(&sender) == Some(SMALL),
            "a datagram to a name is not in SIOCOUTQ",
        )?;
        check(
            receive(receiver, &mut [0u8; 4]).ok() == Some(4) && outq(&sender) == Some(0),
            "a received datagram is still in SIOCOUTQ",
        )
    };
    let partly = || -> Result<(), &'static str> {
        let (sender, receiver) = SocketFile::unix_pair(SOCK_STREAM);
        check(
            send(&sender, b"abcd", None).is_ok()
                && receive(&receiver, &mut [0u8; 3]).ok() == Some(3)
                && outq(&sender) == Some(SMALL)
                && receive(&receiver, &mut [0u8; 3]).ok() == Some(1)
                && outq(&sender) == Some(0),
            "a stream's charge does not last until its last byte",
        )
    };
    verdict(
        [SOCK_STREAM, SOCK_SEQPACKET, SOCK_DGRAM]
            .into_iter()
            .try_for_each(paired)
            .and_then(|()| with_receiver(b"\0narf-test-outq", named))
            .and_then(|()| partly()),
    )
}
kernel_test_in!(
    "userspace/socket",
    smoke_unix_outq_is_what_waits_to_be_received
);

fn netlink(protocol: u32, rcvbuf: i32) -> Result<TcbArc<SocketFile>, &'static str> {
    let socket = SocketFile::with_protocol(AF_NETLINK, SOCK_RAW, protocol);
    let set = socket.dispatch_op(SocketOp::SetSockOpt {
        level: SOL_SOCKET,
        name: SO_RCVBUF,
        value: &rcvbuf.to_ne_bytes(),
    });
    check(matches!(set, SocketOpResult::Ok(0)), "SO_RCVBUF failed")?;
    Ok(socket)
}

/// `SO_RCVBUF` for [`HELD`] of the smallest messages: the value is doubled.
const RCVBUF: i32 = (HELD * SMALL / 2) as i32;
const HELD: usize = 6;

/// `netlink_attachskb`: a unicast waits while the receiver's `SO_RCVBUF` is
/// full, and goes on after a receive. One message always fits.
fn smoke_netlink_unicast_waits_for_the_receiver() -> TestResult {
    let run = || -> Result<(), &'static str> {
        let receiver = netlink(NETLINK_KOBJECT_UEVENT, RCVBUF)?;
        let sender = SocketFile::with_protocol(AF_NETLINK, SOCK_RAW, NETLINK_KOBJECT_UEVENT);
        let to = SocketFile::netlink_sockaddr(receiver.ensure_netlink_portid(), 0);
        let room = sender.send_room.as_ref().ok_or("no room to send")?;
        // Whether there was a wake since the last time this was asked.
        let mut seen = room.cell().seq();
        let mut woken = || core::mem::replace(&mut seen, room.cell().seq()) != room.cell().seq();
        let mut buf = [0u8; 16];
        check(
            fill(&sender, b"x", Some(&to)).ok() == Some(HELD),
            "the receiver's queue is not limited by SO_RCVBUF",
        )?;
        check(
            matches!(
                send(&sender, b"x", Some(to.clone())),
                Err(SockError::WouldBlock)
            ) && !woken(),
            "a send without room is a wake for others",
        )?;
        check(
            receive(&receiver, &mut buf).ok() == Some(1) && woken(),
            "a receive did not wake the sender",
        )?;
        check(
            fill(&sender, b"x", Some(&to)).ok() == Some(1),
            "a receive did not make room for one message",
        )?;
        for _ in 0..HELD {
            check(
                receive(&receiver, &mut buf).ok() == Some(1),
                "a message was lost",
            )?;
        }
        check(woken(), "a receive did not wake the sender again")?;
        check(
            matches!(receive(&receiver, &mut buf), Err(SockError::WouldBlock)),
            "a refused message was queued, or reported to the receiver",
        )?;
        let large = vec![0u8; 4 * HELD * SMALL];
        check(
            fill(&sender, &large, Some(&to)).ok() == Some(1) && !woken(),
            "an empty queue does not take one message of any size",
        )?;
        drop(receiver);
        check(
            woken()
                && matches!(
                    send(&sender, b"x", Some(to.clone())),
                    Err(SockError::ConnectionRefused)
                ),
            "closing the receiver did not wake the sender",
        )
    };
    verdict(run())
}
kernel_test_in!(
    "userspace/socket",
    smoke_netlink_unicast_waits_for_the_receiver
);

/// `netlink_overrun`: a group member that reads too slowly loses messages and
/// is told once with ENOBUFS. The sender does not wait for it, and after the
/// member read what it had it receives again.
fn smoke_netlink_group_member_learns_of_lost_messages() -> TestResult {
    const GROUP: u32 = 1 << 20;
    let run = || -> Result<(), &'static str> {
        let member = netlink(NETLINK_KOBJECT_UEVENT, RCVBUF)?;
        let sender = SocketFile::with_protocol(AF_NETLINK, SOCK_RAW, NETLINK_KOBJECT_UEVENT);
        let to = SocketFile::netlink_sockaddr(0, GROUP);
        check(
            matches!(
                member.dispatch_op(SocketOp::Bind { addr: to.clone() }),
                SocketOpResult::Ok(_)
            ),
            "could not join the group",
        )?;
        let mut buf = [0u8; 16];
        for _ in 0..HELD + 3 {
            check(
                send(&sender, b"x", Some(to.clone())).is_ok(),
                "a slow member made a send to the group fail",
            )?;
        }
        check(
            member.poll_readiness() & POLL_ERR != 0
                && matches!(receive(&member, &mut buf), Err(SockError::NoBufs))
                && member.poll_readiness() & POLL_ERR == 0,
            "the member was not told that it lost messages",
        )?;
        for _ in 0..HELD {
            check(
                receive(&member, &mut buf).ok() == Some(1),
                "a message that was queued is gone, or the loss was told twice",
            )?;
        }
        check(
            matches!(receive(&member, &mut buf), Err(SockError::WouldBlock))
                && send(&sender, b"x", Some(to.clone())).is_ok()
                && receive(&member, &mut buf).ok() == Some(1),
            "the member does not receive again after it read everything",
        )
    };
    verdict(run())
}
kernel_test_in!(
    "userspace/socket",
    smoke_netlink_group_member_learns_of_lost_messages
);

/// A receive that waits is woken by a loss and finds it when it looks again,
/// while a wait for room to send does not go by it.
fn smoke_netlink_waiting_receive_learns_of_a_loss() -> TestResult {
    const WAITER: u64 = 0x5e4e;
    let run = |protocol| -> Result<(), &'static str> {
        let socket = netlink(protocol, RCVBUF)?;
        let wakes = Arc::new(AtomicU32::new(0));
        let waker = super::counting_waker(&wakes);
        let arm = |interest| socket.arm_readiness(WAITER, interest | POLL_HUP, &waker);
        check(
            arm(POLL_IN) == Some(Poll::Pending),
            "an empty socket is ready to receive",
        )?;
        socket.netlink_overrun();
        check(
            wakes.load(Ordering::Relaxed) == 1 && arm(POLL_IN) == Some(Poll::Ready(POLL_ERR)),
            "a waiting receive does not learn of a loss",
        )?;
        check(
            arm(POLL_OUT) == Some(Poll::Ready(POLL_OUT)),
            "a send waits for more than room",
        )?;
        let outcome = check(
            matches!(receive(&socket, &mut [0u8; 16]), Err(SockError::NoBufs))
                && arm(POLL_IN) == Some(Poll::Pending),
            "a loss is told more than once",
        );
        socket.disarm_readiness(WAITER);
        outcome
    };
    verdict(run(NETLINK_ROUTE).and_then(|()| run(NETLINK_KOBJECT_UEVENT)))
}
kernel_test_in!(
    "userspace/socket",
    smoke_netlink_waiting_receive_learns_of_a_loss
);

/// A reply of the kernel with nothing but its header.
fn reply(kind: u16, flags: u16) -> Vec<u8> {
    let mut message = vec![0u8; 16];
    message[0..4].copy_from_slice(&16u32.to_ne_bytes());
    message[4..6].copy_from_slice(&kind.to_ne_bytes());
    message[6..8].copy_from_slice(&flags.to_ne_bytes());
    message
}

/// The kernel's replies are charged as well. What comes while there is no room
/// is lost, and the socket is told so.
fn smoke_netlink_replies_are_limited() -> TestResult {
    const NLMSG_ERROR: u16 = 2;
    let run = || -> Result<(), &'static str> {
        let socket = netlink(NETLINK_ROUTE, RCVBUF)?;
        let acks = vec![reply(NLMSG_ERROR, 0); HELD + 1];
        check(
            socket.queue_netlink_replies(&acks).is_ok(),
            "a request failed because its reply was lost",
        )?;
        let mut buf = [0u8; 64];
        check(
            receive(&socket, &mut buf) == Err(SockError::NoBufs),
            "the socket was not told of a lost reply",
        )?;
        for _ in 0..HELD {
            check(receive(&socket, &mut buf) == Ok(16), "a reply is missing")?;
        }
        check(
            receive(&socket, &mut buf) == Err(SockError::WouldBlock),
            "a reply was queued beyond SO_RCVBUF",
        )
    };
    verdict(run())
}
kernel_test_in!("userspace/socket", smoke_netlink_replies_are_limited);

/// The numbers from `next` to `end` in messages of 1016 bytes, three to a
/// datagram for a reader with a small buffer, then `result`.
struct Numbers {
    next: u32,
    end: u32,
    result: i32,
    /// Lives as long as the listing.
    _held: Arc<()>,
}

impl Walk for Numbers {
    fn start(&mut self, _reader: &dyn Reader) -> Result<(), i32> {
        if self.next > self.end {
            return Err(self.result);
        }
        Ok(())
    }

    fn pass(&mut self, skb: &mut Skb, _cb: &mut Callback, _reader: &dyn Reader) -> Result<(), i32> {
        const NLM_F_MULTI: u16 = 2;
        while self.next < self.end {
            let mut message = reply(0x20, NLM_F_MULTI);
            message.extend_from_slice(&self.next.to_ne_bytes());
            message.resize(1016, 0);
            message[0..4].copy_from_slice(&1016u32.to_ne_bytes());
            skb.put(&message, 0)?;
            self.next += 1;
        }
        match self.result {
            0 => Ok(()),
            errno => Err(errno),
        }
    }
}

/// `netlink_dump`: a listing is made one datagram at a time, as the socket reads
/// it, up to its end, and the socket has no other one until then.
fn smoke_netlink_dump_is_made_as_it_is_read() -> TestResult {
    const NLMSG_ERROR: u16 = 2;
    const NLMSG_DONE: u16 = 3;
    const EIO: i32 = 5;
    const EBUSY: i32 = 16;
    const EINVAL: i32 = 22;
    /// `NLMSG_GOODSIZE`, and the `truesize` of a datagram with that room.
    const ROOM: usize = 3776;
    const DATAGRAM: usize = 4352;
    let held = Arc::new(());
    let request = reply(18, 0x301);
    let begin = |socket: &TcbArc<SocketFile>, next, end, result| {
        let numbers = Numbers {
            next,
            end,
            result,
            _held: held.clone(),
        };
        let dump = Dump::new(7, alloc::boxed::Box::new(numbers));
        socket.start_netlink_dump(&request, dump, &CurrentTask::new(socket));
    };
    let next = |socket: &TcbArc<SocketFile>, room: usize| -> Result<Vec<u8>, SockError> {
        let mut buf = vec![0u8; room];
        let len = receive(socket, &mut buf)?;
        buf.truncate(len);
        Ok(buf)
    };
    let numbers = |datagram: &[u8]| -> Vec<u32> {
        let number = |message: &[u8]| u32::from_ne_bytes([message[16], message[17], 0, 0]);
        messages(datagram).map(number).collect()
    };
    // The type of a message alone in its datagram, and its errno.
    let end = |datagram: Result<Vec<u8>, SockError>| -> Option<(u16, i32)> {
        let datagram = datagram.ok().filter(|datagram| datagram.len() >= 20)?;
        let errno = i32::from_ne_bytes(*datagram[16..].first_chunk()?);
        Some((u16::from_ne_bytes([datagram[4], datagram[5]]), -errno))
    };
    let run = || -> Result<(), &'static str> {
        let socket = netlink(NETLINK_ROUTE, 4 * RCVBUF)?;
        begin(&socket, 0, 30, 0);
        begin(&socket, 0, 1, 0);
        for datagram in 0..10u32 {
            check(
                socket.netlink_rmem.load(Ordering::Relaxed) <= 2 * DATAGRAM,
                "more of a dump was made than half of SO_RCVBUF is for",
            )?;
            let listed = next(&socket, ROOM).map(|datagram| numbers(&datagram));
            let first = 3 * datagram;
            check(
                listed == Ok(vec![first, first + 1, first + 2]),
                "a datagram of a dump is missing or not full",
            )?;
            if datagram == 0 {
                check(
                    end(next(&socket, ROOM)) == Some((NLMSG_ERROR, EBUSY)),
                    "a second dump is not EBUSY",
                )?;
            }
        }
        check(
            end(next(&socket, ROOM)) == Some((NLMSG_DONE, 0))
                && next(&socket, ROOM) == Err(SockError::WouldBlock)
                && matches!(*socket.netlink_dump.lock(), RunningDump::None),
            "a dump does not end with one NLMSG_DONE",
        )?;

        // Later datagrams are as large as the buffer of the reader.
        begin(&socket, 0, 40, EIO);
        let mut listed = Vec::new();
        let last = loop {
            let datagram = next(&socket, 16_384).map_err(|_| "a dump stopped")?;
            if datagram[4..6] == NLMSG_DONE.to_ne_bytes() {
                break datagram;
            }
            listed.push(numbers(&datagram));
        };
        let counts: Vec<usize> = listed.iter().map(Vec::len).collect();
        check(
            counts == [3, 16, 16, 5] && listed.concat().iter().copied().eq(0..40),
            "a dump does not use the room of its reader",
        )?;
        check(
            end(Ok(last)) == Some((NLMSG_DONE, EIO)),
            "the error of a dump is not in its NLMSG_DONE",
        )?;

        // One that cannot start is an error, and leaves the socket free.
        begin(&socket, 1, 0, EINVAL);
        check(
            end(next(&socket, ROOM)) == Some((NLMSG_ERROR, EINVAL))
                && matches!(*socket.netlink_dump.lock(), RunningDump::None),
            "a dump that cannot start is not an error",
        )?;

        // One that finds no room goes on when there is some.
        let small = netlink(NETLINK_ROUTE, RCVBUF)?;
        let acks = vec![reply(NLMSG_ERROR, 0); HELD];
        let _ = small.queue_netlink_replies(&acks);
        begin(&small, 0, 30, 0);
        check(
            next(&small, 64) == Err(SockError::NoBufs),
            "the socket was not told that its dump waits",
        )?;
        for ack in &acks {
            check(next(&small, 64).as_ref() == Ok(ack), "a reply is missing")?;
        }
        let listed = next(&small, ROOM).map(|datagram| numbers(&datagram));
        check(
            listed == Ok(vec![0, 1, 2]),
            "a dump that waited is not whole",
        )?;

        // It ends with the socket.
        check(
            Arc::strong_count(&held) == 2,
            "a dump is kept after its end",
        )?;
        drop(small);
        check(
            Arc::strong_count(&held) == 1,
            "a dump is kept without its socket",
        )
    };
    verdict(run())
}
kernel_test_in!("userspace/socket", smoke_netlink_dump_is_made_as_it_is_read);

/// `netlink_rcv_skb`: a send does not learn of a malformed message, which ends
/// the datagram. The messages before it are handled, and what is no request is
/// only acknowledged.
fn smoke_netlink_datagram_ends_at_a_malformed_message() -> TestResult {
    const KIND: u16 = 0x20;
    const NLM_F_ACK: u16 = 4;
    const NLM_F_CAPPED: u16 = 0x100;
    let run = |protocol| -> Result<(), &'static str> {
        let socket = SocketFile::with_protocol(AF_NETLINK, SOCK_RAW, protocol);
        if protocol == super::NETLINK_NETFILTER {
            // `nfnetlink_rcv` asks for CAP_NET_ADMIN before anything else.
            let admin = NetfilterAdminHandle::for_request(socket.net_ns_id());
            check(
                socket.delegate_netfilter_admin(admin).is_ok(),
                "no authority over netfilter",
            )?;
        }
        let message = |flags: u16, seq: u32| {
            let mut message = reply(KIND, flags);
            message[8..12].copy_from_slice(&seq.to_ne_bytes());
            message
        };
        let mut short = message(NLM_F_ACK, 2);
        short[0..4].copy_from_slice(&15u32.to_ne_bytes());
        let mut long = message(NLM_F_ACK, 2);
        long[0..4].copy_from_slice(&64u32.to_ne_bytes());
        let mut buf = [0u8; 64];
        for bad in [&short[..], &long[..], &short[..15], &b""[..]] {
            check(
                bad.is_empty() || send(&socket, bad, None).ok() == Some(bad.len() as u64),
                "a malformed message made the send fail",
            )?;
            check(
                receive(&socket, &mut buf) == Err(SockError::WouldBlock),
                "a malformed message was answered",
            )?;
            let mut datagram = message(0, 0);
            datagram.extend(message(NLM_F_ACK, 1));
            datagram.extend(bad);
            if bad.len() == 16 {
                datagram.extend(message(NLM_F_ACK, 3));
            }
            check(
                send(&socket, &datagram, None).ok() == Some(datagram.len() as u64),
                "a malformed message at the end made the send fail",
            )?;
            check(
                receive(&socket, &mut buf) == Ok(36)
                    && buf[6..8] == NLM_F_CAPPED.to_ne_bytes()
                    && buf[8..12] == 1u32.to_ne_bytes()
                    && buf[16..20] == [0; 4]
                    && buf[20..36] == message(NLM_F_ACK, 1)[..],
                "the message before a malformed one was not acknowledged",
            )?;
            check(
                receive(&socket, &mut buf) == Err(SockError::WouldBlock),
                "more was answered than the one message that asks for it",
            )?;
        }
        Ok(())
    };
    verdict(
        [
            NETLINK_ROUTE,
            super::NETLINK_GENERIC,
            super::NETLINK_SOCK_DIAG,
            super::NETLINK_NETFILTER,
            super::NETLINK_CRYPTO,
            super::NETLINK_XFRM,
        ]
        .into_iter()
        .try_for_each(run),
    )
}
kernel_test_in!(
    "userspace/socket",
    smoke_netlink_datagram_ends_at_a_malformed_message
);
