// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source (v7.1-rc5): net/unix/garbage.c, net/unix/af_unix.c
// (unix_attach_fds, unix_detach_fds, unix_peek_fds)
// Linux kernel credits: see LICENSES.md.

//! Files in flight: who they are counted for and up to where, and that
//! sockets which are queued in each other all go when nobody has them.

use alloc::vec;
use core::sync::atomic::Ordering;
use narf_lib::tcb_arena::{TcbArc, TcbWeak};

use super::{collect, ScmRightsFile, SOCKETS_IN_FLIGHT};
use crate::abi_test_support::*;
use crate::fd::{self, FdEntry};
use crate::socket::{
    SockAddr, SockError, SocketFile, SocketOp, SocketOpResult, AF_UNIX, MSG_PEEK, SOCK_DGRAM,
    SOCK_SEQPACKET, SOCK_STREAM,
};
use crate::ucounts::{Counted, Ucounts};

const RLIMIT_NOFILE: usize = 7;

fn right(socket: &TcbArc<SocketFile>) -> ScmRightsFile {
    ScmRightsFile {
        ops: socket.clone(),
        status_flags: 0,
        description: None,
    }
}

/// Queue `passed` for the peer of `from`, with one byte.
fn pass(from: &SocketFile, passed: &TcbArc<SocketFile>) -> Result<(), SockError> {
    from.unix_sendmsg(b"x", vec![right(passed)], None)
        .map(|_| ())
}

/// Receive one message of `socket` and the files in it.
fn receive(
    socket: &TcbArc<SocketFile>,
    flags: u32,
) -> Result<vec::Vec<ScmRightsFile>, &'static str> {
    let mut byte = [0u8; 1];
    match socket.dispatch_op(SocketOp::Recv {
        buf: &mut byte,
        flags,
    }) {
        SocketOpResult::Received { n: 1, .. } => Ok(socket.unix_take_recv_fds()),
        _ => Err("nothing to receive"),
    }
}

fn check(ok: bool, msg: &'static str) -> Result<(), &'static str> {
    ok.then_some(()).ok_or(msg)
}

fn in_flight_of(uid: u32) -> i64 {
    Ucounts::of(0, uid, None).get(Counted::RightsInFlight)
}

/// `too_many_unix_fds`: a user may have as many files in flight as the sending
/// task may have open, and one more. That is each user's own count, a receive
/// gives one back, and authority over limits is not bound by it.
fn smoke_unix_rights_in_flight_are_limited_for_each_user() -> TestResult {
    const USER: u32 = 990_011;
    const OTHER: u32 = 990_012;
    const CAP_SYS_RESOURCE: u64 = 1 << 24;
    fn become_user(uid: u32, caps: u64) {
        crate::handlers::__test_set_all_ids(FAKE_TASK, uid, uid);
        crate::handlers::__test_set_caps(FAKE_TASK, caps, caps);
    }
    with_setup(|| {
        check(
            crate::handlers::__test_set_rlimit(FAKE_TASK, RLIMIT_NOFILE, 4, 4096),
            "RLIMIT_NOFILE was not set",
        )?;
        for kind in [SOCK_STREAM, SOCK_SEQPACKET] {
            let (from, to) = SocketFile::unix_pair(kind);
            let passed = SocketFile::new(AF_UNIX, SOCK_STREAM);
            become_user(USER, 0);
            for _ in 0..5 {
                pass(&from, &passed).map_err(|_| "a send within the limit failed")?;
            }
            check(
                matches!(pass(&from, &passed), Err(SockError::TooManyRefs)),
                "a send over the limit is not ETOOMANYREFS",
            )?;
            check(in_flight_of(USER) == 5, "the count is not what is queued")?;
            check(
                matches!(from.unix_sendmsg(b"x", vec![], None), Ok(1)),
                "a send without files failed",
            )?;

            become_user(OTHER, 0);
            check(
                pass(&from, &passed).is_ok() && in_flight_of(OTHER) == 1,
                "one user's files count for another",
            )?;
            become_user(USER, CAP_SYS_RESOURCE);
            check(
                pass(&from, &passed).is_ok() && in_flight_of(USER) == 6,
                "CAP_SYS_RESOURCE is bound by the limit",
            )?;
            become_user(USER, 0);

            check(
                receive(&to, MSG_PEEK)?.len() == 1 && in_flight_of(USER) == 6,
                "a peek changed the count, or did not give the file",
            )?;
            for left in [5, 4] {
                check(
                    receive(&to, 0)?.len() == 1 && in_flight_of(USER) == left,
                    "a receive did not give the file and its count back",
                )?;
            }
            check(
                pass(&from, &passed).is_ok(),
                "a send failed that is within the limit again",
            )?;
            drop(to);
            check(
                (in_flight_of(USER), in_flight_of(OTHER)) == (0, 0)
                    && TcbArc::strong_count(&passed) == 1,
                "closing the receiver left files in flight",
            )?;
        }
        Ok(())
    })
}
kernel_test_in!(
    "userspace/socket",
    smoke_unix_rights_in_flight_are_limited_for_each_user
);

/// Sockets queued one in the other all go with the last one, however many.
fn smoke_unix_nested_sockets_close_one_after_the_other() -> TestResult {
    const DEPTH: usize = 1024;
    with_setup(|| {
        let before = SOCKETS_IN_FLIGHT.load(Ordering::Acquire);
        for kind in [SOCK_STREAM, SOCK_SEQPACKET] {
            let mut outer = SocketFile::new(AF_UNIX, SOCK_STREAM);
            let innermost = TcbArc::downgrade(&outer);
            for _ in 0..DEPTH {
                let (from, to) = SocketFile::unix_pair(kind);
                pass(&from, &outer).map_err(|_| "could not queue a socket")?;
                outer = to;
            }
            check(
                innermost.strong_count() == 1
                    && SOCKETS_IN_FLIGHT.load(Ordering::Acquire) == before + DEPTH,
                "a queue does not hold its socket",
            )?;
            // The file that is received stays, and what is queued in it.
            let received = receive(&outer, 0)?;
            drop(outer);
            check(
                received.len() == 1 && innermost.strong_count() == 1,
                "closing the outermost socket closed one that was received",
            )?;
            drop(received);
            check(
                innermost.strong_count() == 0
                    && SOCKETS_IN_FLIGHT.load(Ordering::Acquire) == before,
                "a socket was left when the last one that led to it closed",
            )?;
        }
        Ok(())
    })
}
kernel_test_in!(
    "userspace/socket",
    smoke_unix_nested_sockets_close_one_after_the_other
);

/// A descriptor for `socket`.
fn install(socket: TcbArc<SocketFile>) -> Result<u64, &'static str> {
    let entry = FdEntry {
        ops: socket,
        offset: 0,
        flags: 0,
        status_flags: 0,
    };
    fd::install(FAKE_TASK, entry)
        .map(u64::from)
        .ok_or("no descriptor")
}

fn close(fd: u64) -> Result<(), &'static str> {
    check(
        call(Syscall::Close.raw(), a0(fd)) == Some(0),
        "close failed",
    )
}

fn gone(sockets: &[TcbWeak<SocketFile>]) -> bool {
    sockets.iter().all(|socket| socket.strong_count() == 0)
}

/// `unix_gc`: sockets that only their own queues hold are freed when the last
/// descriptor closes, and not while one of them can still be received.
fn smoke_unix_sockets_queued_in_each_other_are_collected() -> TestResult {
    with_setup(|| {
        let before = SOCKETS_IN_FLIGHT.load(Ordering::Acquire);
        for kind in [SOCK_STREAM, SOCK_SEQPACKET, SOCK_DGRAM] {
            let (a, b) = SocketFile::unix_pair(kind);
            let bystander = SocketFile::new(AF_UNIX, SOCK_STREAM);
            let sockets = [TcbArc::downgrade(&a), TcbArc::downgrade(&b)];
            // Each end is in the queue of the other, one of them twice.
            let queued = pass(&a, &a).and(pass(&b, &b)).and(pass(&a, &a));
            check(
                queued.and(pass(&a, &bystander)).is_ok(),
                "could not queue the sockets",
            )?;
            let (a, b) = (install(a)?, install(b)?);
            close(a)?;
            check(
                !sockets.iter().any(|socket| socket.strong_count() == 0),
                "a socket went that an open one can still receive",
            )?;
            close(b)?;
            check(
                gone(&sockets)
                    && TcbArc::strong_count(&bystander) == 1
                    && SOCKETS_IN_FLIGHT.load(Ordering::Acquire) == before,
                "sockets that only hold each other were left",
            )?;
        }

        // A bound datagram socket that is queued in itself.
        let own = SocketFile::new(AF_UNIX, SOCK_DGRAM);
        let addr = SockAddr {
            family: AF_UNIX,
            body: b"\0narf-test-scm-own-queue".to_vec(),
        };
        check(
            matches!(
                own.dispatch_op(SocketOp::Bind { addr: addr.clone() }),
                SocketOpResult::Ok(0)
            ) && own
                .unix_dgram_sendmsg(b"x", 0, Some(addr), vec![right(&own)], None)
                .is_ok(),
            "could not queue a datagram socket in itself",
        )?;
        let socket = [TcbArc::downgrade(&own)];
        close(install(own)?)?;
        check(
            gone(&socket) && SOCKETS_IN_FLIGHT.load(Ordering::Acquire) == before,
            "a socket that only its own queue holds was left",
        )
    })
}
kernel_test_in!(
    "userspace/socket",
    smoke_unix_sockets_queued_in_each_other_are_collected
);

/// A search leaves what somebody still has as it is: here an open socket, the
/// one queued in it, and the open one again in that one's queue.
fn smoke_unix_collection_keeps_what_can_be_received() -> TestResult {
    with_setup(|| {
        let (open, peer) = SocketFile::unix_stream_pair();
        let (inner, inner_peer) = SocketFile::unix_stream_pair();
        let socket = TcbArc::downgrade(&inner);
        check(
            pass(&peer, &inner).and(pass(&inner_peer, &open)).is_ok(),
            "could not queue the sockets",
        )?;
        drop((peer, inner_peer, inner));
        collect();
        let received = receive(&open, 0)?;
        check(
            received.len() == 1 && socket.strong_count() == 1,
            "the open socket did not receive the one queued in it",
        )?;
        let inner = socket.upgrade().ok_or("the received socket is closed")?;
        let back = receive(&inner, 0)?;
        let same: TcbArc<dyn narf_filesystem::FileOps> = open.clone();
        check(
            matches!(&back[..], [file] if TcbArc::ptr_eq(&file.ops, &same)),
            "the inner socket lost what was queued in it",
        )
    })
}
kernel_test_in!(
    "userspace/socket",
    smoke_unix_collection_keeps_what_can_be_received
);
