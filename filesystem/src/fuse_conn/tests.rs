// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Tests that drive both ends of a connection by hand, with a server that
//! answers when the test says so.

use alloc::boxed::Box;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::future::Future;
use core::pin::Pin;
use core::sync::atomic::{AtomicI32, Ordering};
use core::task::{Context, Poll, Waker};

use narf_kernel_test::{kernel_test_in, TestResult};

use super::*;

type Checked = Result<(), &'static str>;

fn check(ok: bool, why: &'static str) -> Checked {
    ok.then_some(()).ok_or(why)
}

fn result(checked: Checked) -> TestResult {
    match checked {
        Ok(()) => TestResult::Pass,
        Err(why) => TestResult::Fail(why),
    }
}

fn poll_once<F: Future + ?Sized>(future: Pin<&mut F>) -> Poll<F::Output> {
    future.poll(&mut Context::from_waker(Waker::noop()))
}

/// The next message for the server: its header and body.
fn next_message(conn: &FuseConnection) -> Option<(FuseInHeader, Vec<u8>)> {
    let message = conn.dequeue_request()?;
    let header: FuseInHeader = pod_from_bytes(&message)?;
    let body = message
        .get(core::mem::size_of::<FuseInHeader>()..)?
        .to_vec();
    Some((header, body))
}

fn reply(conn: &FuseConnection, unique: u64, error: i32, body: &[u8]) -> Result<(), FsError> {
    let mut message = pod_as_bytes(&FuseOutHeader {
        len: (core::mem::size_of::<FuseOutHeader>() + body.len()) as u32,
        error,
        unique,
    });
    message.extend_from_slice(body);
    conn.complete_reply(&message).map(|_| ())
}

/// `fuse_resend`: what a server has not answered it gets again, before the rest
/// and under a number that says so. Only an answer to that number counts.
fn smoke_fs_fuse_resends_unanswered_requests() -> TestResult {
    result((|| {
        let conn = Arc::new(FuseConnection::new());
        let mut first = Box::pin(conn.request(FuseOpcode::Unlink, 1, b"a\0".to_vec()));
        let mut second = Box::pin(conn.request(FuseOpcode::Unlink, 1, b"b\0".to_vec()));
        let mut third = Box::pin(conn.request(FuseOpcode::Unlink, 1, b"c\0".to_vec()));
        let waiting = poll_once(first.as_mut()).is_pending()
            && poll_once(second.as_mut()).is_pending()
            && poll_once(third.as_mut()).is_pending();
        check(waiting, "a request ended before its answer")?;
        let one = next_message(&conn).ok_or("no first request")?;
        let two = next_message(&conn).ok_or("no second request")?;
        reply(&conn, 0, FUSE_NOTIFY_RESEND, &[]).map_err(|_| "FUSE_NOTIFY_RESEND was refused")?;
        check(
            reply(&conn, one.0.unique, 0, &[]) == Err(FsError::NotFound)
                && poll_once(first.as_mut()).is_pending(),
            "an answer from before the resend was taken",
        )?;
        for sent in [&one, &two] {
            let (header, body) = next_message(&conn).ok_or("a request did not come again")?;
            check(
                header.unique == sent.0.unique | FUSE_UNIQUE_RESEND && body == sent.1,
                "a request came again in another order or shape",
            )?;
        }
        let (header, body) = next_message(&conn).ok_or("the last request is gone")?;
        check(
            header.unique & FUSE_UNIQUE_RESEND == 0 && body == b"c\0",
            "a request that the server had not read was marked",
        )?;
        for unique in [
            two.0.unique | FUSE_UNIQUE_RESEND,
            one.0.unique | FUSE_UNIQUE_RESEND,
            header.unique,
        ] {
            reply(&conn, unique, 0, &[]).map_err(|_| "an answer was refused")?;
        }
        check(
            poll_once(first.as_mut()) == Poll::Ready(Ok(Vec::new()))
                && poll_once(second.as_mut()) == Poll::Ready(Ok(Vec::new()))
                && poll_once(third.as_mut()) == Poll::Ready(Ok(Vec::new()))
                && conn.waiting_requests() == 0,
            "a request did not end with its answer",
        )
    })())
}
kernel_test_in!("filesystem", smoke_fs_fuse_resends_unanswered_requests);

/// `args->end` of a background request runs once: with the answer, with the
/// server's error, or with the end of the connection. A server that holds one
/// for longer than its own timeout loses the connection.
fn smoke_fs_fuse_background_requests_end() -> TestResult {
    static ENDED: AtomicI32 = AtomicI32::new(0);
    let submit = |conn: &FuseConnection| {
        let body = pod_as_bytes(&FuseReadIn {
            size: 4,
            ..Default::default()
        });
        conn.submit_background(
            FuseRequestContext::default(),
            FuseOpcode::Read,
            2,
            &[&body],
            Some(Box::new(|answer| {
                let outcome = answer.map_or_else(|error| error, |data| data.len() as i32);
                ENDED.store(outcome, Ordering::Relaxed);
            })),
        );
    };
    result((|| {
        let conn = FuseConnection::new();
        for (error, body, outcome) in [(0, &b"abc"[..], 3), (-5, &[][..], -5)] {
            submit(&conn);
            let (header, _) = next_message(&conn).ok_or("no background request")?;
            reply(&conn, header.unique, error, body).map_err(|_| "an answer was refused")?;
            check(
                ENDED.swap(0, Ordering::Relaxed) == outcome,
                "a background request did not end with its answer",
            )?;
        }
        submit(&conn);
        let (header, _) = next_message(&conn).ok_or("no third request")?;
        check(
            reply(&conn, header.unique, 0, b"12345") == Err(FsError::InvalidData)
                && ENDED.swap(0, Ordering::Relaxed) == -5,
            "an answer that is too long must be EINVAL, and EIO to the request",
        )?;

        // One is with the server, the other waits behind it.
        conn.__test_set_background_limits(1, 1);
        submit(&conn);
        submit(&conn);
        let now = narf_time::monotonic_ns();
        conn.abort_expired(u64::MAX);
        check(
            conn.is_connected(),
            "a connection without a timeout timed out",
        )?;
        conn.__test_set_request_timeout_secs(1000);
        conn.abort_expired(now);
        check(conn.is_connected(), "a new request was too old already")?;
        conn.abort_expired(now + 1001 * 1_000_000_000);
        check(!conn.is_connected(), "an old request was let be")?;
        check(
            ENDED.swap(0, Ordering::Relaxed) == -(ENOTCONN as i32)
                && conn.background_requests() == 0,
            "the end of the connection did not end its background requests",
        )?;
        submit(&conn);
        check(
            ENDED.swap(0, Ordering::Relaxed) == -(ENOTCONN as i32) && !conn.has_request(),
            "a dead connection took a background request",
        )
    })())
}
kernel_test_in!("filesystem", smoke_fs_fuse_background_requests_end);

/// `fuse_get_req`: a request that comes while the FUSE_INIT is with the server
/// goes out after it, and is ECONNREFUSED if that failed.
fn smoke_fs_fuse_requests_wait_for_the_init() -> TestResult {
    result((|| {
        for (major, expected) in [
            (FUSE_KERNEL_VERSION, Ok(())),
            (FUSE_KERNEL_VERSION + 1, Err(FsError::ConnectionRefused)),
        ] {
            let conn = Arc::new(FuseConnection::new());
            let fs = FuseFs::new("fuse-init", Arc::clone(&conn));
            fs.expect_init();
            let mut early = Box::pin(conn.request_syncfs());
            check(
                poll_once(early.as_mut()).is_pending() && !conn.has_request(),
                "a request went ahead of the FUSE_INIT",
            )?;
            let mut init = Box::pin(fs.init());
            check(poll_once(init.as_mut()).is_pending(), "no FUSE_INIT")?;
            let (header, _) = next_message(&conn).ok_or("no FUSE_INIT message")?;
            check(
                header.opcode == FuseOpcode::Init as u32 && !conn.has_request(),
                "the FUSE_INIT was not the only message",
            )?;
            let out = pod_as_bytes(&FuseInitOut {
                major,
                minor: FUSE_KERNEL_MINOR_VERSION,
                max_readahead: 0,
                flags: 0,
                max_background: 0,
                congestion_threshold: 0,
                max_write: 4096,
                time_gran: 1,
                max_pages: 0,
                map_alignment: 0,
                flags2: 0,
                max_stack_depth: 0,
                request_timeout: 0,
                unused: [0; 11],
            });
            reply(&conn, header.unique, 0, &out).map_err(|_| "the answer was refused")?;
            check(poll_once(init.as_mut()).is_ready(), "the FUSE_INIT goes on")?;
            let ended = match poll_once(early.as_mut()) {
                Poll::Ready(ended) => ended,
                Poll::Pending => {
                    let (header, _) = next_message(&conn).ok_or("the request never went out")?;
                    reply(&conn, header.unique, 0, &[]).map_err(|_| "a refused answer")?;
                    match poll_once(early.as_mut()) {
                        Poll::Ready(ended) => ended,
                        Poll::Pending => return Err("the request did not end"),
                    }
                }
            };
            check(ended == expected, "the FUSE_INIT's end was not heeded")?;
        }
        Ok(())
    })())
}
kernel_test_in!("filesystem", smoke_fs_fuse_requests_wait_for_the_init);
