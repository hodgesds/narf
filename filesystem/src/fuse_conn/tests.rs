// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Tests that drive both ends of a connection by hand, with a server that
//! answers when the test says so.

use alloc::boxed::Box;
use alloc::vec::Vec;
use core::future::Future;
use core::pin::Pin;
use core::sync::atomic::{AtomicI32, Ordering};
use core::task::{Context, Poll, Waker};
use narf_lib::tcb_arena::TcbArc;

use narf_kernel_test::{kernel_test_in, TestResult};

use super::*;
use crate::tests::opened;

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
        let conn = TcbArc::new(FuseConnection::new());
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
            let conn = TcbArc::new(FuseConnection::new());
            let fs = FuseFs::new("fuse-init", TcbArc::clone(&conn));
            let unique = fs.send_init().map_err(|_| "no FUSE_INIT")?;
            let mut early = Box::pin(conn.request_syncfs());
            check(
                poll_once(early.as_mut()).is_pending(),
                "a request did not wait for the FUSE_INIT",
            )?;
            let mut init = Box::pin(fs.process_init_reply(unique));
            check(poll_once(init.as_mut()).is_pending(), "no answer yet")?;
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

/// What a server says to a request: the body of its answer or its error, `None`
/// for no answer.
type Answer = Option<Result<Vec<u8>, i32>>;

/// Drive `future` while `server` answers what it is sent.
fn serve<F: Future>(
    conn: &FuseConnection,
    future: F,
    server: &dyn Fn(&FuseInHeader, &[u8]) -> Answer,
) -> Result<F::Output, &'static str> {
    let mut future = core::pin::pin!(future);
    for _ in 0..1000 {
        if let Poll::Ready(output) = poll_once(future.as_mut()) {
            return Ok(output);
        }
        serve_queued(conn, server);
    }
    Err("a served request did not end")
}

/// Have `server` answer what is queued.
fn serve_queued(conn: &FuseConnection, server: &dyn Fn(&FuseInHeader, &[u8]) -> Answer) {
    while let Some((header, body)) = next_message(conn) {
        if let Some(answer) = server(&header, &body) {
            let (error, body) = match answer {
                Ok(body) => (0, body),
                Err(errno) => (-errno, Vec::new()),
            };
            let _ = reply(conn, header.unique, error, &body);
        }
    }
}

/// The attributes of a node of 5 bytes.
fn node_attr(nodeid: u64, mode: u32) -> FuseAttr {
    FuseAttr {
        ino: nodeid,
        size: 5,
        mode,
        nlink: 1,
        ..Default::default()
    }
}

/// `fuse_dentry_revalidate` and `fuse_update_get_attr`: a name and attributes
/// that the server gave a time for are not asked for again while they hold, nor
/// is a name that is not there. A notification ends that, and so does what is
/// done to the name here. The server is told how often it named a node once
/// nothing uses it.
fn smoke_fs_fuse_names_and_attributes_hold() -> TestResult {
    use core::cell::Cell;

    result((|| {
        let conn = TcbArc::new(FuseConnection::new());
        let fs = FuseFs::new("fuse-names", TcbArc::clone(&conn));
        let root = fs.root();
        let (lookups, getattrs, forgotten) = (Cell::new(0), Cell::new(0), Cell::new(0));
        let valid = Cell::new(1000);
        // `file` is node 2, and `gone` is not there for as long.
        let server = |header: &FuseInHeader, body: &[u8]| -> Answer {
            let attr = node_attr(2, S_IFREG | 0o644);
            let is = |opcode: FuseOpcode| header.opcode == opcode as u32;
            if is(FuseOpcode::Lookup) {
                lookups.set(lookups.get() + 1);
                return Some(Ok(pod_as_bytes(&FuseEntryOut {
                    nodeid: if body == b"file\0" { 2 } else { 0 },
                    entry_valid: valid.get(),
                    attr_valid: valid.get(),
                    attr,
                    ..Default::default()
                })));
            }
            if is(FuseOpcode::Getattr) {
                getattrs.set(getattrs.get() + 1);
                return Some(Ok(pod_as_bytes(&FuseAttrOut {
                    attr_valid: valid.get(),
                    attr,
                    ..Default::default()
                })));
            }
            if is(FuseOpcode::BatchForget) {
                let one = body.get(core::mem::size_of::<FuseBatchForgetIn>()..)?;
                forgotten.set(pod_from_bytes::<FuseForgetOne>(one)?.nlookup);
                return None;
            }
            is(FuseOpcode::Unlink).then(|| Ok(Vec::new()))
        };
        let look = |name: &'static str| serve(&conn, root.lookup_async(name), &server);
        let asked = |expected: i32, why: &'static str| check(lookups.replace(0) == expected, why);

        let first = look("file")?.map_err(|_| "no file")?;
        let again = look("file")?.map_err(|_| "no file the second time")?;
        asked(1, "a name that holds was asked for again")?;
        check(
            look("gone")?.is_err() && look("gone")?.is_err(),
            "a name that is not there was found",
        )?;
        asked(1, "a missing name that holds was asked for again")?;
        serve(&conn, again.stat_async(), &server)?.map_err(|_| "stat failed")?;
        check(
            getattrs.get() == 0 && again.attrs_due(STATX_BASIC_STATS, StatSync::Force),
            "attributes that hold were asked for, or not even where statx wants it",
        )?;
        let node = conn.ilookup(2).map_err(|_| "no inode")?;
        node.outdate(STATX_ATIME);
        let after_read =
            again.refresh_mode().is_none() && again.attrs_due(STATX_BASIC_STATS, StatSync::AsStat);
        node.known.lock().stale = 0;
        drop(node);
        check(
            after_read,
            "a read put the mode out of date, or not the times",
        )?;
        drop(again);

        // The server takes back what it said of a name, of all, and of the node.
        let entry = |flags: u32| {
            let mut body = pod_as_bytes(&FuseNotifyInvalEntryOut {
                parent: FUSE_ROOT_ID,
                namelen: 4,
                flags,
            });
            body.extend_from_slice(b"file\0");
            reply(&conn, 0, FUSE_NOTIFY_INVAL_ENTRY, &body)
        };
        check(
            entry(0) == Ok(()) && entry(0) == Err(FsError::NotFound),
            "a known name was not invalidated, or an unknown one was",
        )?;
        look("file")?.map_err(|_| "no file after FUSE_NOTIFY_INVAL_ENTRY")?;
        asked(1, "an invalidated name was not asked for")?;
        check(
            entry(FUSE_EXPIRE_ONLY) == Ok(()) && entry(FUSE_EXPIRE_ONLY) == Ok(()),
            "a name is no longer known because it expired",
        )?;
        look("file")?.map_err(|_| "no file after FUSE_EXPIRE_ONLY")?;
        asked(1, "an expired name was not asked for")?;
        reply(&conn, 0, FUSE_NOTIFY_INC_EPOCH, &[]).map_err(|_| "no epoch")?;
        look("file")?.map_err(|_| "no file after FUSE_NOTIFY_INC_EPOCH")?;
        asked(1, "a name of an earlier epoch was not asked for")?;
        let inval = pod_as_bytes(&FuseNotifyInvalInodeOut {
            ino: 2,
            offset: -1,
            len: 0,
        });
        reply(&conn, 0, FUSE_NOTIFY_INVAL_INODE, &inval).map_err(|_| "no invalidation")?;
        serve(&conn, first.stat_async(), &server)?.map_err(|_| "stat failed")?;
        check(getattrs.get() == 1, "invalidated attributes were shown")?;

        // An answer from before an invalidation is not kept.
        entry(0).map_err(|_| "the name is not known")?;
        let mut late = root.lookup_async("file");
        check(poll_once(late.as_mut()).is_pending(), "no lookup")?;
        let (header, body) = next_message(&conn).ok_or("no FUSE_LOOKUP")?;
        let answer = server(&header, &body)
            .and_then(Result::ok)
            .ok_or("no answer")?;
        reply(&conn, header.unique, 0, &answer).map_err(|_| "a refused answer")?;
        let _ = entry(0);
        check(poll_once(late.as_mut()).is_ready(), "the lookup goes on")?;
        drop(late);
        look("file")?.map_err(|_| "no file after a late answer")?;
        asked(2, "a name was kept that was invalidated on its way")?;

        // Gone by our own doing, and with no time given.
        serve(&conn, root.unlink("file"), &server)?.map_err(|_| "unlink failed")?;
        valid.set(0);
        look("file")?.map_err(|_| "no file after an unlink")?;
        look("file")?.map_err(|_| "no file after an unlink")?;
        asked(2, "a name without a time was not asked for each time")?;

        // Eight answers named the node.
        drop(first);
        serve_queued(&conn, &server);
        check(
            forgotten.get() == 8,
            "the server was not told how often it had named the node",
        )
    })())
}
kernel_test_in!("filesystem", smoke_fs_fuse_names_and_attributes_hold);

/// Whoever asks may not keep the set-user-ID bit, has the record locks of owner
/// 9, and is in the group 77.
static PLAIN_CALLER: FuseCallerProvider = FuseCallerProvider {
    ids: FuseCaller::default,
    in_user_ns: |_| true,
    keeps_suidgid: || false,
    lock_owner: || 9,
    in_group: |gid| gid == 77,
};

/// Run `checks` as [`PLAIN_CALLER`].
fn as_plain_caller(checks: impl FnOnce() -> Checked) -> TestResult {
    let before = __test_swap_caller_provider(Some(&PLAIN_CALLER));
    let checked = checks();
    __test_swap_caller_provider(before);
    result(checked)
}

fn entry_of(nodeid: u64, mode: u32) -> FuseEntryOut {
    FuseEntryOut {
        nodeid,
        attr: node_attr(nodeid, mode),
        ..Default::default()
    }
}

/// `fuse_send_open`, `fuse_create_open` and `fuse_release`: the server sees the
/// flags of the open, but for those that are over with it, the mode of a new
/// file with the umask beside it, and whom to take the set-user-ID bit from.
fn smoke_fs_fuse_open_passes_the_flags_on() -> TestResult {
    use core::cell::Cell;
    const O_WRONLY: u32 = 1;
    const O_APPEND: u32 = 0o2000;

    as_plain_caller(|| {
        let conn = TcbArc::new(FuseConnection::new());
        let flags = FuseInitFlag::AtomicOTrunc as u64
            | FuseInitFlag::HandleKillprivV2 as u64
            | FuseInitFlag::DontMask as u64;
        conn.negotiated_flags.store(flags, Ordering::Release);
        let fs = FuseFs::new("fuse-open", TcbArc::clone(&conn));
        let root = fs.root();
        let opened = Cell::new((0, 0));
        let created = Cell::new((0, 0, 0));
        let written = Cell::new((0, 0));
        let released = Cell::new(0);
        let changed = Cell::new((0, 0));
        let server = |header: &FuseInHeader, body: &[u8]| -> Answer {
            let is = |opcode: FuseOpcode| header.opcode == opcode as u32;
            let entry = pod_as_bytes(&entry_of(2, S_IFREG | 0o644));
            let open = pod_as_bytes(&FuseOpenOut {
                fh: 7,
                ..Default::default()
            });
            Some(Ok(if is(FuseOpcode::Lookup) {
                entry
            } else if is(FuseOpcode::Open) {
                let input: FuseOpenIn = pod_from_bytes(body)?;
                opened.set((input.flags, input.open_flags));
                open
            } else if is(FuseOpcode::Create) {
                let input: FuseCreateIn = pod_from_bytes(body)?;
                created.set((input.flags, input.mode, input.open_flags));
                [entry, open].concat()
            } else if is(FuseOpcode::Write) {
                let input: FuseWriteIn = pod_from_bytes(body)?;
                written.set((input.flags, input.write_flags & FUSE_WRITE_KILL_SUIDGID));
                pod_as_bytes(&FuseWriteOut {
                    size: input.size,
                    padding: 0,
                })
            } else if is(FuseOpcode::Setattr) {
                let input: FuseSetattrIn = pod_from_bytes(body)?;
                changed.set((input.valid, input.lock_owner));
                pod_as_bytes(&FuseAttrOut {
                    attr: node_attr(2, S_IFREG | 0o644),
                    ..Default::default()
                })
            } else if is(FuseOpcode::Release) {
                released.set(pod_from_bytes::<FuseReleaseIn>(body)?.flags);
                Vec::new()
            } else {
                return None;
            }))
        };
        let node = serve(&conn, root.lookup_async("f"), &server)?.map_err(|_| "no file")?;
        let flags = O_WRONLY | O_APPEND | O_TRUNC;
        let open = node.open_file(flags | O_EXCL | O_NOCTTY | 0o100, false);
        let open = open.ok_or("nothing to open")?;
        let file = serve(&conn, open, &server)?.map_err(|_| "the open failed")?;
        check(
            opened.get() == (flags, FUSE_OPEN_KILL_SUIDGID),
            "FUSE_OPEN did not get the flags of the open",
        )?;
        check(
            file.truncated_by_open() && file.stat().size == 0 && !node.truncated_by_open(),
            "the server cut the file off, and it still shows its size",
        )?;
        file.status_flags_changed(0, O_APPEND);
        let write = serve(&conn, file.write(0, b"data"), &server)?;
        check(
            write == Ok(4) && written.get() == (O_WRONLY, FUSE_WRITE_KILL_SUIDGID),
            "FUSE_WRITE did not get the flags that the file has now",
        )?;
        serve(&conn, file.truncate(5), &server)?.map_err(|_| "truncate failed")?;
        let through = FATTR_SIZE | FATTR_FH | FATTR_LOCKOWNER | FATTR_KILL_SUIDGID;
        check(
            changed.get() == (through, 9),
            "a new size did not come through the open file and its caller",
        )?;
        // A watch keeps the inode, and not the open file.
        let watched = crate::HeldInode::of_file(TcbArc::clone(&file));
        drop(file);
        serve_queued(&conn, &server);
        check(released.get() == O_WRONLY, "FUSE_RELEASE got other flags")?;
        drop(watched);

        // A server that takes the umask off itself gets all of the mode.
        for (dont_mask, mode) in [(true, 0o666), (false, 0)] {
            if !dont_mask {
                conn.negotiated_flags.store(0, Ordering::Release);
            }
            let what = ServedCreate::Open {
                name: "new",
                flags: 0o302,
            };
            let made = root.create_served(what, 0o666).ok_or("nothing to make")?;
            let made = serve(&conn, made, &server)?.map_err(|_| "FUSE_CREATE failed")?;
            let mode = match mode {
                0 => 0o666 & !request_context().umask,
                mode => mode,
            };
            check(
                created.get() == (0o302, S_IFREG | mode, 0) && made.open_file(2, true).is_none(),
                "FUSE_CREATE got another mode, or the file did not come open",
            )?;
        }
        Ok(())
    })
}
kernel_test_in!("filesystem", smoke_fs_fuse_open_passes_the_flags_on);

/// `fuse_file_io_open`: a file on a backing and one that uses the page cache are
/// not open on one inode at a time. An open that the server answers so is EIO.
/// A file with FOPEN_NONSEEKABLE has no position to choose.
fn smoke_fs_fuse_open_modes_exclude_each_other() -> TestResult {
    use core::cell::Cell;

    result((|| {
        let conn = TcbArc::new(FuseConnection::new());
        conn.__test_negotiate_passthrough(1);
        let store = crate::MemFs::with_seeds("fuse-modes", &[("f", b"back")]);
        let backing = store.root().lookup("f").ok_or("no backing file")?;
        let id = conn.register_backing(opened(backing, true), true);
        let id = id.map_err(|_| "no backing")? as u32;
        let fs = FuseFs::new("fuse-modes", TcbArc::clone(&conn));
        let answer = Cell::new(0);
        let releases = Cell::new(0);
        let server = |header: &FuseInHeader, _: &[u8]| -> Answer {
            let is = |opcode: FuseOpcode| header.opcode == opcode as u32;
            Some(Ok(if is(FuseOpcode::Lookup) {
                pod_as_bytes(&entry_of(2, S_IFREG | 0o644))
            } else if is(FuseOpcode::Open) {
                pod_as_bytes(&FuseOpenOut {
                    fh: 7,
                    open_flags: answer.get(),
                    padding: id,
                })
            } else if is(FuseOpcode::Release) {
                releases.set(releases.get() + 1);
                Vec::new()
            } else {
                return None;
            }))
        };
        let root = fs.root();
        let node = serve(&conn, root.lookup_async("f"), &server)?.map_err(|_| "no file")?;
        let open = |flags: u32| {
            answer.set(flags);
            let open = node.open_file(2, false).ok_or("nothing to open")?;
            serve(&conn, open, &server)
        };
        let eio =
            |opened: Result<TcbArc<dyn FileOps>, FsError>| matches!(opened, Err(FsError::Io(_)));

        let cached = open(FOPEN_NONSEEKABLE)?.map_err(|_| "a plain open failed")?;
        check(
            !cached.positioned() && node.positioned(),
            "FOPEN_NONSEEKABLE is lost",
        )?;
        let direct = open(FOPEN_DIRECT_IO)?.map_err(|_| "a direct open failed")?;
        check(
            eio(open(FOPEN_PASSTHROUGH)?),
            "a backing went with a file that uses the page cache",
        )?;
        drop(cached);
        drop(direct);
        let through = open(FOPEN_PASSTHROUGH)?.map_err(|_| "passthrough failed")?;
        let again = open(FOPEN_PASSTHROUGH)?.map_err(|_| "a second passthrough failed")?;
        check(
            eio(open(0)?) && eio(open(FOPEN_DIRECT_IO)?),
            "a file without the backing went with those that have it",
        )?;
        check(
            eio(open(FOPEN_PASSTHROUGH | FOPEN_KEEP_CACHE)?),
            "a backing went with FOPEN_KEEP_CACHE",
        )?;
        drop((through, again));
        drop(open(0)?.map_err(|_| "the backing outlasted its files")?);
        serve_queued(&conn, &server);
        // Four opens failed after the server had opened the file.
        check(releases.get() == 9, "an open file was not released")
    })())
}
kernel_test_in!("filesystem", smoke_fs_fuse_open_modes_exclude_each_other);

/// What FUSE_READ asks for: the number of the request, the page and the length.
fn next_read(conn: &FuseConnection) -> Option<(u64, u64, usize)> {
    let (header, body) = next_message(conn)?;
    let input: FuseReadIn = pod_from_bytes(&body)?;
    let read = header.opcode == FuseOpcode::Read as u32 && input.offset % PAGE == 0;
    read.then_some((header.unique, input.offset / PAGE, input.size as usize))
}

/// A regular file on `conn`, node 2 of `size` bytes, open with `flags`; the
/// server answers the open with `open_flags`.
fn open_node(
    conn: &TcbArc<FuseConnection>,
    size: u64,
    flags: u32,
    open_flags: u32,
) -> Result<TcbArc<dyn FileOps>, &'static str> {
    let fs = FuseFs::new("fuse-node", TcbArc::clone(conn));
    let server = |header: &FuseInHeader, _: &[u8]| -> Answer {
        let is = |opcode: FuseOpcode| header.opcode == opcode as u32;
        Some(Ok(if is(FuseOpcode::Lookup) {
            let mut entry = entry_of(2, S_IFREG | 0o644);
            entry.attr.size = size;
            entry.attr_valid = 1000;
            pod_as_bytes(&entry)
        } else if is(FuseOpcode::Open) {
            pod_as_bytes(&FuseOpenOut {
                fh: 7,
                open_flags,
                padding: 0,
            })
        } else {
            return None;
        }))
    };
    let node = serve(conn, fs.root().lookup_async("f"), &server)?.map_err(|_| "no file")?;
    let open = node.open_file(flags, false).ok_or("nothing to open")?;
    let file = serve(conn, open, &server)?.map_err(|_| "the open failed")?;
    Ok(file)
}

/// `fuse_readahead`, `fuse_read_folio`: what is read ahead does not wait for the
/// server and comes in one request, later reads take it from the page cache, and
/// what the server failed to give is asked for again by whoever reads it.
fn smoke_fs_fuse_reads_through_the_page_cache() -> TestResult {
    const P: usize = PAGE_SIZE;
    result((|| {
        let conn = TcbArc::new(FuseConnection::new());
        let flags = FuseInitFlag::AsyncRead as u64;
        conn.negotiated_flags.store(flags, Ordering::Release);
        let file = open_node(&conn, 40 * PAGE, 0, FOPEN_KEEP_CACHE)?;
        check(
            file.read_ahead_pages() == Some(cache::READAHEAD_PAGES),
            "a cached file is not read ahead",
        )?;
        let ahead = |page: u64, pages: u64, needed: u64| {
            let mut ahead = file.read_ahead(page * PAGE, pages * PAGE, needed * PAGE);
            check(
                poll_once(ahead.as_mut()) == Poll::Ready(Ok(())),
                "reading ahead waited for the server",
            )
        };
        ahead(0, 4, 1)?;
        let mut buf = alloc::vec![0u8; P];
        let mut read = file.read(0, &mut buf);
        check(
            poll_once(read.as_mut()).is_pending(),
            "a page came from nowhere",
        )?;
        let (unique, page, size) = next_read(&conn).ok_or("nothing was read ahead")?;
        check(
            (page, size) == (0, 4 * P) && !conn.has_request(),
            "the pages were not asked for at once",
        )?;
        let data: Vec<u8> = (0..4 * P).map(|at| (at / P) as u8 + 1).collect();
        reply(&conn, unique, 0, &data).map_err(|_| "an answer was refused")?;
        check(
            poll_once(read.as_mut()) == Poll::Ready(Ok(P)),
            "the read did not end with the answer",
        )?;
        drop(read);
        let mut later = alloc::vec![0u8; 2 * P];
        let again = poll_once(file.read(PAGE + 5, &mut later).as_mut());
        check(
            buf == data[..P]
                && again == Poll::Ready(Ok(2 * P))
                && later == data[P + 5..3 * P + 5]
                && !conn.has_request(),
            "a read did not come from the page cache",
        )?;

        // The server is busy: only what the reader itself needs.
        conn.max_pages.store(1, Ordering::Release);
        conn.__test_set_background_limits(2, 1);
        ahead(10, 3, 11)?;
        let (unique, page, _) = next_read(&conn).ok_or("nothing was read")?;
        check(
            page == 10 && !conn.has_request(),
            "a busy server was asked for more than is needed",
        )?;
        reply(&conn, unique, -5, &[]).map_err(|_| "an error was refused")?;
        conn.__test_set_background_limits(12, 9);
        let mut read = file.read(10 * PAGE, &mut buf);
        check(
            poll_once(read.as_mut()).is_pending(),
            "a page that failed was there",
        )?;
        // Asked for in the background, and then by the reader.
        for last in [false, true] {
            let (unique, page, _) = next_read(&conn).ok_or("the page is not asked for")?;
            check(page == 10, "another page is asked for")?;
            reply(&conn, unique, -5, &[]).map_err(|_| "an error was refused")?;
            let ended = match poll_once(read.as_mut()) {
                Poll::Pending => !last,
                Poll::Ready(read) => last && matches!(read, Err(FsError::Io(_))),
            };
            check(ended, "the reader did not get the server's error")?;
        }
        drop(read);

        // What is invalidated on its way does not stay.
        let mut read = file.read(30 * PAGE, &mut buf);
        check(poll_once(read.as_mut()).is_pending(), "page 30 was there")?;
        let (unique, ..) = next_read(&conn).ok_or("page 30 is not asked for")?;
        let inval = pod_as_bytes(&FuseNotifyInvalInodeOut {
            ino: 2,
            offset: 0,
            len: 0,
        });
        reply(&conn, 0, FUSE_NOTIFY_INVAL_INODE, &inval).map_err(|_| "no invalidation")?;
        reply(&conn, unique, 0, &data[..P]).map_err(|_| "an answer was refused")?;
        check(
            poll_once(read.as_mut()).is_pending(),
            "an invalidated page was read",
        )?;
        // A short answer is the end of the file.
        let (unique, page, _) = next_read(&conn).ok_or("page 30 is not asked for again")?;
        reply(&conn, unique, 0, &data[..7]).map_err(|_| "a short answer was refused")?;
        check(
            page == 30 && poll_once(read.as_mut()) == Poll::Ready(Ok(7)),
            "a short answer did not end the read",
        )?;
        drop(read);
        check(
            file.stat().size == 30 * PAGE + 7,
            "a short answer did not end the file",
        )?;
        drop(file);
        Ok(())
    })())
}
kernel_test_in!("filesystem", smoke_fs_fuse_reads_through_the_page_cache);

/// `fuse_direct_io`: FOPEN_DIRECT_IO and O_DIRECT bypass the page cache, with the
/// owner of the caller's record locks. O_DIRECT ends where the file does.
fn smoke_fs_fuse_direct_reads_bypass_the_page_cache() -> TestResult {
    use core::cell::Cell;
    as_plain_caller(|| {
        for (flags, open_flags) in [(0, FOPEN_DIRECT_IO), (open::O_DIRECT, FOPEN_KEEP_CACHE)] {
            let conn = TcbArc::new(FuseConnection::new());
            let file = open_node(&conn, PAGE, flags, open_flags)?;
            let reads = Cell::new(0u8);
            let server = |header: &FuseInHeader, body: &[u8]| -> Answer {
                let input: FuseReadIn = pod_from_bytes(body)?;
                let owned = input.read_flags == FUSE_READ_LOCKOWNER && input.lock_owner == 9;
                let read = header.opcode == FuseOpcode::Read as u32;
                (read && owned && input.flags == flags).then(|| {
                    reads.set(reads.get() + 1);
                    Ok(alloc::vec![reads.get(); input.size as usize])
                })
            };
            let mut buf = [0u8; 100];
            for count in 1..3u8 {
                let read = serve(&conn, file.read(3, &mut buf), &server)?;
                check(
                    read == Ok(100) && buf == [count; 100],
                    "a direct read did not come from the server",
                )?;
            }
            if flags != 0 {
                let past = poll_once(file.read(PAGE, &mut [0]).as_mut());
                check(past == Poll::Ready(Ok(0)), "a read past the end got data")?;
            }
            drop(file);
        }
        Ok(())
    })
}
kernel_test_in!(
    "filesystem",
    smoke_fs_fuse_direct_reads_bypass_the_page_cache
);

/// What FUSE_WRITE brings: the number of the request, the offset and the data.
fn next_write(conn: &FuseConnection) -> Option<(u64, u64, Vec<u8>)> {
    let (header, body) = next_message(conn)?;
    let input: FuseWriteIn = pod_from_bytes(&body)?;
    let data = body.get(core::mem::size_of::<FuseWriteIn>()..)?.to_vec();
    (header.opcode == FuseOpcode::Write as u32 && data.len() == input.size as usize).then_some((
        header.unique,
        input.offset,
        data,
    ))
}

/// The server took `size` bytes of the write `unique`.
fn took(conn: &FuseConnection, unique: u64, size: usize) -> Checked {
    let out = pod_as_bytes(&FuseWriteOut {
        size: size as u32,
        padding: 0,
    });
    reply(conn, unique, 0, &out).map_err(|_| "the answer to a write was refused")
}

/// `fuse_perform_write`: the page cache has a page that was written whole, a page
/// that it had before is changed, and one that is written in part is read when
/// it is needed. What the server did not take is not there.
fn smoke_fs_fuse_writes_through_the_page_cache() -> TestResult {
    const P: usize = PAGE_SIZE;
    result((|| {
        let conn = TcbArc::new(FuseConnection::new());
        let flags = FuseInitFlag::BigWrites as u64;
        conn.negotiated_flags.store(flags, Ordering::Release);
        conn.max_write.store(1 << 20, Ordering::Release);
        let file = open_node(&conn, 4 * PAGE, 2, FOPEN_KEEP_CACHE)?;
        let data = alloc::vec![7u8; P + P / 2];
        let mut write = file.write(PAGE, &data);
        check(
            poll_once(write.as_mut()).is_pending(),
            "a write ended early",
        )?;
        let (unique, at, sent) = next_write(&conn).ok_or("no FUSE_WRITE")?;
        check(
            at == PAGE && sent == data && !conn.has_request(),
            "a write did not reach the server whole",
        )?;
        // A reader of the page waits for the write.
        let mut buf = alloc::vec![0u8; P];
        let mut read = file.read(PAGE, &mut buf);
        check(
            poll_once(read.as_mut()).is_pending() && !conn.has_request(),
            "a page was read that a write was about to change",
        )?;
        took(&conn, unique, data.len())?;
        check(
            poll_once(write.as_mut()) == Poll::Ready(Ok(data.len()))
                && poll_once(read.as_mut()) == Poll::Ready(Ok(P)),
            "a write or a read of its page did not end",
        )?;
        drop((write, read));
        check(
            buf == data[..P] && !conn.has_request(),
            "a written page did not come from the page cache",
        )?;
        let mut read = file.read(2 * PAGE, &mut buf);
        check(
            poll_once(read.as_mut()).is_pending(),
            "half a page was kept",
        )?;
        let (unique, page, _) = next_read(&conn).ok_or("half a page was not read")?;
        reply(&conn, unique, 0, &[1; P]).map_err(|_| "an answer was refused")?;
        check(
            page == 2 && poll_once(read.as_mut()) == Poll::Ready(Ok(P)),
            "the read did not end",
        )?;
        drop(read);

        // Pages 1 and 2 are there now. The server takes less than one page of a
        // write past the end, and then nothing of another.
        let data = alloc::vec![9u8; 4 * P];
        let mut write = file.write(PAGE, &data);
        check(
            poll_once(write.as_mut()).is_pending(),
            "a write ended early",
        )?;
        let (unique, ..) = next_write(&conn).ok_or("no FUSE_WRITE")?;
        took(&conn, unique, P + 1)?;
        check(
            poll_once(write.as_mut()) == Poll::Ready(Ok(P + 1)),
            "a short write did not end",
        )?;
        drop(write);
        let mapping = |page: u64| {
            let kept = fuse_node(&conn).map(|node| node.mapping().lookup(page).is_some());
            kept == Some(true)
        };
        check(
            file.stat().size == 4 * PAGE && mapping(1) && !mapping(2) && !mapping(3),
            "the page cache has what the server did not take",
        )?;
        let mut write = file.write(PAGE, &data[..10]);
        check(
            poll_once(write.as_mut()).is_pending(),
            "a write ended early",
        )?;
        let (unique, ..) = next_write(&conn).ok_or("no FUSE_WRITE")?;
        reply(&conn, unique, -28, &[]).map_err(|_| "an error was refused")?;
        check(
            poll_once(write.as_mut()) == Poll::Ready(Err(FsError::NoSpace)) && !mapping(1),
            "a write that failed left its data behind",
        )
    })())
}
kernel_test_in!("filesystem", smoke_fs_fuse_writes_through_the_page_cache);

/// The inode of node 2.
fn fuse_node(conn: &FuseConnection) -> Option<TcbArc<FuseInode>> {
    conn.ilookup(2).ok()
}

/// `fuse_dio_lock`: with FOPEN_PARALLEL_DIRECT_WRITES writes inside the file go
/// on side by side, and a file that uses the page cache opens after them. Other
/// writes come one after the other.
fn smoke_fs_fuse_direct_writes_side_by_side() -> TestResult {
    result((|| {
        const PARALLEL: u32 = FOPEN_DIRECT_IO | FOPEN_PARALLEL_DIRECT_WRITES;
        for (open_flags, at, beside) in [
            (PARALLEL, 0, true),
            (PARALLEL, PAGE, false),
            (FOPEN_DIRECT_IO, 0, false),
        ] {
            let conn = TcbArc::new(FuseConnection::new());
            let file = open_node(&conn, PAGE, 2, open_flags)?;
            let mut one = file.write(at, b"one");
            let mut two = file.write(at, b"two");
            check(
                poll_once(one.as_mut()).is_pending() && poll_once(two.as_mut()).is_pending(),
                "a write ended early",
            )?;
            let first = next_write(&conn).ok_or("no FUSE_WRITE")?;
            check(
                conn.has_request() == beside,
                "writes went on side by side, or did not",
            )?;
            let node = fuse_node(&conn).ok_or("no inode")?;
            let mut open = Box::pin(node.open(0));
            let opens = poll_once(open.as_mut()).is_pending();
            took(&conn, first.0, 3)?;
            check(
                opens && poll_once(one.as_mut()) == Poll::Ready(Ok(3)),
                "the first write did not end",
            )?;
            if !beside {
                check(poll_once(two.as_mut()).is_pending(), "no second write")?;
            }
            let mut second = None;
            let mut opening = None;
            while let Some((header, _)) = next_message(&conn) {
                match header.opcode == FuseOpcode::Open as u32 {
                    true => opening = Some(header.unique),
                    false => second = Some(header.unique),
                }
            }
            let opening = opening.ok_or("no FUSE_OPEN")?;
            let out = pod_as_bytes(&FuseOpenOut::default());
            reply(&conn, opening, 0, &out).map_err(|_| "an open was refused")?;
            // The open waits for the second write if that is one of those.
            check(
                poll_once(open.as_mut()).is_pending() == beside,
                "the page cache was used during direct writes side by side",
            )?;
            let unique = second.ok_or("no second FUSE_WRITE")?;
            took(&conn, unique, 3)?;
            check(
                poll_once(two.as_mut()) == Poll::Ready(Ok(3)),
                "the second write did not end",
            )?;
            if beside {
                let opened = poll_once(open.as_mut());
                check(
                    matches!(opened, Poll::Ready(Ok(_))),
                    "the open did not end after the writes",
                )?;
            }
            let end = PAGE.max(at + 3);
            check(file.stat().size == end, "the file has another size")?;
        }
        Ok(())
    })())
}
kernel_test_in!("filesystem", smoke_fs_fuse_direct_writes_side_by_side);

/// What FUSE_WRITE brings of the page cache.
fn next_page_write(conn: &FuseConnection) -> Option<(u64, u64, Vec<u8>)> {
    let message = conn.dequeue_request()?;
    let front = core::mem::size_of::<FuseInHeader>();
    let header: FuseInHeader = pod_from_bytes(&message)?;
    let input: FuseWriteIn = pod_from_bytes(message.get(front..)?)?;
    let data = message.get(front + core::mem::size_of::<FuseWriteIn>()..)?;
    let cached = header.opcode == FuseOpcode::Write as u32
        && input.write_flags & FUSE_WRITE_CACHE != 0
        && input.fh == 7
        && data.len() == input.size as usize;
    cached.then(|| (header.unique, input.offset, data.to_vec()))
}

/// Change page `page` of the inode as a store through a mapping does.
fn store_mapped(node: &FuseInode, page: u64, bytes: &[u8]) -> Checked {
    let pages = node.mapping();
    let folio = pages.lookup(page).ok_or("the page is not there")?;
    folio.write(0, bytes);
    check(pages.mark_dirty(page), "the page cannot be made dirty")
}

/// `fuse_writepages`, `fuse_fsync`: pages that were stored to through a mapping
/// reach the server in one request, no further than the file goes, before the
/// FUSE_FSYNC. An error is for that fsync alone. A new size waits for pages on
/// their way.
fn smoke_fs_fuse_mapped_stores_reach_the_server() -> TestResult {
    const P: usize = PAGE_SIZE;
    result((|| {
        let conn = TcbArc::new(FuseConnection::new());
        conn.max_write.store(1 << 20, Ordering::Release);
        let file = open_node(&conn, 2 * PAGE + 10, 2, FOPEN_KEEP_CACHE)?;
        let node = fuse_node(&conn).ok_or("no inode")?;
        check(
            file.supports_mmap_fault() && file.validate_mmap(0, P, 3, 1) == Ok(3),
            "a file cannot be mapped",
        )?;
        let mut fault = file.mmap_fault_async(0);
        check(
            poll_once(fault.as_mut()).is_pending(),
            "a page came from nowhere",
        )?;
        let (unique, page, size) = next_read(&conn).ok_or("a fault read nothing")?;
        check(
            (page, size) == (0, 3 * P),
            "a fault did not read what is around it",
        )?;
        reply(&conn, unique, 0, &alloc::vec![1; 2 * P + 10]).map_err(|_| "no answer")?;
        let Poll::Ready(Ok(phys)) = poll_once(fault.as_mut()) else {
            return Err("a fault did not get its page");
        };
        drop(fault);
        // The fault took the page for a mapping that there is not.
        crate::page_cache::release_mapped_folio(phys);
        check(
            poll_once(file.mmap_fault_async(3 * PAGE).as_mut())
                == Poll::Ready(Err(FsError::InvalidData)),
            "a page past the end was mapped",
        )?;

        for page in 0..3 {
            store_mapped(&node, page, b"new")?;
        }
        let fsync = |answer: i32| -> Result<Result<(), FsError>, &'static str> {
            let mut fsync = file.fsync(false);
            check(poll_once(fsync.as_mut()).is_pending(), "fsync did not wait")?;
            let (unique, at, data) = next_page_write(&conn).ok_or("no FUSE_WRITE")?;
            check(
                at == 0 && data.len() == 2 * P + 10 && data.starts_with(b"new\x01"),
                "the pages did not reach the server at once",
            )?;
            check(!conn.has_request(), "FUSE_FSYNC did not wait for the data")?;
            match answer {
                0 => took(&conn, unique, data.len())?,
                error => reply(&conn, unique, error, &[]).map_err(|_| "no error")?,
            }
            let server = |header: &FuseInHeader, _: &[u8]| -> Answer {
                (header.opcode == FuseOpcode::Fsync as u32).then(|| Ok(Vec::new()))
            };
            serve(&conn, fsync, &server)
        };
        check(fsync(0)? == Ok(()), "fsync failed")?;
        for page in 0..3 {
            store_mapped(&node, page, b"new")?;
        }
        check(
            fsync(-28)? == Err(FsError::NoSpace),
            "fsync did not tell of a write that failed",
        )?;
        let server = |header: &FuseInHeader, _: &[u8]| -> Answer {
            (header.opcode == FuseOpcode::Fsync as u32).then(|| Ok(Vec::new()))
        };
        let host = node.host().ok_or("no writeback state")?;
        check(
            serve(&conn, file.fsync(false), &server)? == Ok(()) && !host.owes_sync(),
            "an error was kept, or a page is dirty",
        )?;

        // Cut off while the last page is on its way.
        store_mapped(&node, 2, b"tail")?;
        let mut flush = file.flush(9);
        check(
            poll_once(flush.as_mut()).is_pending(),
            "a close did not wait",
        )?;
        let (unique, at, data) = next_page_write(&conn).ok_or("no FUSE_WRITE")?;
        check(
            at == 2 * PAGE && data.len() == 10,
            "another page was written",
        )?;
        let mut cut = file.truncate(5);
        check(
            poll_once(cut.as_mut()).is_pending() && !conn.has_request(),
            "a new size did not wait for a page on its way",
        )?;
        took(&conn, unique, 10)?;
        let server = |header: &FuseInHeader, _: &[u8]| -> Answer {
            match header.opcode == FuseOpcode::Setattr as u32 {
                true => Some(Ok(pod_as_bytes(&FuseAttrOut {
                    attr: node_attr(2, S_IFREG | 0o644),
                    ..Default::default()
                }))),
                false => (header.opcode == FuseOpcode::Flush as u32).then_some(Err(38)),
            }
        };
        let cut = serve(&conn, cut, &server)?;
        let flushed = serve(&conn, flush, &server)?;
        check(
            cut == Ok(()) && flushed == Ok(()) && file.stat().size == 5,
            "a new size or a close failed",
        )?;
        // Another size: what was read before does not count.
        check(
            node.mapping().lookup(0).is_none() && !file.has_flush(),
            "a page outlasted the size",
        )
    })())
}
kernel_test_in!("filesystem", smoke_fs_fuse_mapped_stores_reach_the_server);

/// `fuse_file_mmap`: with FOPEN_DIRECT_IO a mapping that others see needs
/// FUSE_DIRECT_IO_ALLOW_MMAP, and one on a backing is the backing's.
fn smoke_fs_fuse_what_may_be_mapped() -> TestResult {
    const SHARED: u32 = 1;
    const PRIVATE: u32 = 2;
    result((|| {
        let conn = TcbArc::new(FuseConnection::new());
        let direct = open_node(&conn, PAGE, 2, FOPEN_DIRECT_IO)?;
        let map = |file: &TcbArc<dyn FileOps>, flags| file.validate_mmap(0, PAGE_SIZE, 3, flags);
        check(
            map(&direct, SHARED) == Err(FsError::NoDevice) && map(&direct, PRIVATE) == Ok(3),
            "a direct file was mapped as shared, or not as private",
        )?;
        let flags = FUSE_DIRECT_IO_ALLOW_MMAP;
        conn.negotiated_flags.store(flags, Ordering::Release);
        let mut ready = direct
            .prepare_shared_mmap(0, PAGE_SIZE)
            .ok_or("no page cache for a mapping")?;
        check(
            map(&direct, SHARED) == Ok(3)
                && poll_once(ready.as_mut()) == Poll::Ready(Ok(()))
                && fuse_node(&conn).is_some_and(|node| node.io.lock().users == 1),
            "a direct file does not use the page cache for a mapping",
        )?;
        drop(ready);
        drop(direct);

        conn.__test_negotiate_passthrough(1);
        let store = crate::MemFs::with_seeds("fuse-map", &[("f", b"back")]);
        let backing = store.root().lookup("f").ok_or("no backing file")?;
        let id = conn.register_backing(opened(TcbArc::clone(&backing), false), true);
        let id = id.map_err(|_| "no backing")? as u32;
        let node = fuse_node(&conn).map_or_else(|| open_again(&conn), Ok)?;
        let answer = FuseOpenOut {
            fh: 7,
            open_flags: FOPEN_PASSTHROUGH,
            padding: id,
        };
        let opened = poll_once(Box::pin(node.opened(2, Some(answer))).as_mut());
        let Poll::Ready(Ok(handle)) = opened else {
            return Err("an open on a backing failed");
        };
        let through: TcbArc<dyn FileOps> = TcbArc::new(FuseFile::new(node, Some(handle)));
        let pinned = through.mmap_pinned_file(TcbArc::clone(&through));
        check(
            pinned.mmap_backing_identity() == backing.mmap_backing_identity(),
            "a mapping is not of the backing",
        )?;
        check(
            map(&through, SHARED) == Err(FsError::PermissionDenied)
                && through.mmap_shared_max_prot(0, 1) == 5,
            "a backing that cannot be written to was mapped for that",
        )
    })())
}
kernel_test_in!("filesystem", smoke_fs_fuse_what_may_be_mapped);

/// The inode of node 2, which nothing refers to.
fn open_again(conn: &TcbArc<FuseConnection>) -> Result<TcbArc<FuseInode>, &'static str> {
    Ok(conn.iget(&entry_of(2, S_IFREG | 0o644), 0))
}

/// `FUSE_WRITEBACK_CACHE`: a write ends before the server has it, the size and
/// the times are the kernel's until the server has them, and it has all of that
/// before a FUSE_FSYNC or other attributes.
fn smoke_fs_fuse_writeback_cache_delays_writes() -> TestResult {
    use core::cell::{Cell, RefCell};
    result((|| {
        let conn = TcbArc::new(FuseConnection::new());
        let flags = FuseInitFlag::WritebackCache as u64;
        conn.negotiated_flags.store(flags, Ordering::Release);
        conn.negotiated_minor.store(45, Ordering::Release);
        conn.max_write.store(1 << 20, Ordering::Release);
        let file = open_node(&conn, 10, 2, FOPEN_KEEP_CACHE)?;
        let sent: RefCell<Vec<u32>> = RefCell::new(Vec::new());
        let written = RefCell::new(Vec::new());
        let times = Cell::new((0, 0));
        let server = |header: &FuseInHeader, body: &[u8]| -> Answer {
            sent.borrow_mut().push(header.opcode);
            let is = |opcode: FuseOpcode| header.opcode == opcode as u32;
            // It knows nothing of what it did not get.
            let attr = pod_as_bytes(&FuseAttrOut {
                attr: node_attr(2, S_IFREG | 0o600),
                attr_valid: 1000,
                ..Default::default()
            });
            Some(Ok(if is(FuseOpcode::Read) {
                b"0123456789".to_vec()
            } else if is(FuseOpcode::Write) {
                let input: FuseWriteIn = pod_from_bytes(body)?;
                let data = body.get(core::mem::size_of::<FuseWriteIn>()..)?;
                written.borrow_mut().push((input.offset, data.to_vec()));
                pod_as_bytes(&FuseWriteOut {
                    size: input.size,
                    padding: 0,
                })
            } else if is(FuseOpcode::Setattr) {
                let input: FuseSetattrIn = pod_from_bytes(body)?;
                times.set((input.valid, input.mtime));
                attr
            } else if is(FuseOpcode::Getattr) {
                attr
            } else {
                (is(FuseOpcode::Fsync) || is(FuseOpcode::Flush)).then(Vec::new)?
            }))
        };

        let end = PAGE + 3;
        let write = poll_once(file.write(PAGE, b"end").as_mut());
        check(
            write == Poll::Ready(Ok(3)) && !conn.has_request() && file.stat().size == end,
            "a write past the end waited for the server",
        )?;
        let write = serve(&conn, file.write(4, b"four"), &server)?;
        check(
            write == Ok(4) && *sent.borrow() == [FuseOpcode::Read as u32],
            "a write into a page did not read the rest of it, or more",
        )?;
        let node = fuse_node(&conn).ok_or("no inode")?;
        node.outdate(STATX_BASIC_STATS);
        serve(&conn, file.stat_async(), &server)?.map_err(|_| "stat failed")?;
        let mtime = node.attr().mtime;
        check(
            file.stat().size == end && file.stat().mode.perms == 0o600,
            "the server's size counted, or its mode did not",
        )?;

        sent.borrow_mut().clear();
        let fsync = serve(&conn, file.fsync(false), &server)?;
        let order = [FuseOpcode::Write, FuseOpcode::Setattr, FuseOpcode::Fsync];
        check(
            fsync == Ok(()) && *sent.borrow() == order.map(|opcode| opcode as u32),
            "fsync did not send the data, the times and FUSE_FSYNC in this order",
        )?;
        let mut whole = alloc::vec![0u8; end as usize];
        whole[..10].copy_from_slice(b"0123four89");
        whole[PAGE_SIZE..].copy_from_slice(b"end");
        check(
            *written.borrow() == [(0, whole)]
                && times.get() == (FATTR_MTIME | FATTR_CTIME | FATTR_FH, mtime),
            "the server got other data or times",
        )?;

        // chmod(2): the data goes first.
        check(
            poll_once(file.write(0, b"x").as_mut()) == Poll::Ready(Ok(1)),
            "a page that is there was not enough for a write",
        )?;
        sent.borrow_mut().clear();
        let chmod = serve(&conn, file.set_perms(0o600), &server)?;
        check(
            chmod == Ok(()) && sent.borrow().first() == Some(&(FuseOpcode::Write as u32)),
            "the mode changed before the server had the data",
        )?;
        check(
            times.get().0 & (FATTR_MODE | FATTR_CTIME) == FATTR_MODE | FATTR_CTIME
                && file.stat().size == end,
            "a new mode came without its time, or changed the size",
        )?;
        let cut = serve(&conn, file.truncate(5), &server)?;
        check(
            cut == Ok(()) && file.stat().size == 5 && times.get().0 & FATTR_MTIME != 0,
            "a new size did not count",
        )?;
        serve(&conn, file.flush(0), &server)?.map_err(|_| "a close failed")
    })())
}
kernel_test_in!("filesystem", smoke_fs_fuse_writeback_cache_delays_writes);

/// `fuse_readdir`: what a listing says of the entries need not be looked up, and
/// with FOPEN_CACHE_DIR the listing itself is asked for once, until a name in the
/// directory changes. FUSE_CACHE_SYMLINKS does the same for a symlink.
fn smoke_fs_fuse_listings_and_links_are_kept() -> TestResult {
    use core::cell::{Cell, RefCell};
    const NAMES: [&str; 3] = ["a", "link", "c"];
    result((|| {
        let conn = TcbArc::new(FuseConnection::new());
        let flags = FuseInitFlag::DoReaddirplus as u64
            | FuseInitFlag::ReaddirplusAuto as u64
            | FuseInitFlag::ParallelDirops as u64
            | FuseInitFlag::CacheSymlinks as u64;
        conn.negotiated_flags.store(flags, Ordering::Release);
        let fs = FuseFs::new("fuse-list", TcbArc::clone(&conn));
        let root = fs.root();
        let left = Cell::new(3);
        let asked: RefCell<Vec<(u32, u64)>> = RefCell::new(Vec::new());
        let released = Cell::new(0);
        let server = |header: &FuseInHeader, body: &[u8]| -> Answer {
            let is = |opcode: FuseOpcode| header.opcode == opcode as u32;
            let plus = is(FuseOpcode::ReadDirPlus);
            Some(Ok(if is(FuseOpcode::OpenDir) {
                pod_as_bytes(&FuseOpenOut {
                    fh: 5,
                    open_flags: FOPEN_KEEP_CACHE | FOPEN_CACHE_DIR,
                    padding: 0,
                })
            } else if plus || is(FuseOpcode::ReadDir) {
                let input: FuseReadIn = pod_from_bytes(body)?;
                asked.borrow_mut().push((header.opcode, input.offset));
                let mut out = Vec::new();
                for (index, name) in NAMES.iter().enumerate().take(left.get()) {
                    if (index as u64) < input.offset {
                        continue;
                    }
                    let link = *name == "link";
                    let format = if link { S_IFLNK } else { S_IFREG };
                    let mut entry_out = entry_of(index as u64 + 2, format | 0o644);
                    (entry_out.entry_valid, entry_out.attr_valid) = (1000, 1000);
                    let dirent = FuseDirent {
                        ino: 9,
                        off: index as u64 + 1,
                        namelen: name.len() as u32,
                        type_: if link { 10 } else { 8 },
                    };
                    out.extend(match plus {
                        true => pod_as_bytes(&FuseDirentPlus { entry_out, dirent }),
                        false => pod_as_bytes(&dirent),
                    });
                    out.extend(name.as_bytes());
                    out.resize(fuse_dirent_align(out.len()), 0);
                }
                out
            } else if is(FuseOpcode::Readlink) {
                b"target".to_vec()
            } else if is(FuseOpcode::ReleaseDir) {
                released.set(released.get() + 1);
                Vec::new()
            } else if is(FuseOpcode::Unlink) {
                left.set(2);
                Vec::new()
            } else {
                return None;
            }))
        };
        let list = |max: usize| -> Result<Vec<String>, &'static str> {
            let open = root.open_dir(0).ok_or("nothing to open")?;
            let dir = serve(&conn, open, &server)?.map_err(|_| "opendir failed")?;
            let stream = crate::DirStream::new();
            let (mut names, mut pos) = (Vec::new(), crate::DIR_POS_FIRST);
            loop {
                let some = dir.readdir_stream_async(&stream, pos, max);
                let some = serve(&conn, some, &server)?.map_err(|_| "a listing failed")?;
                let Some(last) = some.last() else {
                    return Ok(names);
                };
                pos = last.next;
                names.extend(some.into_iter().map(|entry| entry.name));
            }
        };
        check(list(100)? == NAMES, "the listing is not the server's")?;
        let (plus, plain) = (FuseOpcode::ReadDirPlus as u32, FuseOpcode::ReadDir as u32);
        check(
            *asked.borrow() == [(plus, 0), (plain, 3)],
            "the attributes were asked for elsewhere than at the start",
        )?;
        let link = poll_once(root.lookup_async("link").as_mut());
        let Poll::Ready(Ok(link)) = link else {
            return Err("a name that was listed had to be looked up");
        };
        let mut target = [0u8; 16];
        let read = serve(&conn, link.read(0, &mut target), &server)?;
        check(
            read == Ok(6) && target.starts_with(b"target"),
            "wrong target",
        )?;
        let read = poll_once(link.read(0, &mut target).as_mut());
        check(read == Poll::Ready(Ok(6)), "a symlink was read twice")?;

        // The listing is all here, for a caller that takes it one by one too.
        asked.borrow_mut().clear();
        check(
            list(100)? == NAMES && list(1)? == NAMES && asked.borrow().is_empty(),
            "a listing that is here was asked for",
        )?;
        let unlink = serve(&conn, root.unlink("c"), &server)?;
        check(
            unlink == Ok(()) && list(100)? == NAMES[..2] && !asked.borrow().is_empty(),
            "a listing outlasted a change of the directory",
        )?;
        serve_queued(&conn, &server);
        check(released.get() == 4, "an open directory was not released")
    })())
}
kernel_test_in!("filesystem", smoke_fs_fuse_listings_and_links_are_kept);

/// `get_create_ext`, `fuse_setxattr` and `fuse_dev_do_read`: a server that asked
/// for it learns beside a request for something new that there is no security
/// context for it, and the group of the directory if the caller has that as a
/// supplementary one; and that somebody else ended the connection. Any other
/// server gets the shorter requests, and ENODEV.
fn smoke_fs_fuse_tells_a_server_what_it_asked_for() -> TestResult {
    use core::cell::RefCell;

    as_plain_caller(|| {
        let dev = DevFuse::open_new();
        let conn = DevFuse::connection_of(&dev).ok_or("no connection")?;
        let fs = FuseFs::new("fuse-extensions", TcbArc::clone(&conn));
        let root = fs.root();
        let last: RefCell<(u16, Vec<u8>)> = RefCell::new((0, Vec::new()));
        let server = |header: &FuseInHeader, body: &[u8]| -> Answer {
            let is = |opcode: FuseOpcode| header.opcode == opcode as u32;
            if is(FuseOpcode::Getattr) {
                return Some(Ok(pod_as_bytes(&FuseAttrOut {
                    attr: FuseAttr {
                        gid: 77,
                        ..node_attr(FUSE_ROOT_ID, S_IFDIR | 0o755)
                    },
                    ..Default::default()
                })));
            }
            *last.borrow_mut() = (header.total_extlen, body.to_vec());
            Some(Ok(if is(FuseOpcode::Mkdir) {
                pod_as_bytes(&entry_of(2, S_IFDIR | 0o755))
            } else {
                Vec::new()
            }))
        };
        serve(&conn, root.refresh_mode(), &server)?.map_err(|_| "no attributes")?;

        let all = FUSE_SECURITY_CTX
            | FUSE_CREATE_SUPP_GROUP
            | FuseInitFlag::SetxattrExt as u64
            | FuseInitFlag::AbortError as u64;
        let extensions: [u32; 6] = [8, 0, 16, FUSE_EXT_GROUPS, 1, 77];
        let extensions: Vec<u8> = extensions.iter().flat_map(|n| n.to_ne_bytes()).collect();
        for (flags, by_8, extensions, setxattr) in
            [(0, 0, &extensions[..0], 8), (all, 3, &extensions[..], 16)]
        {
            conn.negotiated_flags.store(flags, Ordering::Release);
            serve(&conn, root.mkdir("dir"), &server)?.map_err(|_| "mkdir failed")?;
            let (total_extlen, body) = last.take();
            let name = core::mem::size_of::<FuseMkdirIn>();
            check(
                total_extlen == by_8
                    && body.get(name..name + 4) == Some(&b"dir\0"[..])
                    && body.get(name + 4..) == Some(extensions),
                "FUSE_MKDIR does not have the extensions agreed on, and no others",
            )?;
            let set = conn.set_xattr(FUSE_ROOT_ID, "user.a", b"v", 0);
            serve(&conn, set, &server)?.map_err(|_| "setxattr failed")?;
            check(
                last.take().1.get(setxattr..) == Some(&b"user.a\0v"[..]),
                "FUSE_SETXATTR has the other layout",
            )?;
        }

        let node = crate::sysfs::get_root()
            .get_child("fs")
            .and_then(|fs| fs.get_child("fuse"))
            .and_then(|fuse| fuse.get_child("connections"))
            .and_then(|all| all.get_child(&alloc::format!("{}", conn.connection_id())))
            .ok_or("no connection in sysfs")?;
        let read = || conn.read_message(1 << 21, &mut |_, _| Ok(()));
        check(
            matches!(node.attr_store("abort", b"1\n"), Some(Ok(())))
                && read() == Err(FsError::ConnectionAborted),
            "the server was not told that the connection was aborted",
        )?;
        conn.aborted.store(false, Ordering::Release);
        check(
            read() == Err(FsError::NoDevice),
            "a connection that ended by itself reads as one that was aborted",
        )
    })
}
kernel_test_in!("filesystem", smoke_fs_fuse_tells_a_server_what_it_asked_for);

/// `fuse_notify_store`: what the server stores while a FUSE_READ of the page is
/// with it counts, and not what that brings.
fn smoke_fs_fuse_store_outdates_a_read_on_its_way() -> TestResult {
    result((|| {
        let conn = TcbArc::new(FuseConnection::new());
        let file = open_node(&conn, PAGE, 0, FOPEN_KEEP_CACHE)?;
        let mut data = [0u8; 4];
        let mut read = file.read(0, &mut data);
        check(poll_once(read.as_mut()).is_pending(), "a read ended early")?;
        let (unique, _, size) = next_read(&conn).ok_or("no FUSE_READ")?;
        let mut store = pod_as_bytes(&FuseNotifyStoreOut {
            nodeid: 2,
            offset: 0,
            size: PAGE as u32,
            padding: 0,
        });
        store.extend(core::iter::repeat_n(2u8, PAGE_SIZE));
        reply(&conn, 0, FUSE_NOTIFY_STORE, &store).map_err(|_| "the store was refused")?;
        reply(&conn, unique, 0, &alloc::vec![1; size]).map_err(|_| "no answer")?;
        check(
            poll_once(read.as_mut()) == Poll::Ready(Ok(4)),
            "the read did not end with its answer",
        )?;
        drop(read);
        check(data == [2; 4], "an older answer replaced what was stored")
    })())
}
kernel_test_in!("filesystem", smoke_fs_fuse_store_outdates_a_read_on_its_way);

/// `fuse_vma_close` and `fuse_conn_destroy`: while the data that the last use of a
/// file left is on its way to the server, the end of the last superblock does not
/// end the connection, and the file is released before that.
fn smoke_fs_fuse_connection_outlasts_the_last_data() -> TestResult {
    result((|| {
        let conn = TcbArc::new(FuseConnection::new());
        let file = open_node(&conn, PAGE, 2, FOPEN_KEEP_CACHE)?;
        let fs = FuseFs::new("fuse-last", TcbArc::clone(&conn));
        let handle = file
            .as_any()
            .and_then(|any| any.downcast_ref::<FuseFile>())
            .and_then(FuseFile::known_handle)
            .ok_or("no open file")?;
        drop(file);
        *handle.last.lock() = Some(writeback::LastWrite::new(&conn));
        fs.kill_sb();
        drop(fs);
        check(
            conn.is_connected(),
            "the connection ended before the server had the data",
        )?;
        let mut sync = Box::pin(conn.request_syncfs());
        check(
            poll_once(sync.as_mut()) == Poll::Ready(Err(FsError::NotConnected)),
            "the shutdown waits for the server",
        )?;
        drop(sync);
        drop(handle);
        let (header, _) = next_message(&conn).ok_or("the file was not released")?;
        check(
            header.opcode == FuseOpcode::Release as u32 && conn.is_connected(),
            "the connection ended before the server released the file",
        )?;
        reply(&conn, header.unique, 0, &[]).map_err(|_| "no answer")?;
        check(
            !conn.is_connected(),
            "the connection outlasted its last superblock",
        )
    })())
}
kernel_test_in!(
    "filesystem",
    smoke_fs_fuse_connection_outlasts_the_last_data
);

/// `fuse_vma_close` waits also for pages that somebody else has sent: they are
/// clean by then, and the end of the last superblock does not take them back.
fn smoke_fs_fuse_last_use_counts_pages_on_their_way() -> TestResult {
    result((|| {
        let conn = TcbArc::new(FuseConnection::new());
        let file = open_node(&conn, PAGE, 2, FOPEN_KEEP_CACHE)?;
        let fs = FuseFs::new("fuse-sent", TcbArc::clone(&conn));
        let node = fuse_node(&conn).ok_or("no inode")?;
        node.store_page(0, 0, &[1; PAGE_SIZE], true)
            .map_err(|_| "no page")?;
        store_mapped(&node, 0, b"new")?;
        let host = TcbArc::clone(node.host().ok_or("no writeback state")?);
        let mut flusher = Box::pin(crate::writeback::write_inode_now(&host, false));
        check(
            poll_once(flusher.as_mut()) == Poll::Ready(Ok(())),
            "the flusher waited for the server",
        )?;
        drop(flusher);
        check(
            host.state() & crate::writeback::I_DIRTY == 0 && conn.has_request(),
            "the page was not sent",
        )?;
        drop(file);
        fs.kill_sb();
        drop(fs);
        check(
            conn.is_connected(),
            "the connection ended before the server had the page",
        )?;
        conn.disconnect();
        Ok(())
    })())
}
kernel_test_in!(
    "filesystem",
    smoke_fs_fuse_last_use_counts_pages_on_their_way
);

/// `mapping_set_error`: what the server answers to the writeback of the last use is
/// for whoever has the file open. An ENOMEM of its own is no reason to write again.
fn smoke_fs_fuse_last_use_keeps_the_error() -> TestResult {
    result((|| {
        for (error, kept) in [(-5, EIO), (-12, FsError::OutOfMemory)] {
            let conn = TcbArc::new(FuseConnection::new());
            let _file = open_node(&conn, PAGE, 2, FOPEN_KEEP_CACHE)?;
            let node = fuse_node(&conn).ok_or("no inode")?;
            node.store_page(0, 0, &[1; PAGE_SIZE], true)
                .map_err(|_| "no page")?;
            store_mapped(&node, 0, b"new")?;
            let host = TcbArc::clone(node.host().ok_or("no writeback state")?);
            let mut last = Box::pin(writeback::write_last(&host));
            check(
                poll_once(last.as_mut()).is_pending(),
                "the writeback did not wait for the server",
            )?;
            let (unique, ..) = next_write(&conn).ok_or("no FUSE_WRITE")?;
            reply(&conn, unique, error, &[]).map_err(|_| "no answer")?;
            check(
                poll_once(last.as_mut()).is_ready() && !conn.has_request(),
                "the page was written again",
            )?;
            check(host.check_errors() == Err(kept), "the error is gone")?;
        }
        Ok(())
    })())
}
kernel_test_in!("filesystem", smoke_fs_fuse_last_use_keeps_the_error);

/// `fuse_conn_destroy`: the shutdown of a superblock waits for no server, also while
/// one takes its time over the last data of a file.
fn smoke_fs_fuse_shutdown_does_not_wait_for_the_last_data() -> TestResult {
    result((|| {
        let conn = TcbArc::new(FuseConnection::new());
        let _file = open_node(&conn, PAGE, 2, FOPEN_KEEP_CACHE)?;
        let fs = FuseFs::new("fuse-slow", TcbArc::clone(&conn));
        let node = fuse_node(&conn).ok_or("no inode")?;
        node.store_page(0, 0, &[1; PAGE_SIZE], true)
            .map_err(|_| "no page")?;
        store_mapped(&node, 0, b"new")?;
        let host = TcbArc::clone(node.host().ok_or("no writeback state")?);
        let counted = writeback::LastWrite::new(&conn);
        let mut last = Box::pin(writeback::write_last(&host));
        check(
            poll_once(last.as_mut()).is_pending(),
            "the last data did not wait for the server",
        )?;
        fs.kill_sb();
        let mut sync = Box::pin(conn.request_syncfs());
        check(
            poll_once(sync.as_mut()) == Poll::Ready(Err(FsError::NotConnected)),
            "the shutdown waits for the server",
        )?;
        drop(sync);
        let (unique, _, data) = next_write(&conn).ok_or("no FUSE_WRITE")?;
        took(&conn, unique, data.len())?;
        check(
            poll_once(last.as_mut()).is_ready() && conn.is_connected(),
            "the last data did not end with the answer",
        )?;
        drop(counted);
        check(
            !conn.is_connected(),
            "the connection outlasted its last superblock",
        )
    })())
}
kernel_test_in!(
    "filesystem",
    smoke_fs_fuse_shutdown_does_not_wait_for_the_last_data
);

/// `process_init_reply`: a server that takes FUSE_WRITEBACK_CACHE has no
/// passthrough.
fn smoke_fs_fuse_writeback_cache_excludes_passthrough() -> TestResult {
    result((|| {
        for writeback in [false, true] {
            let conn = TcbArc::new(FuseConnection::new());
            let fs = FuseFs::new("fuse-init", TcbArc::clone(&conn));
            let server = |header: &FuseInHeader, _: &[u8]| -> Answer {
                let cache = FuseInitFlag::WritebackCache as u32;
                (header.opcode == FuseOpcode::Init as u32).then(|| {
                    Ok(pod_as_bytes(&FuseInitOut {
                        major: FUSE_KERNEL_VERSION,
                        minor: FUSE_KERNEL_MINOR_VERSION,
                        max_readahead: 0,
                        flags: FuseInitFlag::InitExt as u32 | if writeback { cache } else { 0 },
                        max_background: 0,
                        congestion_threshold: 0,
                        max_write: 4096,
                        time_gran: 1,
                        max_pages: 0,
                        map_alignment: 0,
                        flags2: (FUSE_PASSTHROUGH >> 32) as u32,
                        max_stack_depth: 1,
                        request_timeout: 0,
                        unused: [0; 11],
                    }))
                })
            };
            let init = serve(&conn, fs.init(), &server)?;
            check(init.is_ok(), "the FUSE_INIT failed")?;
            check(
                conn.passthrough() != writeback
                    && conn.has(FuseInitFlag::WritebackCache) == writeback,
                "FUSE_WRITEBACK_CACHE and passthrough do not exclude each other",
            )?;
        }
        Ok(())
    })())
}
kernel_test_in!(
    "filesystem",
    smoke_fs_fuse_writeback_cache_excludes_passthrough
);

/// `fuse_dir_open`: a directory that the server opens with FOPEN_NONSEEKABLE has
/// no position to choose.
fn smoke_fs_fuse_directory_without_a_position() -> TestResult {
    result((|| {
        for (open_flags, positioned) in [(0, true), (FOPEN_NONSEEKABLE, false)] {
            let conn = TcbArc::new(FuseConnection::new());
            let fs = FuseFs::new("fuse-dir", TcbArc::clone(&conn));
            let server = |header: &FuseInHeader, _: &[u8]| -> Answer {
                (header.opcode == FuseOpcode::OpenDir as u32).then(|| {
                    Ok(pod_as_bytes(&FuseOpenOut {
                        fh: 7,
                        open_flags,
                        padding: 0,
                    }))
                })
            };
            let root = fs.root();
            let open = root.open_dir(0).ok_or("nothing to open")?;
            let open = serve(&conn, open, &server)?.map_err(|_| "the open failed")?;
            check(
                open.positioned() == positioned && root.positioned(),
                "FOPEN_NONSEEKABLE does not count for a directory",
            )?;
        }
        Ok(())
    })())
}
kernel_test_in!("filesystem", smoke_fs_fuse_directory_without_a_position);

/// A server says whether its files have handles that find them
/// (`FUSE_NO_EXPORT_SUPPORT`), and whether it looks one up that is not in use
/// (`FUSE_EXPORT_SUPPORT`).
fn smoke_fs_fuse_handles_are_up_to_the_server() -> TestResult {
    let conn = TcbArc::new(FuseConnection::new());
    let fs = FuseFs::new("fuse-handles", TcbArc::clone(&conn));
    let lookup = FuseInitFlag::ExportSupport as u64;
    for (flags, want) in [
        (0, (true, false)),
        (lookup, (true, true)),
        (FUSE_NO_EXPORT_SUPPORT, (false, false)),
        (lookup | FUSE_NO_EXPORT_SUPPORT, (false, false)),
    ] {
        conn.negotiated_flags.store(flags, Ordering::Release);
        if (fs.finds_by_handle(), fs.looks_up_handles()) != want {
            return TestResult::Fail("a FUSE server's word on file handles was not taken");
        }
    }
    TestResult::Pass
}
kernel_test_in!("filesystem", smoke_fs_fuse_handles_are_up_to_the_server);
