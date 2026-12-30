// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! What FUSE asks a server to do with the times of a file, and when it asks for
//! its attributes again.

use alloc::boxed::Box;
use alloc::vec::Vec;
use core::future::Future;
use core::pin::Pin;
use core::task::{Context, Poll, Waker};
use narf_lib::tcb_arena::TcbArc;

use narf_kernel_test::{kernel_test_in, TestResult};
use narf_lib::sync::IrqSafeSpinLock;

use crate::fuse::{
    pod_as_bytes, pod_from_bytes, FuseAttr, FuseAttrOut, FuseEntryOut, FuseInHeader, FuseInitOut,
    FuseNotifyInvalInodeOut, FuseOpcode, FuseOpenOut, FuseSetattrIn, FuseWriteIn, FuseWriteOut,
    FATTR_ATIME, FATTR_ATIME_NOW, FATTR_MTIME, FATTR_MTIME_NOW, FUSE_NOTIFY_INVAL_INODE, S_IFDIR,
    S_IFREG,
};
use crate::fuse_conn::{FuseConnection, FuseFs};
use crate::tests::fuse_reply;
use crate::{
    FileOps, FsError, FsInstance, NewTimes, StatSync, WallNs, STATX_ATIME, STATX_BASIC_STATS,
    STATX_CTIME, STATX_MODE, STATX_MTIME, STATX_NLINK, STATX_SIZE,
};

const SEC: WallNs = 1_000_000_000;
/// What the clock of the server says.
const SERVER_NOW: u64 = 7777;

/// A server with the file `f`, which is node 2, and nodes for whatever else is
/// looked up.
struct Server {
    attr: FuseAttr,
    /// How many FUSE_GETATTR there were.
    asked: u32,
    /// The last FUSE_SETATTR.
    set: FuseSetattrIn,
    /// The error that it answers one with.
    refuse: i32,
}

static SERVER: IrqSafeSpinLock<Option<Server>> = IrqSafeSpinLock::new(None);

/// Look at the server, or change it, between two requests.
fn server<T>(look: impl FnOnce(&mut Server) -> T) -> T {
    look(SERVER.lock().as_mut().expect("no server"))
}

fn answer(request: &[u8]) -> Option<Vec<u8>> {
    let header: FuseInHeader = pod_from_bytes(request)?;
    let body = &request[core::mem::size_of::<FuseInHeader>()..];
    let is = |opcode: FuseOpcode| header.opcode == opcode as u32;
    let reply = |body: &[u8]| Some(fuse_reply(header.unique, 0, body));
    let mut server = SERVER.lock();
    let server = server.as_mut()?;
    // For as long as nothing changes.
    let out = FuseAttrOut {
        attr_valid: u64::MAX,
        attr: server.attr,
        ..Default::default()
    };
    if is(FuseOpcode::Lookup) {
        return reply(&pod_as_bytes(&FuseEntryOut {
            nodeid: 2,
            generation: 1,
            attr_valid: u64::MAX,
            attr: server.attr,
            ..Default::default()
        }));
    }
    if is(FuseOpcode::Getattr) {
        server.asked += 1;
        return reply(&pod_as_bytes(&out));
    }
    if is(FuseOpcode::Setattr) {
        let set: FuseSetattrIn = pod_from_bytes(body)?;
        server.set = set;
        if server.refuse != 0 {
            return Some(fuse_reply(header.unique, server.refuse, &[]));
        }
        let mut attr = server.attr;
        if set.valid & FATTR_ATIME != 0 {
            (attr.atime, attr.atimensec) = match set.valid & FATTR_ATIME_NOW {
                0 => (set.atime, set.atimensec),
                _ => (SERVER_NOW, 0),
            };
        }
        if set.valid & FATTR_MTIME != 0 {
            (attr.mtime, attr.mtimensec) = match set.valid & FATTR_MTIME_NOW {
                0 => (set.mtime, set.mtimensec),
                _ => (SERVER_NOW, 0),
            };
        }
        attr.ctime = SERVER_NOW;
        server.attr = attr;
        return reply(&pod_as_bytes(&FuseAttrOut { attr, ..out }));
    }
    if is(FuseOpcode::Init) {
        return reply(&pod_as_bytes(&FuseInitOut {
            major: 7,
            minor: 36,
            max_write: 4096,
            time_gran: 100,
            max_readahead: 0,
            flags: 0,
            max_background: 0,
            congestion_threshold: 0,
            max_pages: 0,
            map_alignment: 0,
            flags2: 0,
            max_stack_depth: 0,
            request_timeout: 0,
            unused: [0; 11],
        }));
    }
    if is(FuseOpcode::Open) {
        return reply(&pod_as_bytes(&FuseOpenOut::default()));
    }
    if is(FuseOpcode::Read) {
        return reply(b"text");
    }
    if is(FuseOpcode::Write) {
        let write: FuseWriteIn = pod_from_bytes(body)?;
        server.attr.size = server.attr.size.max(write.offset + u64::from(write.size));
        return reply(&pod_as_bytes(&FuseWriteOut {
            size: write.size,
            ..Default::default()
        }));
    }
    if is(FuseOpcode::Unlink) || is(FuseOpcode::Release) || is(FuseOpcode::Fallocate) {
        return reply(&[]);
    }
    if is(FuseOpcode::Forget) || is(FuseOpcode::BatchForget) {
        return None;
    }
    Some(fuse_reply(header.unique, -38, &[]))
}

type Checked = Result<(), &'static str>;

/// Run `client` on a filesystem whose server is [`answer`], with the file that
/// `attr` says.
fn with_server<F>(attr: FuseAttr, client: fn(TcbArc<FuseConnection>, FuseFs) -> F) -> TestResult
where
    F: Future<Output = Checked>,
{
    *SERVER.lock() = Some(Server {
        attr,
        asked: 0,
        set: FuseSetattrIn::default(),
        refuse: 0,
    });
    let conn = TcbArc::new(FuseConnection::new());
    let fs = FuseFs::new("fuse-times", TcbArc::clone(&conn));
    let mut client = Box::pin(client(TcbArc::clone(&conn), fs));
    let mut context = Context::from_waker(Waker::noop());
    for _ in 0..1000 {
        if let Poll::Ready(outcome) = client.as_mut().poll(&mut context) {
            return outcome.map_or_else(TestResult::Fail, |()| TestResult::Pass);
        }
        while let Some(request) = conn.dequeue_request() {
            if let Some(reply) = answer(&request) {
                let _ = conn.complete_reply(&reply);
            }
        }
    }
    TestResult::Fail("the client did not finish")
}

fn ensure(holds: bool, why: &'static str) -> Checked {
    if holds {
        Ok(())
    } else {
        Err(why)
    }
}

fn is_waiting<F: Future>(future: Pin<&mut F>) -> bool {
    let mut context = Context::from_waker(Waker::noop());
    future.poll(&mut context).is_pending()
}

fn a_file() -> FuseAttr {
    FuseAttr {
        ino: 2,
        mode: S_IFREG | 0o644,
        nlink: 1,
        size: 4,
        ..Default::default()
    }
}

fn shown(file: &dyn FileOps) -> (WallNs, WallNs, WallNs) {
    let attrs = file.inode_attrs();
    (attrs.atime_ns, attrs.mtime_ns, attrs.ctime_ns)
}

/// `utimensat` is a FUSE_SETATTR, in which the current time is the server's to
/// take. What it answers shows in every open file of the inode, down to the
/// nanosecond and before 1970.
fn smoke_fs_fuse_set_times() -> TestResult {
    let attr = FuseAttr {
        atime: -1i64 as u64,
        atimensec: 5,
        mtime: 3,
        mtimensec: u32::MAX,
        ctime: 4,
        ..a_file()
    };
    with_server(attr, |_, fs| async move {
        let refused = |_| "a request failed";
        fs.init().await.map_err(refused)?;
        let root = fs.root();
        let file = root.lookup_async("f").await.map_err(refused)?;
        let other = root.lookup_async("f").await.map_err(refused)?;
        ensure(
            shown(&*file) == (5 - SEC, 4 * SEC - 1, 4 * SEC),
            "the times are not the server's",
        )?;

        let times = NewTimes {
            atime_ns: Some(5 * SEC + 123_456_789 - 10 * SEC),
            mtime_ns: Some(99 * SEC),
            mtime_now: true,
            ..Default::default()
        };
        file.set_new_times(times).await.map_err(refused)?;
        let set = server(|server| server.set);
        ensure(
            set.valid == FATTR_ATIME | FATTR_MTIME | FATTR_MTIME_NOW,
            "the request has other fields than the two times",
        )?;
        // To the 100 ns that the server said in FUSE_INIT.
        ensure(
            (set.atime as i64, set.atimensec) == (-5, 123_456_700),
            "the server got another time",
        )?;
        let now = WallNs::from(SERVER_NOW) * SEC;
        ensure(
            shown(&*other) == (123_456_700 - 5 * SEC, now, now),
            "the other open file does not show the answer",
        )?;

        // One alone does not say the other.
        file.set_times_async(None, Some(SEC))
            .await
            .map_err(refused)?;
        ensure(
            server(|server| server.set.valid) == FATTR_MTIME,
            "a time that nobody set was sent",
        )?;

        // A server without FUSE_SETATTR is ENOSYS and not EOPNOTSUPP.
        server(|server| server.refuse = -38);
        ensure(
            file.set_times_async(None, Some(SEC)).await == Err(FsError::NotImplemented),
            "ENOSYS became another error",
        )?;
        server(|server| server.refuse = -95);
        ensure(
            file.set_times_async(None, Some(SEC)).await == Err(FsError::OperationNotSupported),
            "EOPNOTSUPP became another error",
        )?;
        // ESTALE has no error of its own, but it is one.
        server(|server| server.refuse = -116);
        ensure(
            file.set_times_async(None, Some(SEC)).await
                == Err(FsError::Io(narf_block::BlockError::IOError)),
            "ESTALE says that there are no times",
        )?;

        // An answer for another kind of file is none (`fuse_do_setattr`), and
        // the file is not used any more (`fuse_make_bad`).
        server(|server| {
            server.refuse = 0;
            server.attr.mode = S_IFDIR | 0o755;
        });
        ensure(
            matches!(
                file.set_times_async(None, Some(SEC)).await,
                Err(FsError::Io(_))
            ),
            "a file turned into a directory",
        )?;
        server(|server| server.attr.mode = S_IFREG | 0o644);
        ensure(
            matches!(
                file.set_times_async(None, Some(SEC)).await,
                Err(FsError::Io(_))
            ),
            "a file that had turned into a directory was used again",
        )
    })
}
kernel_test_in!("filesystem/fuse-portal", smoke_fs_fuse_set_times);

/// `fuse_update_get_attr`: a stat asks the server when its answer has run out,
/// or when what the stat wants has changed since, and otherwise not.
fn smoke_fs_fuse_asks_for_attributes_again() -> TestResult {
    with_server(a_file(), |conn, fs| async move {
        let refused = |_| "a request failed";
        let root = fs.root();
        let file = root.lookup_async("f").await.map_err(refused)?;
        let other = root.lookup_async("f").await.map_err(refused)?;
        let due = |mask| other.attrs_due(mask, StatSync::AsStat);
        ensure(
            !due(STATX_BASIC_STATS)
                && other.attrs_due(STATX_MODE, StatSync::Force)
                && !other.attrs_due(0, StatSync::Force),
            "the answer to a lookup is not good for a stat",
        )?;

        let mut buf = [0u8; 4];
        file.read(0, &mut buf).await.map_err(refused)?;
        ensure(
            due(STATX_ATIME) && !due(STATX_MTIME | STATX_SIZE),
            "a read does not make the access time old, or more than that",
        )?;
        other.refresh_attrs().await.map_err(refused)?;
        ensure(
            !due(STATX_BASIC_STATS) && server(|server| server.asked) == 1,
            "the server was not asked once",
        )?;

        file.write(100, b"more").await.map_err(refused)?;
        ensure(
            due(STATX_MTIME) && due(STATX_SIZE) && !due(STATX_MODE),
            "a write does not make size and times old, or more than that",
        )?;
        ensure(
            file.seek_end().await == Ok(104) && !due(STATX_SIZE),
            "a seek to the end does not ask where that is",
        )?;
        file.write(100, b"more").await.map_err(refused)?;
        ensure(
            other.stat().size == 104 && !other.attrs_due(STATX_SIZE, StatSync::Dont),
            "the new size does not show without the server",
        )?;
        other.refresh_attrs().await.map_err(refused)?;

        // The name may have been one of this file.
        root.unlink("g").await.map_err(refused)?;
        ensure(
            due(STATX_NLINK) && due(STATX_CTIME) && !due(STATX_MTIME),
            "an unlink does not make the count of links old, or more than that",
        )?;
        ensure(
            root.dir_attrs_due(STATX_MTIME, StatSync::AsStat),
            "an unlink does not make the times of the directory old",
        )?;
        other.refresh_attrs().await.map_err(refused)?;

        // `fuse_reverse_inval_inode`.
        let body = pod_as_bytes(&FuseNotifyInvalInodeOut {
            ino: 2,
            offset: -1,
            len: 0,
        });
        conn.complete_reply(&fuse_reply(0, FUSE_NOTIFY_INVAL_INODE, &body))
            .map_err(refused)?;
        ensure(
            due(STATX_MODE),
            "what the server took back is still good for a stat",
        )?;
        other.refresh_attrs().await.map_err(refused)?;
        ensure(
            !due(STATX_BASIC_STATS),
            "the attributes that were fetched are old",
        )
    })
}
kernel_test_in!(
    "filesystem/fuse-portal",
    smoke_fs_fuse_asks_for_attributes_again
);

/// The next request, held back so that something happens before its answer.
fn hold(conn: &FuseConnection) -> Result<FuseInHeader, &'static str> {
    let request = conn.dequeue_request().ok_or("no request was sent")?;
    pod_from_bytes(&request).ok_or("a short request")
}

/// Answer it with `attr`, which holds for as long as nothing changes.
fn answer_with(conn: &FuseConnection, held: FuseInHeader, attr: FuseAttr) -> Checked {
    let body = pod_as_bytes(&FuseAttrOut {
        attr_valid: u64::MAX,
        attr,
        ..Default::default()
    });
    conn.complete_reply(&fuse_reply(held.unique, 0, &body))
        .map(|_| ())
        .map_err(|_| "a reply was refused")
}

/// An answer that was on its way when the file changed is what the stat that
/// waits for it shows, but it does not undo the change (`fuse_change_attributes`
/// with an old `attr_version`), and the next stat asks again.
fn smoke_fs_fuse_late_attributes() -> TestResult {
    with_server(a_file(), |conn, fs| async move {
        let refused = |_| "a request failed";
        let root = fs.root();
        let file = root.lookup_async("f").await.map_err(refused)?;
        let due = |mask| file.attrs_due(mask, StatSync::AsStat);
        let mut asking = core::pin::pin!(file.refresh_attrs());
        ensure(
            is_waiting(asking.as_mut()),
            "the request did not wait for an answer",
        )?;
        let held = hold(&conn)?;
        let newer = FuseAttr {
            mtime: 55,
            ..server(|server| server.attr)
        };
        file.write(100, b"more").await.map_err(refused)?;
        answer_with(&conn, held, newer)?;
        asking.await.map_err(refused)?;
        ensure(
            file.stat().size == 104 && due(STATX_SIZE),
            "an answer from before the write took the size back",
        )?;
        ensure(
            file.inode_attrs().mtime_ns == 55 * SEC,
            "a stat threw away the answer that it waited for",
        )?;

        // A name that goes meanwhile may have been one of the file.
        let mut asking = core::pin::pin!(file.refresh_attrs());
        ensure(is_waiting(asking.as_mut()), "the second did not wait")?;
        let held = hold(&conn)?;
        root.unlink("g").await.map_err(refused)?;
        answer_with(&conn, held, newer)?;
        asking.await.map_err(refused)?;
        ensure(
            due(STATX_NLINK) && !due(STATX_SIZE),
            "a count of links from before the unlink is good for a stat",
        )?;

        // Of two that are under way at once, the later one is good.
        let mut first = core::pin::pin!(file.refresh_attrs());
        let mut second = core::pin::pin!(file.refresh_attrs());
        ensure(
            is_waiting(first.as_mut()) && is_waiting(second.as_mut()),
            "two at once did not wait",
        )?;
        let held = [hold(&conn)?, hold(&conn)?];
        let at = |mtime| FuseAttr { mtime, ..newer };
        answer_with(&conn, held[0], at(60))?;
        first.await.map_err(refused)?;
        answer_with(&conn, held[1], at(61))?;
        second.await.map_err(refused)?;
        ensure(
            file.inode_attrs().mtime_ns == 61 * SEC && !due(STATX_MTIME),
            "the later of two answers was dropped",
        )?;

        // So is an attribute that was read after a change that is answered
        // later: what the change says is not good for the next stat.
        let mut change = core::pin::pin!(file.set_times_async(None, Some(SEC)));
        let mut asking = core::pin::pin!(file.refresh_attrs());
        ensure(
            is_waiting(change.as_mut()) && is_waiting(asking.as_mut()),
            "a change and a stat at once did not wait",
        )?;
        let held = [hold(&conn)?, hold(&conn)?];
        answer_with(&conn, held[1], at(63))?;
        asking.await.map_err(refused)?;
        answer_with(&conn, held[0], at(62))?;
        change.await.map_err(refused)?;
        ensure(
            due(STATX_MTIME),
            "the answer to a change hid one that is newer",
        )?;

        // Only a write here knows a size better than the server.
        let mut asking = core::pin::pin!(file.refresh_attrs());
        ensure(is_waiting(asking.as_mut()), "a stat did not wait")?;
        let held = hold(&conn)?;
        file.fallocate(1, 0, 4).await.map_err(refused)?;
        answer_with(&conn, held, FuseAttr { size: 50, ..newer })?;
        asking.await.map_err(refused)?;
        ensure(
            file.stat().size == 50 && due(STATX_SIZE),
            "the size is not the server's",
        )?;

        // An older answer than the one that is there is of no use.
        let mut asking = core::pin::pin!(file.refresh_attrs());
        ensure(is_waiting(asking.as_mut()), "the third did not wait")?;
        let held = hold(&conn)?;
        file.set_times_async(None, Some(SEC))
            .await
            .map_err(refused)?;
        answer_with(&conn, held, newer)?;
        asking.await.map_err(refused)?;
        ensure(
            file.inode_attrs().mtime_ns == SEC,
            "an old answer took the place of a newer one",
        )
    })
}
kernel_test_in!("filesystem/fuse-portal", smoke_fs_fuse_late_attributes);

/// The first look at the root shows what the server says of it, even if a name
/// came or went meanwhile.
fn smoke_fs_fuse_late_attributes_of_the_root() -> TestResult {
    with_server(a_file(), |conn, fs| async move {
        let refused = |_| "a request failed";
        let root = fs.root();
        let mut asking = core::pin::pin!(root.refresh_mode());
        ensure(
            is_waiting(asking.as_mut()),
            "the request did not wait for an answer",
        )?;
        let held = hold(&conn)?;
        root.unlink("g").await.map_err(refused)?;
        let attr = FuseAttr {
            ino: 1,
            mode: S_IFDIR | 0o700,
            mtime: 5,
            ..Default::default()
        };
        answer_with(&conn, held, attr)?;
        asking.await.map_err(refused)?;
        ensure(
            root.dir_mtime_ns() == 5 * SEC,
            "the root does not show the server's attributes",
        )?;
        ensure(
            root.dir_attrs_due(STATX_MTIME, StatSync::AsStat),
            "attributes from before the unlink are good for a stat",
        )
    })
}
kernel_test_in!(
    "filesystem/fuse-portal",
    smoke_fs_fuse_late_attributes_of_the_root
);
