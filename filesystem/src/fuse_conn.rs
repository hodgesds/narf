// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! FUSE connection + `/dev/fuse` transport + `FuseFs` VFS bridge.
//!
//! This is the client half of a FUSE filesystem: the kernel VFS turns
//! `lookup`/`getattr`/`open`/`read`/`write`/`readdir`/`release`/`forget`
//! into FUSE requests, ships them over a [`FuseConnection`] to a userspace
//! daemon (virtiofsd / a libfuse program), and awaits the reply.
//!
//! Data flow (Linux `fs/fuse/dev.c` is the reference):
//!
//! ```text
//!   VFS op ──enqueue(req)──▶ FuseConnection.pending  ──read(/dev/fuse)──▶ daemon
//!                                                                            │
//!   VFS op ◀──await reply──  FuseConnection.replies  ◀─write(/dev/fuse)──────┘
//! ```
//!
//! - The daemon opens `/dev/fuse` (an fd), reads a request (a
//!   [`FuseInHeader`] + body), services it, and writes back a
//!   [`FuseOutHeader`] + body keyed by the request's `unique` id.
//! - `read(/dev/fuse)` blocks (parks) until a request is queued; `write`
//!   parses the reply and wakes the parked VFS caller.
//!
//! The whole thing is transport-agnostic: the in-kernel tests drive both
//! ends with the cooperative scheduler and no real daemon, and a real
//! daemon over a virtqueue would plug into the exact same
//! [`FuseConnection`].

use crate::tcb_map::TcbMap;
use alloc::boxed::Box;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::cell::Cell;
use core::future::Future;
use core::sync::atomic::{
    AtomicBool, AtomicPtr, AtomicU16, AtomicU32, AtomicU64, AtomicUsize, Ordering,
};
use core::task::{Context, Poll, Waker};
use narf_lib::tcb_arena::TcbArc;
use narf_lib::tcb_arena::{TcbVec, TcbWeak};
use narf_lib::tcb_map::{TcbChunks, TcbQueue};

use narf_lib::sync::{IrqSafeSpinLock, OnceLock};

mod cache;
mod delayed;
mod dir;
mod entry;
mod open;
mod request;
mod tests;
mod write;
mod writeback;

use dir::{DirState, FuseDirHandle};
use open::{
    caller_keeps_suidgid, caller_lock_owner, FuseHandle, IoUse, O_EXCL, O_LARGEFILE, O_NOCTTY,
    O_RDWR, O_TRUNC,
};
use request::{encode, request_of, wire_unique, Background};
use writeback::{LastWrites, PageWrites};

use crate::fuse::*;
use crate::page_cache::{register_for_reclaim, CacheFolio, FileMapping, PageCache};
use crate::writeback::{BackingDevInfo, InodeWritebackOps, WbInode};
use crate::{
    DirEntry, DirOps, FileAttr, FileLock, FileOps, FileType, FsError, FsFuture, FsInstance,
    FsIoctlReply, FsMappingRange, FsStat, FsStatx, FsStatxTimestamp, InodeAttrs, InodeKey,
    MessageCopy, MessageFetch, MessageOps, Mode, ModeCheck, NewTimes, NsOwner, OpenedFile,
    ServedCreate, Stat, StatSync, WallNs, PAGE_SIZE, POLL_ERR, POLL_IN, POLL_OUT,
};

/// `FS_IOC_GETFLAGS`, whose argument is an `unsigned int` for a server too, and
/// the other three.
const FS_IOC_GETFLAGS: u32 = 0x8008_6601;
const FS_IOC_SETFLAGS: u32 = 0x4008_6602;
const FS_IOC_FSGETXATTR: u32 = 0x801c_581f;
const FS_IOC_FSSETXATTR: u32 = 0x401c_5820;
/// `sizeof(struct fsxattr)`.
const FSXATTR_SIZE: usize = 28;

/// A completed reply from the daemon: the `error` field of the
/// `fuse_out_header` (0 = success, negative errno on failure) plus the
/// reply body bytes (everything after the header).
#[derive(Clone, Debug)]
struct FuseReply {
    error: i32,
    body: Vec<u8>,
}

#[derive(Debug, Default)]
struct FuseReplySlot {
    reply: Option<FuseReply>,
    waker: Option<Waker>,
    /// The caller got a signal (`FR_INTERRUPTED`).
    interrupted: bool,
    /// [`answer_sizes`] of the request.
    sizes: (usize, usize),
}

/// The most forgets that one read takes. They are collected under the lock of
/// the queue.
const MAX_FORGETS: usize = 4096;

/// `XATTR_SIZE_MAX` and `XATTR_LIST_MAX`.
const XATTR_MAX: u32 = 65536;

/// The `out_args` of a request with its opcode and body: the least and the most
/// bytes that an answer has after the header. They differ where Linux sets
/// `out_argvar`.
fn answer_sizes(opcode: FuseOpcode, body: &[u8]) -> (usize, usize) {
    use core::mem::size_of;
    let fixed = match opcode {
        FuseOpcode::Lookup
        | FuseOpcode::Symlink
        | FuseOpcode::Mknod
        | FuseOpcode::Mkdir
        | FuseOpcode::Link => size_of::<FuseEntryOut>(),
        FuseOpcode::Create | FuseOpcode::Tmpfile => {
            size_of::<FuseEntryOut>() + size_of::<FuseOpenOut>()
        }
        FuseOpcode::Getattr | FuseOpcode::Setattr => size_of::<FuseAttrOut>(),
        FuseOpcode::Open | FuseOpcode::OpenDir => size_of::<FuseOpenOut>(),
        FuseOpcode::Write | FuseOpcode::CopyFileRange => size_of::<FuseWriteOut>(),
        FuseOpcode::CopyFileRange64 => size_of::<FuseCopyFileRangeOut>(),
        FuseOpcode::Statfs => size_of::<FuseStatfsOut>(),
        FuseOpcode::Statx => size_of::<FuseStatxOut>(),
        FuseOpcode::Getlk => size_of::<FuseLkOut>(),
        FuseOpcode::Lseek => size_of::<FuseLseekOut>(),
        FuseOpcode::Bmap => size_of::<FuseBmapOut>(),
        FuseOpcode::Poll => size_of::<FusePollOut>(),
        FuseOpcode::Init => return (0, size_of::<FuseInitOut>()),
        // `fuse_readlink_folio`: a page without the NUL.
        FuseOpcode::Readlink => return (0, 4095),
        FuseOpcode::Read | FuseOpcode::ReadDir | FuseOpcode::ReadDirPlus => {
            let input = pod_from_bytes::<FuseReadIn>(body);
            return (0, input.map_or(0, |input| input.size as usize));
        }
        FuseOpcode::Getxattr | FuseOpcode::Listxattr => {
            match pod_from_bytes::<FuseGetxattrIn>(body) {
                Some(input) if input.size != 0 => return (0, input.size as usize),
                _ => size_of::<FuseGetxattrOut>(),
            }
        }
        FuseOpcode::Ioctl => {
            let input = pod_from_bytes::<FuseIoctlIn>(body);
            let data = input.map_or(0, |input| input.out_size as usize);
            let fixed = size_of::<FuseIoctlOut>();
            return (fixed, fixed + data);
        }
        _ => 0,
    };
    (fixed, fixed)
}

/// `len` bytes from `at` on, for which there may be no memory.
fn fetch_bytes(at: usize, len: usize, fetch: &mut MessageFetch<'_>) -> Result<Vec<u8>, FsError> {
    /// The most that one call of `fetch` is asked for.
    const PIECE: usize = 1024 * 1024;
    let mut bytes = Vec::new();
    bytes
        .try_reserve_exact(len)
        .map_err(|_| FsError::OutOfMemory)?;
    bytes.resize(len, 0);
    for (piece, part) in bytes.chunks_mut(PIECE).enumerate() {
        fetch(at + piece * PIECE, part)?;
    }
    Ok(bytes)
}

/// A file the server registered for passthrough (`struct fuse_backing`), with
/// the access its descriptor was opened for.
pub(crate) struct FuseBacking {
    pub(crate) file: TcbArc<dyn FileOps>,
    readable: bool,
    writable: bool,
    /// The open file, which keeps the filesystem it is on mounted. After
    /// `file`, to let go of it last.
    _description: Option<Arc<dyn core::any::Any + Send + Sync>>,
}

impl FuseBacking {
    async fn read(&self, offset: u64, buf: &mut [u8]) -> Result<usize, FsError> {
        if !self.readable {
            return Err(FsError::PermissionDenied);
        }
        self.file.read(offset, buf).await
    }

    async fn write(&self, offset: u64, buf: &[u8]) -> Result<usize, FsError> {
        if !self.writable {
            return Err(FsError::PermissionDenied);
        }
        self.file.write(offset, buf).await
    }
}

/// The most that a connection keeps of answers to FUSE_NOTIFY_RETRIEVE that its
/// server has not read: the data of one request by Linux's default,
/// `FUSE_DEFAULT_MAX_PAGES_PER_REQ` pages. What FUSE_NOTIFY_STORE left is in the
/// page cache, and memory reclaim takes it from there.
const NOTIFY_DATA_MAX: usize = 32 * 4096;

/// `fuse_max_pages_limit`: the most pages that a server may ask for in one
/// request.
const MAX_PAGES_LIMIT: u16 = 256;

/// `FUSE_NAME_LOW_MAX`, and `FUSE_NAME_MAX` for a server that takes requests of
/// several pages (`fuse_conn::name_max`).
const NAME_LOW_MAX: u32 = 1024;
const NAME_MAX: u32 = 4095;

/// `MAX_LFS_FILESIZE`.
const MAX_FILE_SIZE: u64 = i64::MAX as u64;

const PAGE: u64 = PAGE_SIZE as u64;

/// `struct fuse_inode`: a node that something here refers to. There is one for
/// each such node of a connection ([`FuseConnection::ilookup`]).
struct FuseInode {
    conn: TcbArc<FuseConnection>,
    nodeid: u64,
    /// With the type below: whether the server still means this inode by
    /// `nodeid` (`fuse_stale_inode`).
    generation: u64,
    /// `S_IFMT` of the mode.
    format: u32,
    known: IrqSafeSpinLock<KnownAttr>,
    /// `FUSE_I_BAD`: the server said something of the node that cannot be.
    bad: AtomicBool,
    /// Made with `O_TMPFILE | O_EXCL`: never to be linked (no `I_LINKABLE`).
    unlinkable: AtomicBool,
    io: IrqSafeSpinLock<IoUse>,
    /// `inode_lock` for what changes the file.
    changes: narf_lib::mutex::Mutex<()>,
    /// `direct_io_waitq`: the last of what bypasses the page cache ended.
    io_wait: narf_lib::readiness::WaitQueue,
    /// `i_mapping`, once there is something in it: what the server stored with
    /// FUSE_NOTIFY_STORE, and what was read. Its key in the page cache is not the
    /// node's id, which another inode may get while the pages of this one go.
    pages: OnceLock<FileMapping>,
    /// Itself, for the writeback of the pages.
    weak: TcbWeak<FuseInode>,
    /// `fi->write_files`: the files open for writing.
    writers: IrqSafeSpinLock<TcbVec<TcbWeak<FuseHandle>>>,
    page_writes: IrqSafeSpinLock<PageWrites>,
    /// `fi->page_waitq`: a write of pages ended.
    page_wait: narf_lib::readiness::WaitQueue,
    dir: DirState,
}

/// What `fi->lock` guards in Linux.
#[derive(Default)]
struct KnownAttr {
    /// What the server said last. The size (`i_size`) is also how far something
    /// wrote since, and the page cache is good for no more than that.
    attr: FuseAttr,
    /// Until when that holds (`i_time`), as [`FuseConnection::valid_until`].
    valid: u64,
    /// `STATX_*` bits of what does not hold whatever `valid` says
    /// (`inval_mask`).
    stale: u32,
    /// [`FuseConnection::attr_version`] as of the last change here
    /// (`fi->attr_version`).
    version: u64,
    /// Last local size change, which a late answer must not undo.
    resized: u64,
    /// Request that supplied the current attributes.
    taken: u64,
    /// `FUSE_I_SIZE_UNSTABLE`: the size is about to change here.
    unstable: bool,
    /// How often the server named the node in an answer (`nlookup`). It is told
    /// when nothing here refers to the node any more.
    lookups: u64,
}

/// `linux/stat.h`, for [`KnownAttr::stale`].
const STATX_MODE: u32 = 0x2;
const STATX_UID: u32 = 0x8;
const STATX_GID: u32 = 0x10;
const STATX_ATIME: u32 = 0x20;
const STATX_MTIME: u32 = 0x40;
const STATX_CTIME: u32 = 0x80;
const STATX_SIZE: u32 = 0x200;
const STATX_BLOCKS: u32 = 0x400;
const STATX_BASIC_STATS: u32 = 0x7ff;
/// What `fuse_permission` goes by.
const STATX_PERMISSION: u32 = STATX_MODE | STATX_UID | STATX_GID;
/// `FUSE_STATX_MODSIZE`: what a write changes.
const STATX_MODSIZE: u32 = STATX_MTIME | STATX_CTIME | STATX_SIZE | STATX_BLOCKS;
const EIO: FsError = FsError::Io(narf_block::BlockError::IOError);

/// `fuse_invalid_attr`.
fn invalid_attr(attr: &FuseAttr) -> bool {
    let formats = [
        S_IFREG, S_IFDIR, S_IFLNK, S_IFCHR, S_IFBLK, S_IFIFO, S_IFSOCK,
    ];
    !formats.contains(&(attr.mode & S_IFMT)) || attr.size > MAX_FILE_SIZE
}

/// Attributes of the server with times that can be.
fn checked_times(mut attr: FuseAttr) -> FuseAttr {
    const LAST_NANOSECOND: u32 = 999_999_999;
    for nanos in [
        &mut attr.atimensec,
        &mut attr.mtimensec,
        &mut attr.ctimensec,
    ] {
        *nanos = (*nanos).min(LAST_NANOSECOND);
    }
    attr
}

/// `S_IFMT` of a node that `mknod` makes.
fn node_format(file_type: FileType) -> Option<u32> {
    Some(match file_type {
        FileType::File => S_IFREG,
        FileType::Symlink => S_IFLNK,
        FileType::Special => S_IFCHR,
        FileType::Block => S_IFBLK,
        FileType::Socket => S_IFSOCK,
        FileType::Fifo => S_IFIFO,
        FileType::Dir => return None,
    })
}

fn file_type(format: u32) -> FileType {
    match format {
        S_IFDIR => FileType::Dir,
        S_IFLNK => FileType::Symlink,
        S_IFREG => FileType::File,
        S_IFIFO => FileType::Fifo,
        S_IFSOCK => FileType::Socket,
        S_IFBLK => FileType::Block,
        _ => FileType::Special,
    }
}

impl FuseInode {
    fn size(&self) -> u64 {
        self.known.lock().attr.size
    }

    fn attr(&self) -> FuseAttr {
        self.known.lock().attr
    }

    fn stat(&self) -> Stat {
        let attr = self.attr();
        Stat {
            size: attr.size,
            blocks: attr.blocks,
            mode: Mode {
                file_type: file_type(self.format),
                perms: (attr.mode & 0o7777) as u16,
            },
            mtime_cycles: crate::wall_ns_to_cycles(crate::wall_ns(
                attr.mtime as i64,
                attr.mtimensec,
            )),
        }
    }

    fn inode_attrs(&self) -> InodeAttrs {
        let attr = self.attr();
        let time = |secs: u64, nanos: u32| crate::wall_ns(secs as i64, nanos);
        InodeAttrs {
            nlink: attr.nlink,
            dev: self.conn.dev.get(),
            atime_ns: time(attr.atime, attr.atimensec),
            ctime_ns: time(attr.ctime, attr.ctimensec),
            mtime_ns: time(attr.mtime, attr.mtimensec),
            has_times: true,
            tracked: true,
            ..Default::default()
        }
    }

    /// `st_ino`: the server's number, or that of the node if it has none.
    fn ino(&self) -> u64 {
        match self.attr().ino {
            0 => self.nodeid,
            ino => ino,
        }
    }

    fn inode_key(&self) -> InodeKey {
        InodeKey {
            dev: 0,
            space: self.generation,
            ino: self.nodeid,
        }
    }

    fn is_bad(&self) -> bool {
        self.bad.load(Ordering::Acquire)
    }

    /// `fuse_is_bad`.
    fn check_good(&self) -> Result<(), FsError> {
        match self.is_bad() {
            true => Err(EIO),
            false => Ok(()),
        }
    }

    /// `fuse_invalidate_attr_mask`: the server is to be asked for these
    /// `STATX_*` bits before somebody sees them.
    fn outdate(&self, bits: u32) {
        let mut known = self.known.lock();
        known.stale |= bits;
        if bits != STATX_ATIME {
            known.version = self.conn.next_attr_version();
        }
    }

    /// Whether the attributes requested by statx need another GETATTR.
    fn outdated(&self, wanted: u32, sync: StatSync) -> bool {
        let wanted = wanted & STATX_BASIC_STATS;
        match sync {
            _ if wanted == 0 => return false,
            StatSync::Force => return true,
            StatSync::Dont => return false,
            StatSync::AsStat => {}
        }
        let here = match self.keeps_size() {
            true => STATX_SIZE | STATX_MTIME | STATX_CTIME,
            false => 0,
        };
        let known = self.known.lock();
        let mut stale = known.stale;
        if known.taken < self.conn.names_version.load(Ordering::Acquire) {
            stale |= crate::STATX_NLINK | STATX_CTIME;
        }
        stale & wanted & !here != 0 || !FuseConnection::holds(known.valid)
    }

    /// `fuse_do_getattr`, on the open file `fh` if there is one.
    async fn getattr(&self, fh: Option<u64>) -> Result<(), FsError> {
        self.check_good()?;
        let body = pod_as_bytes(&FuseGetattrIn {
            getattr_flags: fh.map_or(0, |_| FUSE_GETATTR_FH),
            dummy: 0,
            fh: fh.unwrap_or(0),
        });
        let version = self.conn.attr_version();
        let reply = (self.conn)
            .request_attributes(FuseOpcode::Getattr, self.nodeid, &body)
            .await?;
        self.take_attr(&reply, version, false)
    }

    /// The answer to FUSE_GETATTR and FUSE_SETATTR. Attributes that cannot be, or
    /// those of another kind of node, make this one unusable.
    fn take_attr(&self, reply: &[u8], version: u64, change: bool) -> Result<(), FsError> {
        let out: FuseAttrOut = pod_from_bytes(reply).ok_or(EIO)?;
        if invalid_attr(&out.attr) || out.attr.mode & S_IFMT != self.format {
            self.bad.store(true, Ordering::Release);
            return Err(EIO);
        }
        let valid = FuseConnection::valid_until(out.attr_valid, out.attr_valid_nsec);
        self.set_attr(&out.attr, valid, version, change);
        Ok(())
    }

    /// `fuse_do_setattr`, through the open file `fh` if there is one.
    async fn setattr(&self, mut input: FuseSetattrIn, fh: Option<u64>) -> Result<(), FsError> {
        self.check_good()?;
        if let Some(fh) = fh {
            input.valid |= FATTR_FH;
            input.fh = fh;
        }
        // A server that takes the set-user-ID and set-group-ID bits off itself
        // is told when: a new owner always does, a new size unless the caller
        // may keep them.
        let kills = self.conn.has(FuseInitFlag::HandleKillprivV2);
        let owned = input.valid & (FATTR_UID | FATTR_GID) != 0 && self.format != S_IFDIR;
        let sized = input.valid & FATTR_SIZE != 0;
        if kills && (owned || (sized && !caller_keeps_suidgid())) {
            input.valid |= FATTR_KILL_SUIDGID;
        }
        if sized {
            input.valid |= FATTR_LOCKOWNER;
            input.lock_owner = caller_lock_owner();
        }
        let here = self.keeps_size();
        let _lock = match here && !sized {
            true => Some(self.lock().await?),
            false => None,
        };
        if here {
            self.prepare_setattr(&mut input).await?;
        }
        let version = self.conn.attr_version();
        let reply = (self.conn)
            .request_attributes(FuseOpcode::Setattr, self.nodeid, &pod_as_bytes(&input))
            .await;
        if reply == Err(FsError::Interrupted) {
            // Whether the server did it is not known.
            self.outdate(STATX_BASIC_STATS);
        }
        let reply = reply?;
        self.take_attr(&reply, version, true)?;
        if here {
            let out: FuseAttrOut = pod_from_bytes(&reply).ok_or(EIO)?;
            self.finish_setattr(&input, &out.attr);
        }
        Ok(())
    }

    /// `vfs_utimes` on the open file `fh` if there is one.
    async fn set_times(&self, times: NewTimes, fh: Option<u64>) -> Result<(), FsError> {
        // `timestamp_truncate`.
        let gran = WallNs::from(self.conn.time_gran.load(Ordering::Acquire).max(1));
        let split = |ns: WallNs| {
            let (secs, nsecs) = crate::wall_ns_split(ns - ns.rem_euclid(gran));
            (secs as u64, nsecs)
        };
        let mut input = FuseSetattrIn::default();
        if let Some(ns) = times.atime_ns {
            input.valid |= FATTR_ATIME;
            (input.atime, input.atimensec) = split(ns);
            if times.atime_now {
                input.valid |= FATTR_ATIME_NOW;
            }
        }
        if let Some(ns) = times.mtime_ns {
            input.valid |= FATTR_MTIME;
            (input.mtime, input.mtimensec) = split(ns);
            if times.mtime_now {
                input.valid |= FATTR_MTIME_NOW;
            }
        }
        if input.valid == 0 {
            return Ok(());
        }
        self.setattr(input, fh).await
    }

    fn mapping(&self) -> &FileMapping {
        self.pages.get_or_init(|| {
            let (cache, bdi) = self.conn.page_cache();
            let ops: TcbWeak<dyn InodeWritebackOps> = self.weak.clone();
            let number = self.conn.alloc_unique();
            FileMapping::with_host(WbInode::new(bdi, TcbArc::clone(cache), 0, number, ops))
        })
    }

    /// `fuse_change_attributes`: the server says what the node is like, which
    /// holds until `valid`. `version` is [`FuseConnection::attr_version`] from
    /// before it was asked. A stat sees the reply it waited for, but an
    /// intervening change makes that reply invalid for the next stat. A
    /// SETATTR supplies the new attributes even if another reply got ahead
    /// of it (`fuse_do_setattr`). A new entry may have no prior request (0).
    ///
    /// Another size says as much about the pages, unless the server tells of
    /// those itself (`FUSE_EXPLICIT_INVAL_DATA`). With `FUSE_AUTO_INVAL_DATA`
    /// another time does too.
    fn set_attr(&self, attr: &FuseAttr, valid: u64, version: u64, change: bool) {
        let mut attr = checked_times(*attr);
        attr.mode = self.format | (attr.mode & 0o7777);
        let here = self.keeps_size();
        let old = {
            let mut known = self.known.lock();
            if change || version == 0 {
                let raced = version != 0
                    && (known.version.max(known.taken) > version
                        || self.conn.names_version.load(Ordering::Acquire) > version);
                known.version = self.conn.next_attr_version();
                known.resized = known.version;
                known.taken = known.version;
                known.valid = if raced { 0 } else { valid };
                known.stale = 0;
            } else {
                if known.taken > version || known.unstable {
                    return;
                }
                if known.resized > version {
                    attr.size = known.attr.size;
                }
                known.taken = version;
                if known.version > version {
                    known.valid = 0;
                } else {
                    known.valid = valid;
                    known.stale = 0;
                }
            }
            if here {
                // The server may not know of the last writes.
                let kept = &known.attr;
                attr.size = kept.size;
                (attr.mtime, attr.mtimensec) = (kept.mtime, kept.mtimensec);
                (attr.ctime, attr.ctimensec) = (kept.ctime, kept.ctimensec);
            }
            core::mem::replace(&mut known.attr, attr)
        };
        let (size, mtime) = (attr.size, (attr.mtime, attr.mtimensec));
        let (old_size, old_mtime) = (old.size, (old.mtime, old.mtimensec));
        let flags = self.conn.negotiated_flags();
        let auto = flags & FuseInitFlag::AutoInvalData as u64 != 0;
        let explicit = !auto && flags & FuseInitFlag::ExplicitInvalData as u64 != 0;
        if old_size != size {
            self.resized(size);
            // From the page on where the file ends or ended, if not all.
            let from = match explicit && version != 0 && !change {
                true => old_size.min(size),
                false => 0,
            };
            self.invalidate(from, u64::MAX);
        } else if auto && old_mtime != mtime {
            self.invalidate(0, u64::MAX);
        }
    }

    /// `fuse_write_update_attr`: something wrote `written` bytes at `offset`.
    fn grow(&self, offset: u64, written: u64) {
        let end = offset.saturating_add(written).min(MAX_FILE_SIZE);
        let mut known = self.known.lock();
        known.version = self.conn.next_attr_version();
        known.resized = known.version;
        if written != 0 && end > known.attr.size {
            known.attr.size = end;
        }
        known.stale |= STATX_MODSIZE;
    }

    /// `invalidate_inode_pages2_range`, for `len` bytes from `offset` on. What the
    /// server does not have yet stays.
    fn invalidate(&self, offset: u64, len: u64) {
        if let Some(pages) = self.pages.get() {
            let end = offset.saturating_add(len);
            pages.invalidate_range(offset / PAGE, end.div_ceil(PAGE));
        }
    }

    /// `truncate_pagecache`: the file ends at `size` now.
    fn resized(&self, size: u64) {
        let Some(pages) = self.pages.get() else {
            return;
        };
        pages.truncate_range(size.div_ceil(PAGE), u64::MAX);
        let tail = (size % PAGE) as usize;
        if let Some(folio) = pages.lookup(size / PAGE).filter(|_| tail != 0) {
            folio.zero(tail, PAGE_SIZE - tail);
        }
    }

    /// `fuse_get_link`: where a symlink leads to. With `FUSE_CACHE_SYMLINKS` the
    /// page cache has that, and a NUL behind it.
    async fn target(&self) -> Result<Vec<u8>, FsError> {
        self.check_good()?;
        let ask = || async {
            let target = (self.conn)
                .request(FuseOpcode::Readlink, self.nodeid, Vec::new())
                .await?;
            self.outdate(STATX_ATIME);
            Ok(target)
        };
        if !self.conn.has(FuseInitFlag::CacheSymlinks) {
            return ask().await;
        }
        let folio = self.mapping().get_or_fill(0, |mut folio| async {
            let target = ask().await?;
            folio[..target.len()].copy_from_slice(&target);
            Ok(folio)
        });
        let folio = crate::killable::killable(folio)
            .await
            .ok_or(FsError::Interrupted)??;
        let mut target = alloc::vec![0u8; PAGE_SIZE];
        folio.read(0, &mut target);
        let len = target.iter().position(|&byte| byte == 0);
        target.truncate(len.unwrap_or(PAGE_SIZE));
        Ok(target)
    }

    /// `fuse_notify_store`. As there, a page that is not in the cache gets there
    /// only whole, or from its start up to the end of the file. `fetch` gives the
    /// `len` bytes to store from an offset on.
    fn store(&self, offset: u64, len: usize, fetch: &mut MessageFetch<'_>) -> Result<(), FsError> {
        let mut at = offset.min(MAX_FILE_SIZE);
        let end = at + (len as u64).min(MAX_FILE_SIZE - at);
        if end > self.size() {
            self.grow(at, end - at);
        }
        let mut buffer = alloc::vec![0u8; PAGE_SIZE];
        while at < end {
            let start = (at % PAGE) as usize;
            let piece = &mut buffer[..(end - at).min(PAGE - start as u64) as usize];
            fetch((at - offset) as usize, piece)?;
            let last = || self.size() == end;
            let whole = start == 0 && (piece.len() == PAGE_SIZE || last());
            self.store_page(at / PAGE, start, piece, whole)?;
            if piece.len() < PAGE_SIZE && whole && !last() {
                // The end of the file moved: the rest of the page is not zeroes.
                self.invalidate(at, 1);
            }
            at += piece.len() as u64;
        }
        Ok(())
    }

    fn store_page(
        &self,
        page: u64,
        start: usize,
        piece: &[u8],
        whole: bool,
    ) -> Result<(), FsError> {
        let pages = self.mapping();
        if let Some(folio) = pages.lookup(page) {
            folio.write(start, piece);
            return Ok(());
        }
        // A FUSE_READ that is on its way may bring what was there before. Linux
        // waits for its end; here its answer does not count.
        self.invalidate(page * PAGE, PAGE);
        if !whole {
            return Ok(());
        }
        let filled = Cell::new(false);
        let mut fill = core::pin::pin!(pages.get_or_fill(page, |mut folio: CacheFolio| {
            folio[..piece.len()].copy_from_slice(piece);
            filled.set(true);
            core::future::ready(Ok(folio))
        }));
        let stored = fill.as_mut().poll(&mut Context::from_waker(Waker::noop()));
        match stored {
            Poll::Ready(Ok(folio)) => {
                if !filled.get() {
                    folio.write(start, piece);
                }
                Ok(())
            }
            Poll::Ready(Err(error)) => Err(error),
            // Another message is storing the page, and counts as the later one.
            Poll::Pending => Ok(()),
        }
    }

    /// Copy what the page cache has from `offset` on, up to the first byte that
    /// it does not have.
    fn read_stored(&self, offset: u64, buf: &mut [u8]) -> usize {
        let Some(pages) = self.pages.get() else {
            return 0;
        };
        let size = self.size();
        let len = (buf.len() as u64).min(size.saturating_sub(offset)) as usize;
        let mut done = 0;
        while done < len {
            let at = offset + done as u64;
            let Some(folio) = pages.lookup(at / PAGE) else {
                break;
            };
            let start = (at % PAGE) as usize;
            let piece = (len - done).min(PAGE_SIZE - start);
            folio.read(start, &mut buf[done..done + piece]);
            done += piece;
        }
        done
    }

    /// `fuse_retrieve`: what the page cache has from `offset` on, at most `size`
    /// bytes and no more than one request may carry.
    fn retrieve(&self, offset: u64, size: u32) -> Result<Vec<u8>, FsError> {
        let rest = self.size().saturating_sub(offset);
        let most = u64::from(self.conn.max_pages()) * PAGE - offset % PAGE;
        let len = rest.min(most).min(size.min(self.conn.max_write()).into()) as usize;
        let mut data = Vec::new();
        data.try_reserve_exact(len)
            .map_err(|_| FsError::OutOfMemory)?;
        data.resize(len, 0);
        let found = self.read_stored(offset, &mut data);
        data.truncate(found);
        Ok(data)
    }
}

impl Drop for FuseInode {
    /// `fuse_evict_inode`.
    fn drop(&mut self) {
        {
            let mut inodes = self.conn.inodes.lock();
            // The node may have another inode by now.
            let gone = |inode: &TcbWeak<FuseInode>| inode.strong_count() == 0;
            if inodes.get(&self.nodeid).is_some_and(gone) {
                inodes.remove(&self.nodeid);
            }
        }
        if let Some(host) = self.host() {
            host.evict();
        }
        // Once the server has this it may give the number to another node, which
        // must not find the pages of this one. The root stays.
        let nlookup = self.known.lock().lookups;
        if nlookup != 0 && self.nodeid != FUSE_ROOT_ID && self.conn.is_connected() {
            let body = pod_as_bytes(&FuseForgetIn { nlookup });
            self.conn
                .submit_noreply(FuseOpcode::Forget, self.nodeid, &body);
        }
    }
}

/// The fixed part of a notification of `len` bytes, and how many follow it.
fn notification_front<T: Copy>(
    len: usize,
    fetch: &mut MessageFetch<'_>,
) -> Result<(T, usize), FsError> {
    let size = core::mem::size_of::<T>();
    let rest = len.checked_sub(size).ok_or(FsError::InvalidData)?;
    let bytes = fetch_bytes(0, size, fetch)?;
    let fixed = pod_from_bytes(&bytes).ok_or(FsError::InvalidData)?;
    Ok((fixed, rest))
}

/// `FuseConnection::max_stack_depth` before FUSE_INIT has decided it.
const STACK_DEPTH_UNDECIDED: u32 = u32::MAX;

type PollState = (Arc<AtomicU32>, Arc<AtomicBool>);
type PendingPoll = (u64, Arc<AtomicU32>, Arc<AtomicBool>);

#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct FuseRequestContext {
    pub uid: u32,
    pub gid: u32,
    pub pid: u32,
    /// `current_umask()`, for what the caller makes.
    pub umask: u32,
}

pub type FuseRequestContextProvider = fn() -> FuseRequestContext;

static REQUEST_CONTEXT_PROVIDER: AtomicUsize = AtomicUsize::new(0);
static NEXT_CONNECTION_ID: AtomicU64 = AtomicU64::new(1);
/// The low bit of a request's id names the FUSE_INTERRUPT for it
/// (`fs/fuse/dev_uring_i.h`, `fs/fuse/fuse_dev_i.h`).
const FUSE_INT_REQ_BIT: u64 = 1;
const FUSE_REQ_ID_STEP: u64 = 2;
const FUSE_DEFAULT_MAX_BACKGROUND: u32 = 12;
const FUSE_DEFAULT_CONGESTION_THRESHOLD: u32 = FUSE_DEFAULT_MAX_BACKGROUND * 3 / 4;

pub fn install_request_context_provider(provider: FuseRequestContextProvider) {
    REQUEST_CONTEXT_PROVIDER.store(provider as usize, Ordering::Release);
}

fn request_context() -> FuseRequestContext {
    let raw = REQUEST_CONTEXT_PROVIDER.load(Ordering::Acquire);
    if raw == 0 {
        return FuseRequestContext::default();
    }
    // SAFETY: the only writer accepts exactly a FuseRequestContextProvider,
    // and the slot is never interpreted as another function-pointer type.
    let provider: FuseRequestContextProvider = unsafe { core::mem::transmute(raw) };
    provider()
}

#[doc(hidden)]
pub fn __test_reset_request_context_provider() {
    REQUEST_CONTEXT_PROVIDER.store(0, Ordering::Release);
}

/// The ids of the calling task's credential, kernel-global.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct FuseCaller {
    /// `uid`, `euid` and `suid`.
    pub uids: [u32; 3],
    /// `gid`, `egid` and `sgid`.
    pub gids: [u32; 3],
}

/// What a FUSE filesystem asks about the calling task.
#[derive(Debug)]
pub struct FuseCallerProvider {
    pub ids: fn() -> FuseCaller,
    /// `current_in_userns`, with the owner of the connection's user namespace
    /// (`None` for the initial one).
    pub in_user_ns: fn(Option<&dyn NsOwner>) -> bool,
    /// `capable(CAP_FSETID)`.
    pub keeps_suidgid: fn() -> bool,
    /// What tells `current->files` from others: the owner of the record locks
    /// that the calling task sets.
    pub lock_owner: fn() -> u64,
    /// `in_group_p`: whether the task is in this group, with its filesystem gid or
    /// a supplementary one.
    pub in_group: fn(u32) -> bool,
}

static CALLER_PROVIDER: AtomicPtr<FuseCallerProvider> = AtomicPtr::new(core::ptr::null_mut());

pub fn install_caller_provider(provider: &'static FuseCallerProvider) {
    CALLER_PROVIDER.store(core::ptr::from_ref(provider).cast_mut(), Ordering::Release);
}

/// `None` where there are no user tasks: the caller is the kernel then, whose
/// credential is root's in the initial user namespace.
fn caller_provider() -> Option<&'static FuseCallerProvider> {
    // SAFETY: the slot is null or holds a `&'static FuseCallerProvider`, and
    // nothing writes through it.
    unsafe { CALLER_PROVIDER.load(Ordering::Acquire).as_ref() }
}

/// Install `provider`, or none, and return the one it replaces.
#[doc(hidden)]
pub fn __test_swap_caller_provider(
    provider: Option<&'static FuseCallerProvider>,
) -> Option<&'static FuseCallerProvider> {
    let old = caller_provider();
    let new = provider.map_or(core::ptr::null_mut(), |provider| {
        core::ptr::from_ref(provider).cast_mut()
    });
    CALLER_PROVIDER.store(new, Ordering::Release);
    old
}

/// How a mounted filesystem is used, and by whom: `fuse_conn`'s `user_id`,
/// `group_id`, `allow_other`, `default_permissions`, `max_read` and `user_ns`.
#[derive(Clone, Debug)]
pub struct FuseAccess {
    /// `options.user_id` and `options.group_id` as kernel-global ids.
    pub user_id: u32,
    pub group_id: u32,
    /// The options as the mounter gave them.
    pub options: FuseMountOptions,
    /// The mounter's user namespace; `None` for the initial one.
    pub user_ns: Option<Arc<dyn NsOwner>>,
}

impl FuseAccess {
    /// `fuse_allow_current_process`: with `allow_other` everybody in the
    /// mounter's user namespace, else (`fuse_permissible_uidgid`) only a task
    /// that is the mounter in its real, effective and saved ids. No capability
    /// makes up for that, so root is refused like anybody else: the server
    /// sees, and can hold up, whatever the caller does in the filesystem.
    fn admits_caller(&self) -> bool {
        let provider = caller_provider();
        if self.options.allow_other {
            let owner = self.user_ns.as_deref();
            return provider.map_or(owner.is_none(), |provider| (provider.in_user_ns)(owner));
        }
        let caller = provider.map_or_else(FuseCaller::default, |provider| (provider.ids)());
        caller.uids.iter().all(|&uid| uid == self.user_id)
            && caller.gids.iter().all(|&gid| gid == self.group_id)
    }

    /// `fuse_show_options`. The ids are printed as the mounter's user
    /// namespace has them, which is how they were given.
    fn show_options(&self) -> String {
        let options = &self.options;
        let mut shown =
            alloc::format!(",user_id={},group_id={}", options.user_id, options.group_id);
        if options.default_permissions {
            shown.push_str(",default_permissions");
        }
        if options.allow_other {
            shown.push_str(",allow_other");
        }
        if let Some(max_read) = options.max_read {
            // `fuse_fill_super_common` takes no less than a page.
            shown.push_str(&alloc::format!(",max_read={}", max_read.max(4096)));
        }
        shown
    }
}

/// The mount options of `fuse_parse_param` that a mount needs or acts on. The
/// ids are the mounter's, not translated yet.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct FuseMountOptions {
    /// The `/dev/fuse` descriptor.
    pub fd: u32,
    pub user_id: u32,
    pub group_id: u32,
    /// The VFS checks modes, and not the server.
    pub default_permissions: bool,
    pub allow_other: bool,
    pub max_read: Option<u32>,
}

impl FuseMountOptions {
    /// Read a comma-separated option string. As in `fuse_fill_super`, `fd`,
    /// `rootmode`, `user_id` and `group_id` have to be there; a value that
    /// does not parse is `EINVAL` too. The last of a repeated option counts.
    /// Options that say nothing about access are left to the caller.
    pub fn parse(options: &str) -> Result<Self, FsError> {
        let (mut fd, mut rootmode, mut user_id, mut group_id) = (None, None, None, None);
        let (mut default_permissions, mut allow_other, mut max_read) = (false, false, None);
        for option in options.split(',').map(str::trim) {
            let (key, value) = match option.split_once('=') {
                Some((key, value)) => (key, Some(value.trim())),
                None => (option, None),
            };
            match key {
                "fd" => fd = Some(param_u32(value, 0)?),
                "rootmode" => rootmode = Some(param_u32(value, 8)?),
                "user_id" => user_id = Some(param_u32(value, 0)?),
                "group_id" => group_id = Some(param_u32(value, 0)?),
                "max_read" => max_read = Some(param_u32(value, 0)?),
                "allow_other" | "default_permissions" if value.is_some() => {
                    return Err(FsError::InvalidData);
                }
                "default_permissions" => default_permissions = true,
                "allow_other" => allow_other = true,
                // Only for `fuseblk`.
                "blksize" => return Err(FsError::InvalidData),
                _ => {}
            }
        }
        // `fuse_valid_type`.
        let valid = |mode: u32| {
            [
                S_IFREG, S_IFDIR, S_IFLNK, S_IFCHR, S_IFBLK, S_IFIFO, S_IFSOCK,
            ]
            .contains(&(mode & S_IFMT))
        };
        match (fd, rootmode, user_id, group_id) {
            (Some(fd), Some(rootmode), Some(user_id), Some(group_id)) if valid(rootmode) => {
                Ok(Self {
                    fd,
                    user_id,
                    group_id,
                    default_permissions,
                    allow_other,
                    max_read,
                })
            }
            _ => Err(FsError::InvalidData),
        }
    }
}

/// `fs_param_is_u32`: `kstrtouint` of an option's value. Base 0 takes the base
/// from the prefix (`0x`, `0`, or none for decimal).
fn param_u32(value: Option<&str>, base: u32) -> Result<u32, FsError> {
    let value = value.ok_or(FsError::InvalidData)?;
    let hex = value
        .strip_prefix("0x")
        .or_else(|| value.strip_prefix("0X"));
    let (digits, base) = match (base, hex) {
        (0, Some(hex)) => (hex, 16),
        (0, None) if value.starts_with('0') => (value, 8),
        (0, None) => (value, 10),
        _ => (value, base),
    };
    u32::from_str_radix(digits, base).map_err(|_| FsError::InvalidData)
}

/// Shared queue object connecting the kernel VFS to a userspace FUSE
/// daemon. One is minted per `open("/dev/fuse")`.
///
/// - `pending`: FIFO of fully-encoded requests (`fuse_in_header` + body)
///   waiting for the daemon to `read()` them.
/// - `replies`: `unique` → reply slot map. A VFS caller inserts an empty
///   slot when it enqueues, then awaits until the daemon's `write()` fills
///   it.
/// - `connected`: cleared when the daemon closes `/dev/fuse` so parked
///   callers can fail with `ENOTCONN`/`Unsupported` instead of hanging.
pub struct FuseConnection {
    connection_id: u64,
    /// Set by the mount that takes the connection into use. A filesystem that
    /// has none admits everybody.
    access: OnceLock<FuseAccess>,
    sysfs_registered: AtomicBool,
    pending: IrqSafeSpinLock<TcbQueue<TcbVec<u8>>>,
    /// Requests that the daemon has and whose callers got a signal, to tell it
    /// of before anything in `pending` (`fuse_iqueue::interrupts`), by the
    /// number that the daemon knows them by. Nests inside `replies`.
    interrupts: IrqSafeSpinLock<TcbQueue<u64>>,
    /// The daemon does not implement FUSE_INTERRUPT (`fuse_conn::no_interrupt`).
    no_interrupt: AtomicBool,
    /// `fuse_iqueue::waitq`: the daemon's `/dev/fuse` pollers and blocking
    /// readers sleep here; every enqueue onto `pending` and the disconnect
    /// wake it after the queue change is visible.
    request_wait: narf_lib::readiness::WaitQueue,
    background_deferred: IrqSafeSpinLock<TcbQueue<(TcbVec<u8>, Background)>>,
    background_active: IrqSafeSpinLock<TcbMap<u64, Background>>,
    replies: IrqSafeSpinLock<TcbMap<u64, FuseReplySlot>>,
    /// What the daemon has read and not answered, for a daemon that asks for it
    /// again (`fuse_pqueue::processing`).
    delivered: IrqSafeSpinLock<TcbMap<u64, TcbVec<u8>>>,
    poll_requests: IrqSafeSpinLock<TcbMap<u64, PendingPoll>>,
    poll_handles: IrqSafeSpinLock<TcbMap<u64, PollState>>,
    next_unique: AtomicU64,
    connected: core::sync::atomic::AtomicBool,
    destroyed: AtomicBool,
    /// Somebody ended the connection through sysfs, and the server wants to know
    /// that from other ends (`fc->aborted`).
    aborted: AtomicBool,
    /// Number of distinct `/dev/fuse` daemon endpoints attached to this
    /// connection. `dup()` shares one endpoint; FUSE_DEV_IOC_CLONE creates
    /// another and the connection dies only when the last endpoint closes.
    daemon_endpoints: AtomicUsize,
    /// `/dev/fuse` files have a `struct fuse_dev` (`fuse_dev_install`): the
    /// connection was mounted once.
    installed: AtomicBool,
    /// Superblocks this connection serves (`fuse_mount_add` /
    /// `fuse_mount_remove`): the last one's shutdown aborts it.
    mounts: AtomicUsize,
    last_writes: IrqSafeSpinLock<LastWrites>,
    /// True once FUSE_INIT has completed successfully.
    initialized: core::sync::atomic::AtomicBool,
    /// A FUSE_INIT is on its way, and other requests wait for its end.
    init_pending: AtomicBool,
    /// `fuse_conn::conn_error`: it failed.
    init_failed: AtomicBool,
    /// `fuse_conn::blocked_waitq`, for that end.
    init_wait: narf_lib::readiness::WaitQueue,
    /// The same, for the end of a background request.
    background_wait: narf_lib::readiness::WaitQueue,
    /// The same, for the end of a write of pages.
    written_wait: narf_lib::readiness::WaitQueue,
    negotiated_minor: AtomicU32,
    negotiated_flags: AtomicU64,
    max_write: AtomicU32,
    max_pages: AtomicU16,
    /// `sb->s_time_gran`: the nanoseconds that the server's times go by.
    time_gran: AtomicU32,
    /// Bytes written to the page cache since its limits were looked at.
    unbalanced: AtomicUsize,
    /// `bdi->ra_pages`: how far a file is read ahead.
    readahead_pages: AtomicU32,
    max_background: AtomicU32,
    congestion_threshold: AtomicU32,
    request_timeout_secs: AtomicU16,
    no_open: AtomicBool,
    /// The operations, a bit for each opcode, that the server does not have. See
    /// [`Self::request_if_there`].
    missing: AtomicU64,
    no_opendir: AtomicBool,
    no_flush: AtomicBool,
    no_fsync: AtomicBool,
    no_fsyncdir: AtomicBool,
    no_syncfs: AtomicBool,
    no_access: AtomicBool,
    no_create: AtomicBool,
    no_tmpfile: AtomicBool,
    next_backing_id: AtomicU32,
    backing_files: IrqSafeSpinLock<TcbMap<i32, TcbArc<FuseBacking>>>,
    /// `fuse_conn::max_stack_depth`: every backing file is on a filesystem
    /// stacked less deep than this, and this connection's files count as
    /// stacked this deep. 0 without passthrough. The first FUSE_INIT decides
    /// it for good, because the backings already registered rely on it.
    max_stack_depth: AtomicU32,
    /// Counts the changes to attributes that are known here, and the times that
    /// the server declared some out of date (`fuse_conn::attr_version`).
    attr_version: AtomicU64,
    /// Last removal or rename. A name outside the cache may have been a
    /// link to any of the open inodes.
    names_version: AtomicU64,
    /// The nodes that something here refers to.
    inodes: IrqSafeSpinLock<TcbMap<u64, TcbWeak<FuseInode>>>,
    /// The names that the server said for how long they hold.
    entries: TcbArc<IrqSafeSpinLock<entry::EntryCache>>,
    /// `st_dev` of the filesystem.
    dev: crate::inode_id::LazyAnonDev,
    /// The pages of all of them, once there are any, and where they are written
    /// back to (`sb->s_bdi`).
    page_cache: OnceLock<(TcbArc<PageCache>, TcbArc<BackingDevInfo>)>,
    /// Bytes of the FUSE_NOTIFY_REPLY messages in `pending`. Changes under its
    /// lock.
    notify_replies: AtomicUsize,
    /// How many those are. Changes with them.
    notify_replies_queued: AtomicUsize,
    notify_epoch: AtomicU64,
}

impl core::fmt::Debug for FuseConnection {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("FuseConnection")
            .field("pending", &self.pending.lock().len())
            .field("in_flight", &self.replies.lock().len())
            .field("connected", &self.connected.load(Ordering::Relaxed))
            .finish()
    }
}

impl Default for FuseConnection {
    fn default() -> Self {
        Self::new()
    }
}

impl FuseConnection {
    pub fn new() -> Self {
        let entries = TcbArc::new(IrqSafeSpinLock::new(entry::EntryCache::default()));
        entry::register(&entries);
        FuseConnection {
            connection_id: NEXT_CONNECTION_ID.fetch_add(1, Ordering::Relaxed),
            access: OnceLock::new(),
            sysfs_registered: AtomicBool::new(false),
            pending: IrqSafeSpinLock::new(TcbQueue::new()),
            interrupts: IrqSafeSpinLock::new(TcbQueue::new()),
            no_interrupt: AtomicBool::new(false),
            request_wait: narf_lib::readiness::WaitQueue::new(),
            background_deferred: IrqSafeSpinLock::new(TcbQueue::new()),
            background_active: IrqSafeSpinLock::new(TcbMap::new()),
            replies: IrqSafeSpinLock::new(TcbMap::new()),
            delivered: IrqSafeSpinLock::new(TcbMap::new()),
            poll_requests: IrqSafeSpinLock::new(TcbMap::new()),
            poll_handles: IrqSafeSpinLock::new(TcbMap::new()),
            next_unique: AtomicU64::new(FUSE_REQ_ID_STEP),
            connected: core::sync::atomic::AtomicBool::new(true),
            destroyed: AtomicBool::new(false),
            aborted: AtomicBool::new(false),
            daemon_endpoints: AtomicUsize::new(1),
            installed: AtomicBool::new(false),
            mounts: AtomicUsize::new(0),
            last_writes: IrqSafeSpinLock::new(LastWrites::default()),
            initialized: core::sync::atomic::AtomicBool::new(false),
            init_pending: AtomicBool::new(false),
            init_failed: AtomicBool::new(false),
            init_wait: narf_lib::readiness::WaitQueue::new(),
            background_wait: narf_lib::readiness::WaitQueue::new(),
            written_wait: narf_lib::readiness::WaitQueue::new(),
            negotiated_minor: AtomicU32::new(0),
            negotiated_flags: AtomicU64::new(0),
            max_write: AtomicU32::new(4096),
            max_pages: AtomicU16::new(32),
            time_gran: AtomicU32::new(1),
            unbalanced: AtomicUsize::new(0),
            readahead_pages: AtomicU32::new(cache::READAHEAD_PAGES),
            max_background: AtomicU32::new(FUSE_DEFAULT_MAX_BACKGROUND),
            congestion_threshold: AtomicU32::new(FUSE_DEFAULT_CONGESTION_THRESHOLD),
            request_timeout_secs: AtomicU16::new(0),
            no_open: AtomicBool::new(false),
            missing: AtomicU64::new(0),
            no_opendir: AtomicBool::new(false),
            no_flush: AtomicBool::new(false),
            no_fsync: AtomicBool::new(false),
            no_fsyncdir: AtomicBool::new(false),
            no_syncfs: AtomicBool::new(false),
            no_access: AtomicBool::new(false),
            no_create: AtomicBool::new(false),
            no_tmpfile: AtomicBool::new(false),
            next_backing_id: AtomicU32::new(1),
            backing_files: IrqSafeSpinLock::new(TcbMap::new()),
            max_stack_depth: AtomicU32::new(STACK_DEPTH_UNDECIDED),
            attr_version: AtomicU64::new(1),
            names_version: AtomicU64::new(0),
            inodes: IrqSafeSpinLock::new(TcbMap::new()),
            entries,
            dev: crate::inode_id::LazyAnonDev::new(),
            page_cache: OnceLock::new(),
            notify_replies: AtomicUsize::new(0),
            notify_replies_queued: AtomicUsize::new(0),
            notify_epoch: AtomicU64::new(0),
        }
    }

    fn alloc_unique(&self) -> u64 {
        self.next_unique
            .fetch_add(FUSE_REQ_ID_STEP, Ordering::Relaxed)
    }

    /// `time_to_jiffies`: until when something holds that a server gives a time
    /// for, on the monotonic clock. 0 is not at all.
    fn valid_until(secs: u64, nanos: u32) -> u64 {
        const SECOND: u64 = 1_000_000_000;
        if secs == 0 && nanos == 0 {
            return 0;
        }
        let time = (secs.saturating_mul(SECOND)).saturating_add(u64::from(nanos).min(SECOND - 1));
        narf_time::monotonic_ns().saturating_add(time)
    }

    /// Whether something with this [`Self::valid_until`] holds now.
    fn holds(valid: u64) -> bool {
        valid != 0 && narf_time::monotonic_ns() <= valid
    }

    /// `fuse_iget`: the inode of a node that the server names, with its
    /// attributes. `version` as for [`FuseInode::set_attr`].
    fn iget(self: &TcbArc<Self>, entry: &FuseEntryOut, version: u64) -> TcbArc<FuseInode> {
        let format = entry.attr.mode & S_IFMT;
        let same = |inode: &TcbArc<FuseInode>| {
            inode.generation == entry.generation && inode.format == format && !inode.is_bad()
        };
        // An inode goes without the lock, which it takes.
        let mut stale = None;
        let inode = {
            let mut inodes = self.inodes.lock();
            match inodes.get(&entry.nodeid).and_then(TcbWeak::upgrade) {
                Some(found) if same(&found) => found,
                other => {
                    stale = other;
                    let fresh = TcbArc::new_cyclic(|weak| FuseInode {
                        conn: TcbArc::clone(self),
                        nodeid: entry.nodeid,
                        generation: entry.generation,
                        format,
                        // `fuse_init_inode`: from here on it may be its own size.
                        known: IrqSafeSpinLock::new(KnownAttr {
                            attr: checked_times(entry.attr),
                            ..Default::default()
                        }),
                        bad: AtomicBool::new(false),
                        unlinkable: AtomicBool::new(false),
                        io: IrqSafeSpinLock::new(IoUse::default()),
                        changes: narf_lib::mutex::Mutex::new(()),
                        io_wait: narf_lib::readiness::WaitQueue::new(),
                        pages: OnceLock::new(),
                        weak: weak.clone(),
                        writers: IrqSafeSpinLock::new(TcbVec::new()),
                        page_writes: IrqSafeSpinLock::new(PageWrites::default()),
                        page_wait: narf_lib::readiness::WaitQueue::new(),
                        dir: DirState::default(),
                    });
                    inodes.insert(entry.nodeid, TcbArc::downgrade(&fresh));
                    fresh
                }
            }
        };
        if let Some(stale) = stale {
            // The server gave the node's id to another one (`fuse_stale_inode`).
            stale.bad.store(true, Ordering::Release);
        }
        inode.known.lock().lookups += 1;
        let valid = Self::valid_until(entry.attr_valid, entry.attr_valid_nsec);
        inode.set_attr(&entry.attr, valid, version, false);
        inode
    }

    fn page_cache(&self) -> &(TcbArc<PageCache>, TcbArc<BackingDevInfo>) {
        self.page_cache.get_or_init(|| {
            let cache = TcbArc::new(PageCache::new());
            let bdi = BackingDevInfo::register(&alloc::format!("fuse-{}", self.connection_id));
            cache.attach_bdi(&bdi);
            register_for_reclaim(&cache);
            (cache, bdi)
        })
    }

    /// [`Self::iget`] for an answer that must name a node, and one of `format`
    /// if there is one asked for (`fuse_lookup_name`, `create_new_entry`).
    fn accept(
        self: &TcbArc<Self>,
        entry: &FuseEntryOut,
        format: Option<u32>,
        version: u64,
    ) -> Result<TcbArc<FuseInode>, FsError> {
        let other = format.is_some_and(|format| entry.attr.mode & S_IFMT != format);
        let invalid_node = entry.nodeid == 0 || entry.nodeid == FUSE_ROOT_ID;
        if invalid_node || other || invalid_attr(&entry.attr) {
            return Err(EIO);
        }
        Ok(self.iget(entry, version))
    }

    /// `fuse_ilookup`: `ENOENT` for a node that nothing here refers to.
    fn ilookup(&self, nodeid: u64) -> Result<TcbArc<FuseInode>, FsError> {
        let inode = self.inodes.lock().get(&nodeid).and_then(TcbWeak::upgrade);
        inode.ok_or(FsError::NotFound)
    }

    /// `fuse_get_attr_version`, to be asked before the request that brings the
    /// attributes.
    fn attr_version(&self) -> u64 {
        // Order two requests in flight as well as the changes between them.
        self.next_attr_version()
    }

    fn names_changed(&self) {
        self.names_version
            .fetch_max(self.next_attr_version(), Ordering::AcqRel);
    }

    fn next_attr_version(&self) -> u64 {
        self.attr_version.fetch_add(1, Ordering::AcqRel) + 1
    }

    /// `fuse_conn::name_max`.
    fn name_max(&self) -> u32 {
        let paged = self.negotiated_flags() & FuseInitFlag::MaxPages as u64 != 0;
        if paged && self.max_pages() > 1 {
            NAME_MAX
        } else {
            NAME_LOW_MAX
        }
    }

    /// `fuse_allow_current_process`: whether the calling task may use the
    /// filesystem ([`FuseAccess`]).
    pub fn admits_caller(&self) -> bool {
        self.access.get().is_none_or(FuseAccess::admits_caller)
    }

    /// Whether the server alone decides what an admitted caller may do
    /// (`fuse_permission` without `default_permissions`). For a filesystem
    /// without a [`FuseAccess`] the VFS goes by the mode.
    fn server_decides(&self) -> bool {
        // FUSE_POSIX_ACL forces default_permissions in Linux.
        !self.has(FuseInitFlag::PosixAcl)
            && (self.access.get()).is_some_and(|access| !access.options.default_permissions)
    }

    pub fn export_support(&self) -> bool {
        self.negotiated_flags() & FUSE_NO_EXPORT_SUPPORT == 0
            && self.has(FuseInitFlag::ExportSupport)
    }

    pub fn no_export_support(&self) -> bool {
        self.negotiated_flags() & FUSE_NO_EXPORT_SUPPORT != 0
    }

    pub fn allow_idmap(&self) -> bool {
        self.negotiated_flags() & FUSE_ALLOW_IDMAP != 0
    }

    /// True until the daemon closes its `/dev/fuse` fd.
    pub fn is_connected(&self) -> bool {
        self.connected.load(Ordering::Acquire)
    }

    pub fn negotiated_minor(&self) -> u32 {
        self.negotiated_minor.load(Ordering::Acquire)
    }

    pub fn negotiated_flags(&self) -> u64 {
        self.negotiated_flags.load(Ordering::Acquire)
    }

    pub fn max_write(&self) -> u32 {
        self.max_write.load(Ordering::Acquire)
    }

    pub fn max_pages(&self) -> u16 {
        self.max_pages.load(Ordering::Acquire)
    }

    pub fn max_background(&self) -> u32 {
        self.max_background.load(Ordering::Acquire)
    }

    pub fn congestion_threshold(&self) -> u32 {
        self.congestion_threshold.load(Ordering::Acquire)
    }

    pub fn request_timeout_secs(&self) -> u16 {
        self.request_timeout_secs.load(Ordering::Acquire)
    }

    #[doc(hidden)]
    pub fn __test_set_request_timeout_secs(&self, seconds: u16) {
        self.request_timeout_secs.store(seconds, Ordering::Release);
    }

    /// Go on as after a FUSE_INIT that negotiated nothing.
    #[doc(hidden)]
    pub fn __test_end_init(&self) {
        self.init_ended(true);
    }

    #[doc(hidden)]
    pub fn __test_set_background_limits(&self, max_background: u32, congestion_threshold: u32) {
        self.congestion_threshold
            .store(congestion_threshold, Ordering::Release);
        self.set_max_background(max_background);
    }

    pub fn connection_id(&self) -> u64 {
        self.connection_id
    }

    /// `fuse_chan::num_waiting`: the requests that are not over, from when they
    /// are made until their caller has the answer. A request does not go from one
    /// of the three to another, so each is counted once whatever the daemon does
    /// meanwhile.
    pub fn waiting_requests(&self) -> usize {
        let awaited = self.replies.lock().len();
        let notified = self.notify_replies_queued.load(Ordering::Relaxed);
        awaited + notified + self.background_requests()
    }

    /// The background requests, with the daemon and behind those.
    pub fn background_requests(&self) -> usize {
        // Both locks, as `promote_background` moves them on, and in its order.
        let active = self.background_active.lock();
        let deferred = self.background_deferred.lock();
        active.len() + deferred.len()
    }

    pub fn is_congested(&self) -> bool {
        let threshold = self.congestion_threshold();
        threshold != 0 && self.background_requests() >= threshold as usize
    }

    fn ensure_sysfs(self: &TcbArc<Self>) {
        if self.sysfs_registered.swap(true, Ordering::AcqRel) {
            return;
        }
        let root = crate::sysfs::get_root();
        let fs = crate::sysfs::get_or_create_child(&root, "fs");
        let fuse = crate::sysfs::get_or_create_child(&fs, "fuse");
        let connections = crate::sysfs::get_or_create_child(&fuse, "connections");
        let node =
            crate::sysfs::Kobject::new_child(connections, alloc::format!("{}", self.connection_id));

        let waiting = TcbArc::downgrade(self);
        crate::sysfs::kobject_add_attr(&node, "waiting", move || {
            waiting
                .upgrade()
                .map(|conn| alloc::format!("{}\n", conn.waiting_requests()))
                .unwrap_or_else(|| "0\n".into())
        });
        let abort = TcbArc::downgrade(self);
        crate::sysfs::kobject_add_writable_attr(&node, "abort", String::new, move |_data| {
            let conn = abort.upgrade().ok_or(FsError::NotFound)?;
            // `fuse_conn_abort_write`.
            if conn.has(FuseInitFlag::AbortError) {
                conn.aborted.store(true, Ordering::Release);
            }
            conn.disconnect();
            Ok(())
        });
        let max_background_show = TcbArc::downgrade(self);
        let max_background_store = TcbArc::downgrade(self);
        crate::sysfs::kobject_add_writable_attr(
            &node,
            "max_background",
            move || {
                max_background_show
                    .upgrade()
                    .map(|conn| alloc::format!("{}\n", conn.max_background()))
                    .unwrap_or_else(|| "0\n".into())
            },
            move |data| {
                let value = parse_connection_limit(data)?;
                let conn = max_background_store.upgrade().ok_or(FsError::NotFound)?;
                conn.set_max_background(value);
                Ok(())
            },
        );
        let congestion_show = TcbArc::downgrade(self);
        let congestion_store = TcbArc::downgrade(self);
        crate::sysfs::kobject_add_writable_attr(
            &node,
            "congestion_threshold",
            move || {
                congestion_show
                    .upgrade()
                    .map(|conn| alloc::format!("{}\n", conn.congestion_threshold()))
                    .unwrap_or_else(|| "0\n".into())
            },
            move |data| {
                let value = parse_connection_limit(data)?;
                let conn = congestion_store.upgrade().ok_or(FsError::NotFound)?;
                conn.congestion_threshold.store(value, Ordering::Release);
                Ok(())
            },
        );
    }

    fn is_fresh_endpoint(&self) -> bool {
        self.daemon_endpoints.load(Ordering::Acquire) == 1
            && !self.initialized.load(Ordering::Acquire)
            && self.pending.lock().is_empty()
            && self.replies.lock().is_empty()
    }

    fn add_daemon_endpoint(&self) {
        self.daemon_endpoints.fetch_add(1, Ordering::AcqRel);
    }

    /// A superblock now serves this connection (`fuse_mount_add`).
    fn add_mount(&self) {
        self.mounts.fetch_add(1, Ordering::AcqRel);
        self.installed.store(true, Ordering::Release);
    }

    /// A superblock this connection served went away
    /// (`fuse_mount_remove`); `true` for the last one.
    fn remove_mount(&self) -> bool {
        self.mounts.fetch_sub(1, Ordering::AcqRel) == 1
    }

    fn remove_daemon_endpoint(&self) {
        if self.daemon_endpoints.fetch_sub(1, Ordering::AcqRel) == 1 {
            self.disconnect();
        }
    }

    /// `fc->passthrough`: FUSE_INIT negotiated passthrough.
    pub fn passthrough(&self) -> bool {
        self.negotiated_flags() & FUSE_PASSTHROUGH != 0
    }

    /// `sb->s_stack_depth` of the superblocks this connection serves. Not
    /// known before FUSE_INIT, so until then it is the deepest there can be.
    fn stack_depth(&self) -> u32 {
        match self.max_stack_depth.load(Ordering::Acquire) {
            STACK_DEPTH_UNDECIDED => FILESYSTEM_MAX_STACK_DEPTH,
            depth => depth,
        }
    }

    /// `process_init_reply`: passthrough needs the server to say how deep a
    /// stack it allows, within what the kernel allows. Returns whether this
    /// connection has passthrough.
    fn decide_stack_depth(&self, flags: u64, max_stack_depth: u32) -> bool {
        let asked = flags & FUSE_PASSTHROUGH != 0;
        let depth = if asked && max_stack_depth <= FILESYSTEM_MAX_STACK_DEPTH {
            max_stack_depth
        } else {
            0
        };
        let decided = match self.max_stack_depth.compare_exchange(
            STACK_DEPTH_UNDECIDED,
            depth,
            Ordering::AcqRel,
            Ordering::Acquire,
        ) {
            Ok(_) => depth,
            Err(earlier) => earlier,
        };
        asked && decided != 0
    }

    /// Negotiate passthrough without a server.
    #[doc(hidden)]
    pub fn __test_negotiate_passthrough(&self, max_stack_depth: u32) {
        if self.decide_stack_depth(FUSE_PASSTHROUGH, max_stack_depth) {
            self.negotiated_flags
                .fetch_or(FUSE_PASSTHROUGH, Ordering::AcqRel);
        }
    }

    /// `fuse_backing_open` after its descriptor and capability checks: let
    /// OPEN replies name `opened`, for no more access than `readable` and the
    /// mode it was opened with allow.
    ///
    /// Only a regular file has reads and writes to pass through. A file on a
    /// filesystem stacked as deep as this one is refused
    /// ([`FsError::SymlinkLoop`], -ELOOP): its reads could lead back here.
    pub fn register_backing(&self, opened: OpenedFile, readable: bool) -> Result<i32, FsError> {
        let OpenedFile {
            file,
            writable,
            description,
        } = opened;
        if !self.passthrough() {
            return Err(FsError::Unsupported);
        }
        if file.stat().mode.file_type != FileType::File {
            return Err(FsError::InvalidData);
        }
        if file.fs_stack_depth() >= self.stack_depth() {
            return Err(FsError::SymlinkLoop);
        }
        let id = self.next_backing_id.fetch_add(1, Ordering::AcqRel);
        if id == 0 || id > i32::MAX as u32 {
            return Err(FsError::NoSpace);
        }
        let backing = FuseBacking {
            file,
            readable,
            writable,
            _description: description,
        };
        let backing = TcbArc::new(backing);
        self.backing_files.lock().insert(id as i32, backing);
        Ok(id as i32)
    }

    pub fn unregister_backing(&self, id: i32) -> Result<(), FsError> {
        if id <= 0 {
            return Err(FsError::InvalidData);
        }
        // Dropped off the lock: it may be the file's last reference.
        let removed = self.backing_files.lock().remove(&id);
        removed.map(|_| ()).ok_or(FsError::NotFound)
    }

    fn backing(&self, id: i32) -> Option<TcbArc<FuseBacking>> {
        self.backing_files.lock().get(&id).cloned()
    }

    pub(crate) fn backing_for_open(
        &self,
        reply: &FuseOpenOut,
    ) -> Result<Option<TcbArc<FuseBacking>>, FsError> {
        if reply.open_flags & FOPEN_PASSTHROUGH == 0 {
            return Ok(None);
        }
        if self.negotiated_flags() & FUSE_PASSTHROUGH == 0 {
            return Err(FsError::InvalidData);
        }
        self.backing(reply.padding as i32)
            .map(Some)
            .ok_or(FsError::InvalidData)
    }

    /// Mark the connection dead (daemon closed `/dev/fuse`). Any in-flight
    /// requests are failed so parked callers unwind.
    pub fn disconnect(&self) {
        self.connected.store(false, Ordering::Release);
        // Fail every outstanding request with -ENOTCONN so awaiters wake.
        let wakers = {
            let mut g = self.replies.lock();
            let mut wakers = TcbChunks::new();
            for slot in g.values_mut() {
                if slot.reply.is_none() {
                    slot.reply = Some(FuseReply {
                        error: -(ENOTCONN as i32),
                        body: Vec::new(),
                    });
                }
                if let Some(waker) = slot.waker.take() {
                    wakers.push(waker);
                }
            }
            wakers
        };
        for waker in wakers {
            waker.wake();
        }
        {
            let mut pending = self.pending.lock();
            pending.clear();
            self.notify_replies.store(0, Ordering::Relaxed);
            self.notify_replies_queued.store(0, Ordering::Relaxed);
        }
        self.interrupts.lock().clear();
        self.delivered.lock().clear();
        self.abort_background();
        self.init_wait.wake(POLL_IN);
        self.background_wait.wake(POLL_IN);
        self.written_wait.wake(POLL_IN);
        // `fuse_abort_conn` → `wake_up_all(&fiq->waitq)`: a poller learns of
        // the disconnect from its recomputed readiness.
        self.request_wait
            .wake(POLL_IN | POLL_OUT | crate::POLL_ERR | crate::POLL_HUP);
    }

    fn send_destroy(&self) {
        if !self.initialized.load(Ordering::Acquire)
            || !self.is_connected()
            || self.destroyed.swap(true, Ordering::AcqRel)
        {
            return;
        }
        // DESTROY is forced during teardown in Linux. There is no caller left to
        // await it here, so it has no reply slot.
        self.submit_noreply(FuseOpcode::Destroy, 0, &[]);
        let files = core::mem::take(&mut *self.backing_files.lock());
        // Outside the lock: one may be the last to keep its filesystem mounted.
        drop(files);
    }

    /// Encode `fuse_in_header` + `body` for `opcode`/`nodeid`, enqueue it,
    /// and register an empty reply slot. Returns the request's `unique`.
    fn submit(&self, opcode: FuseOpcode, nodeid: u64, body: &[u8]) -> u64 {
        self.submit_as(request_context(), opcode, nodeid, body)
    }

    /// [`Self::submit`] for a caller that `context` describes.
    fn submit_as(
        &self,
        context: FuseRequestContext,
        opcode: FuseOpcode,
        nodeid: u64,
        body: &[u8],
    ) -> u64 {
        let unique = self.alloc_unique();
        let msg = encode(context, opcode, unique, nodeid, &[body]);
        self.enqueue(unique, answer_sizes(opcode, body), msg);
        unique
    }

    fn enqueue(&self, unique: u64, sizes: (usize, usize), message: Vec<u8>) {
        let slot = FuseReplySlot {
            sizes,
            ..Default::default()
        };
        self.replies.lock().insert(unique, slot);
        self.queue_request(message.into());
    }

    /// Enqueue an operation whose reply will not be awaited.
    pub(crate) fn submit_noreply(&self, opcode: FuseOpcode, nodeid: u64, body: &[u8]) {
        let unique = self.alloc_unique();
        self.queue_request(encode(request_context(), opcode, unique, nodeid, &[body]).into());
    }

    /// Enqueue a reply-bearing operation whose caller cannot await it (for
    /// example RELEASE from `Drop`). Delivery is bounded by max_background;
    /// completion promotes the oldest deferred operation.
    pub(crate) fn submit_background_noreply(&self, opcode: FuseOpcode, nodeid: u64, body: &[u8]) {
        self.submit_background(request_context(), opcode, nodeid, &[body], None);
    }

    fn set_max_background(&self, value: u32) {
        self.max_background.store(value, Ordering::Release);
        self.promote_background();
        self.background_wait.wake(POLL_IN);
    }

    fn promote_background(&self) {
        let limit = self.max_background() as usize;
        let mut active = self.background_active.lock();
        let mut deferred = self.background_deferred.lock();
        let mut pending = self.pending.lock();
        let mut promoted = false;
        while active.len() < limit {
            let Some((request, background)) = deferred.pop_front() else {
                break;
            };
            active.insert(wire_unique(&request), background);
            pending.push_back(request);
            promoted = true;
        }
        drop(pending);
        drop(deferred);
        drop(active);
        if promoted {
            self.request_wait.wake(POLL_IN);
        }
    }

    /// `fuse_dev_queue_req`: append one request for the daemon, then wake
    /// the daemon's `/dev/fuse` waiters (`wake_up(&fiq->waitq)`). A request
    /// carries as much as a program writes, so it comes in the form that the
    /// queue keeps: nothing is copied under the lock.
    fn queue_request(&self, request: TcbVec<u8>) {
        self.pending.lock().push_back(request);
        self.request_wait.wake(POLL_IN);
    }

    fn complete_background(&self, unique: u64) -> Option<Background> {
        let removed = self.background_active.lock().remove(&unique);
        if removed.is_some() {
            self.promote_background();
            self.background_wait.wake(POLL_IN);
        }
        removed
    }

    /// The caller is gone without an answer.
    fn cancel_request(&self, unique: u64) {
        let slot = self.replies.lock().remove(&unique);
        let told = slot.is_some_and(|slot| slot.interrupted);
        if self.remove_pending(unique) {
            return;
        }
        let message = self.delivered.lock().remove(&unique);
        if let Some(message) = message.filter(|_| self.is_connected() && !told) {
            self.queue_interrupt(wire_unique(&message));
        }
    }

    /// `fuse_remove_pending_req`: take a request back that the daemon has not
    /// read. Returns whether that worked.
    fn remove_pending(&self, unique: u64) -> bool {
        let mut pending = self.pending.lock();
        // The server chose the number of a FUSE_NOTIFY_REPLY.
        let this = |request: &TcbVec<u8>| {
            pod_from_bytes::<FuseInHeader>(request).is_some_and(|header| {
                request_of(header.unique) == unique
                    && header.opcode != FuseOpcode::NotifyReply as u32
            })
        };
        match pending.iter().position(this) {
            Some(_at) => {
                pending.retain(|request| !this(request));
                true
            }
            None => false,
        }
    }

    /// `queue_interrupt`: tell the daemon that the caller of a request, which it
    /// knows by the number `unique`, got a signal.
    fn queue_interrupt(&self, unique: u64) {
        if self.no_interrupt.load(Ordering::Acquire) {
            return;
        }
        {
            let mut interrupts = self.interrupts.lock();
            if interrupts.iter().any(|&other| other == unique) {
                return;
            }
            interrupts.push_back(unique);
        }
        self.request_wait.wake(POLL_IN);
    }

    /// The caller of request `unique` got a signal. The daemon is told now, or
    /// when it reads the request.
    fn interrupt(&self, unique: u64) {
        match self.replies.lock().get_mut(&unique) {
            Some(slot) => slot.interrupted = true,
            None => return,
        }
        self.interrupt_delivered(unique);
    }

    fn interrupt_delivered(&self, unique: u64) {
        let known_by = |message: &TcbVec<u8>| wire_unique(message);
        let Some(wire) = self.delivered.lock().get(&unique).map(known_by) else {
            return;
        };
        self.queue_interrupt(wire);
        // Answered meanwhile (`FR_FINISHED`): `complete_reply` clears
        // `delivered`, then `interrupts`, so one of the two sees the other.
        if !self.delivered.lock().contains_key(&unique) {
            self.interrupts.lock().retain(|&other| other != wire);
        }
    }

    /// The daemon has this message.
    fn note_delivered(&self, message: Vec<u8>) {
        let Some(header) = pod_from_bytes::<FuseInHeader>(&message) else {
            return;
        };
        let opcode = header.opcode;
        if [
            FuseOpcode::Forget,
            FuseOpcode::BatchForget,
            FuseOpcode::Interrupt,
            FuseOpcode::NotifyReply,
        ]
        .iter()
        .any(|&unanswered| unanswered as u32 == opcode)
        {
            return;
        }
        let request = request_of(header.unique);
        let message = message.into();
        self.delivered.lock().insert(request, message);
        let interrupted = |slot: &FuseReplySlot| slot.interrupted;
        let told = self.replies.lock().get(&request).map(interrupted);
        if told == Some(true) {
            self.queue_interrupt(header.unique);
        }
    }

    /// `fuse_read_interrupt`.
    fn take_interrupt(&self) -> Option<Vec<u8>> {
        let unique = self.interrupts.lock().pop_front()?;
        let mut request = pod_as_bytes(&FuseInHeader {
            len: (core::mem::size_of::<FuseInHeader>() + core::mem::size_of::<FuseInterruptIn>())
                as u32,
            opcode: FuseOpcode::Interrupt as u32,
            unique: unique | FUSE_INT_REQ_BIT,
            ..FuseInHeader::default()
        });
        request.extend_from_slice(&pod_as_bytes(&FuseInterruptIn { unique }));
        Some(request)
    }

    /// Daemon side: dequeue the next request bytes, if any. Non-blocking.
    pub fn dequeue_request(&self) -> Option<Vec<u8>> {
        let request = self.take_pending_request(usize::MAX).ok()??;
        self.note_delivered(request.clone());
        Some(request)
    }

    /// The next message of at most `max_len` bytes, which are no fewer than
    /// [`FUSE_MIN_READ_BUFFER`]. A request that is longer ends without the
    /// daemon, as in `fuse_dev_do_read`, or it would keep those behind it.
    fn take_pending_request(&self, max_len: usize) -> Result<Option<Vec<u8>>, FsError> {
        const EIO: i32 = 5;
        const E2BIG: i32 = 7;
        if let Some(request) = self.take_interrupt() {
            return Ok(Some(request));
        }
        let mut pending = self.pending.lock();
        let header = loop {
            let Some(front) = pending.front() else {
                return Ok(None);
            };
            let header: FuseInHeader = pod_from_bytes(front).ok_or(FsError::InvalidData)?;
            if header.opcode == FuseOpcode::Forget as u32 {
                break header;
            }
            let fits = front.len() <= max_len;
            if header.opcode == FuseOpcode::NotifyReply as u32 {
                self.notify_replies
                    .fetch_sub(front.len(), Ordering::Relaxed);
                self.notify_replies_queued.fetch_sub(1, Ordering::Relaxed);
            }
            let request = pending.pop_front();
            drop(pending);
            if fits {
                return Ok(request.map(Vec::from));
            }
            let value_too_long = header.opcode == FuseOpcode::Setxattr as u32;
            self.end_unread(&header, if value_too_long { E2BIG } else { EIO });
            pending = self.pending.lock();
        };

        let fixed =
            core::mem::size_of::<FuseInHeader>() + core::mem::size_of::<FuseBatchForgetIn>();
        let max_entries =
            ((max_len - fixed) / core::mem::size_of::<FuseForgetOne>()).min(MAX_FORGETS);
        let mut entries = Vec::new();
        let mut taken = Vec::new();
        for index in 0..pending.len() {
            if entries.len() >= max_entries {
                break;
            }
            let request = pending.get(index).expect("index in queue");
            let Some(candidate) = pod_from_bytes::<FuseInHeader>(request) else {
                continue;
            };
            if candidate.opcode != FuseOpcode::Forget as u32 {
                continue;
            }
            let body_offset = core::mem::size_of::<FuseInHeader>();
            let forget: FuseForgetIn =
                pod_from_bytes(&request[body_offset..]).ok_or(FsError::InvalidData)?;
            entries.push(FuseForgetOne {
                nodeid: candidate.nodeid,
                nlookup: forget.nlookup,
            });
            taken.push(index);
        }
        if !taken.is_empty() {
            let mut index = 0;
            pending.retain(|_| {
                let keep = !taken.contains(&index);
                index += 1;
                keep
            });
        }
        if entries.is_empty() {
            return Err(FsError::InvalidData);
        }
        let batch = FuseBatchForgetIn {
            count: entries.len() as u32,
            dummy: 0,
        };
        let total = fixed + entries.len() * core::mem::size_of::<FuseForgetOne>();
        let mut request = pod_as_bytes(&FuseInHeader {
            len: total as u32,
            opcode: FuseOpcode::BatchForget as u32,
            unique: header.unique,
            nodeid: 0,
            uid: header.uid,
            gid: header.gid,
            pid: header.pid,
            ..Default::default()
        });
        request.extend_from_slice(&pod_as_bytes(&batch));
        for entry in entries {
            request.extend_from_slice(&pod_as_bytes(&entry));
        }
        Ok(Some(request))
    }

    /// `fuse_request_end` for a request that the daemon does not get.
    fn end_unread(&self, header: &FuseInHeader, errno: i32) {
        // Nobody waits for a FUSE_NOTIFY_REPLY, and the server chose its number.
        if header.opcode != FuseOpcode::NotifyReply as u32 {
            self.answered(request_of(header.unique), -errno, Vec::new());
        }
    }

    /// `fuse_dev_do_read`: `copy` gets one complete message. A buffer that has
    /// no room for a write of the negotiated size is `EINVAL`, and the queue
    /// stays as it is; `ENODEV` once the connection is gone. A request that
    /// `copy` could not pass on is `EIO` to its caller.
    fn read_message(&self, max: usize, copy: &mut MessageCopy<'_>) -> Result<usize, FsError> {
        const EIO: i32 = 5;
        let fixed = core::mem::size_of::<FuseInHeader>() + core::mem::size_of::<FuseWriteIn>();
        if max < FUSE_MIN_READ_BUFFER.max(fixed + self.max_write() as usize) {
            return Err(FsError::InvalidData);
        }
        if !self.is_connected() {
            return Err(match self.aborted.load(Ordering::Acquire) {
                true => FsError::ConnectionAborted,
                false => FsError::NoDevice,
            });
        }
        let message = self.take_pending_request(max)?.ok_or(FsError::WouldBlock)?;
        let header: FuseInHeader = pod_from_bytes(&message).ok_or(FsError::InvalidData)?;
        if let Err(error) = copy(0, &message) {
            self.end_unread(&header, EIO);
            return Err(error);
        }
        let len = message.len();
        self.note_delivered(message);
        Ok(len)
    }

    /// True when a request is queued for the daemon to read.
    pub fn has_request(&self) -> bool {
        !self.pending.lock().is_empty() || !self.interrupts.lock().is_empty()
    }

    /// `fuse_simple_notify_reply`: ENODEV on a dead connection. A server that
    /// does not read its answers gets ENOMEM for more than [`NOTIFY_DATA_MAX`]
    /// of them, as an allocation for one may fail.
    fn enqueue_notify_reply(
        &self,
        unique: u64,
        nodeid: u64,
        offset: u64,
        data: &[u8],
    ) -> Result<(), FsError> {
        let context = request_context();
        let input = FuseNotifyRetrieveIn {
            offset,
            size: data.len() as u32,
            ..Default::default()
        };
        let len = core::mem::size_of::<FuseInHeader>()
            + core::mem::size_of::<FuseNotifyRetrieveIn>()
            + data.len();
        let header = FuseInHeader {
            len: len as u32,
            opcode: FuseOpcode::NotifyReply as u32,
            unique,
            nodeid,
            uid: context.uid,
            gid: context.gid,
            pid: context.pid,
            ..Default::default()
        };
        let mut request = pod_as_bytes(&header);
        request
            .try_reserve_exact(len - request.len())
            .map_err(|_| FsError::OutOfMemory)?;
        request.extend_from_slice(&pod_as_bytes(&input));
        request.extend_from_slice(data);
        let request = TcbVec::from(request);
        {
            let mut pending = self.pending.lock();
            if !self.is_connected() {
                return Err(FsError::NoDevice);
            }
            let queued = self.notify_replies.load(Ordering::Relaxed);
            if queued != 0 && queued + request.len() > NOTIFY_DATA_MAX {
                return Err(FsError::OutOfMemory);
            }
            self.notify_replies
                .store(queued + request.len(), Ordering::Relaxed);
            self.notify_replies_queued.fetch_add(1, Ordering::Relaxed);
            pending.push_back(request);
        }
        self.request_wait.wake(POLL_IN);
        Ok(())
    }

    /// Daemon side: complete the request identified by the reply's
    /// `fuse_out_header.unique`. `reply` is the full daemon write
    /// (`fuse_out_header` + body). Returns its length.
    pub fn complete_reply(&self, reply: &[u8]) -> Result<usize, FsError> {
        self.write_message(reply.len(), &mut |at, part| {
            part.copy_from_slice(&reply[at..at + part.len()]);
            Ok(())
        })
    }

    /// `fuse_dev_do_write`: take a message of `len` bytes. EINVAL for a
    /// malformed one, ENOENT for an answer to a request that the daemon does not
    /// have. It has answered it, or the connection is gone. The header decides,
    /// and is fetched once; what follows it is fetched when it is known to be
    /// asked for.
    fn write_message(&self, len: usize, fetch: &mut MessageFetch<'_>) -> Result<usize, FsError> {
        /// `-ERESTARTSYS`, which no server may answer.
        const FIRST_KERNEL_ERROR: i32 = 512;
        const EIO: i32 = 5;
        const FIXED: usize = core::mem::size_of::<FuseOutHeader>();
        let body_len = len.checked_sub(FIXED).ok_or(FsError::InvalidData)?;
        let mut header = [0u8; FIXED];
        fetch(0, &mut header)?;
        let hdr: FuseOutHeader = pod_from_bytes(&header).ok_or(FsError::InvalidData)?;
        if hdr.len as usize != len {
            return Err(FsError::InvalidData);
        }
        let body = &mut |at: usize, part: &mut [u8]| fetch(FIXED + at, part);
        if hdr.unique == 0 {
            return self.notified(hdr.error, body_len, body).map(|()| len);
        }
        if hdr.error <= -FIRST_KERNEL_ERROR || hdr.error > 0 {
            return Err(FsError::InvalidData);
        }
        // An answer names the request as the daemon read it last, so one to a
        // request that is to be read again is to none.
        let request = request_of(hdr.unique);
        let known_by = hdr.unique & !FUSE_INT_REQ_BIT;
        let names = |message: &TcbVec<u8>| wire_unique(message) == known_by;
        if !self.is_connected() || !self.delivered.lock().get(&request).is_some_and(names) {
            return Err(FsError::NotFound);
        }
        if hdr.unique & FUSE_INT_REQ_BIT != 0 {
            if body_len != 0 {
                return Err(FsError::InvalidData);
            }
            self.interrupt_answered(request, hdr.error);
            return Ok(len);
        }
        // Of two answers at once, one finds nothing.
        if self.delivered.lock().remove(&request).is_none() {
            return Err(FsError::NotFound);
        }
        let answer = self.answer_body(request, hdr.error, body_len, body);
        // The caller got ENOTCONN meanwhile.
        if !self.is_connected() {
            return Err(FsError::NotFound);
        }
        match answer {
            Ok(answer) => {
                self.answered(request, hdr.error, answer);
                Ok(len)
            }
            Err(error) => {
                self.answered(request, -EIO, Vec::new());
                Err(error)
            }
        }
    }

    /// `fuse_copy_out_args`: the `len` bytes after the header of an answer to
    /// request `unique`, which must be as many as were asked for.
    fn answer_body(
        &self,
        unique: u64,
        error: i32,
        len: usize,
        fetch: &mut MessageFetch<'_>,
    ) -> Result<Vec<u8>, FsError> {
        let (least, most) = if error != 0 {
            // Only a success has anything after the header.
            (0, 0)
        } else {
            let background = |background: &Background| background.sizes;
            let background = self.background_active.lock().get(&unique).map(background);
            let waited = || self.replies.lock().get(&unique).map(|slot| slot.sizes);
            let Some(sizes) = background.or_else(waited) else {
                // Nobody waits for it: a FUSE_DESTROY, or the caller left.
                return Ok(Vec::new());
            };
            sizes
        };
        if !(least..=most).contains(&len) {
            return Err(FsError::InvalidData);
        }
        fetch_bytes(0, len, fetch)
    }

    /// `fuse_notify`: a message of the daemon's own, with its kind and the length
    /// of what follows the header. EINVAL if it is malformed, ENOENT if it is
    /// about a node that nothing here refers to.
    fn notified(&self, kind: i32, len: usize, fetch: &mut MessageFetch<'_>) -> Result<(), FsError> {
        let sized = |valid: bool| valid.then_some(()).ok_or(FsError::InvalidData);
        match kind {
            FUSE_NOTIFY_POLL => {
                let (notify, rest) = notification_front::<FuseNotifyPollWakeupOut>(len, fetch)?;
                sized(rest == 0)?;
                let poll_handles = self.poll_handles.lock().get(&notify.kh).cloned();
                if let Some((_, registered)) = poll_handles {
                    registered.store(false, Ordering::Release);
                }
                Ok(())
            }
            FUSE_NOTIFY_INVAL_INODE => {
                let (notify, rest) = notification_front::<FuseNotifyInvalInodeOut>(len, fetch)?;
                sized(rest == 0)?;
                // `fuse_reverse_inval_inode`.
                let inode = self.ilookup(notify.ino)?;
                {
                    let mut known = inode.known.lock();
                    known.version = self.next_attr_version();
                    known.stale |= STATX_BASIC_STATS;
                }
                if let Ok(offset) = u64::try_from(notify.offset) {
                    let len = u64::try_from(notify.len).unwrap_or(0);
                    let len = if len == 0 { u64::MAX } else { len };
                    // fuse_launder_folio: dirty pages are written and waited
                    // for before they are dropped, so the daemon may change
                    // its backing data once this notify returns.
                    for _ in 0..16 {
                        if crate::wait_sync(inode.write_back(offset, len)).is_err()
                            || !self.is_connected()
                        {
                            break;
                        }
                        inode.invalidate(offset, len);
                        if !inode.host().is_some_and(|host| {
                            host.mapping_tagged_dirty() || host.mapping_tagged_writeback()
                        }) {
                            break;
                        }
                    }
                    inode.invalidate(offset, len);
                }
                Ok(())
            }
            FUSE_NOTIFY_INVAL_ENTRY => {
                let (notify, name) = notification_front::<FuseNotifyInvalEntryOut>(len, fetch)?;
                let expires = notify.flags & FUSE_EXPIRE_ONLY != 0;
                let name = (notify.namelen, name);
                self.entry_notified(notify.parent, 0, expires, name, len, fetch)
            }
            FUSE_NOTIFY_DELETE => {
                let (notify, name) = notification_front::<FuseNotifyDeleteOut>(len, fetch)?;
                let child = notify.child;
                let name = (notify.namelen, name);
                self.entry_notified(notify.parent, child, false, name, len, fetch)
            }
            FUSE_NOTIFY_STORE => {
                let (notify, data) = notification_front::<FuseNotifyStoreOut>(len, fetch)?;
                sized(data == notify.size as usize && notify.offset < MAX_FILE_SIZE)?;
                let front = len - data;
                let data_from = &mut |at: usize, part: &mut [u8]| fetch(front + at, part);
                self.ilookup(notify.nodeid)?
                    .store(notify.offset, data, data_from)
            }
            FUSE_NOTIFY_RETRIEVE => {
                let (notify, rest) = notification_front::<FuseNotifyRetrieveOut>(len, fetch)?;
                sized(rest == 0)?;
                let inode = self.ilookup(notify.nodeid)?;
                let data = inode.retrieve(notify.offset, notify.size)?;
                self.enqueue_notify_reply(notify.notify_unique, notify.nodeid, notify.offset, &data)
            }
            FUSE_NOTIFY_RESEND => {
                sized(len == 0)?;
                self.resend();
                Ok(())
            }
            FUSE_NOTIFY_INC_EPOCH => {
                sized(len == 0)?;
                self.notify_epoch.fetch_add(1, Ordering::AcqRel);
                Ok(())
            }
            FUSE_NOTIFY_PRUNE => {
                let (notify, nodes) = notification_front::<FuseNotifyPruneOut>(len, fetch)?;
                sized(nodes == notify.count as usize * core::mem::size_of::<u64>())?;
                // `fuse_try_prune_one_inode` lets go of the nodes that nothing
                // uses: those that only their names keep here.
                let mut at = len - nodes;
                while at < len {
                    let part = fetch_bytes(at, (len - at).min(PAGE_SIZE), fetch)?;
                    let ids: Vec<u64> = part.chunks_exact(8).filter_map(pod_from_bytes).collect();
                    self.prune_entries(&ids);
                    at += part.len();
                }
                Ok(())
            }
            _ => Err(FsError::InvalidData),
        }
    }

    /// `fuse_reverse_inval_entry` with the checks before it: a name in the
    /// directory `parent` is to be asked for again, or, with a `child`, that
    /// node has it no more. The name's length is given twice: by the message, and
    /// by what is left of its `len` bytes, where there is a NUL after it. ENOENT
    /// if the name is not known here.
    fn entry_notified(
        &self,
        parent: u64,
        child: u64,
        expires: bool,
        (name_len, rest): (u32, usize),
        len: usize,
        fetch: &mut MessageFetch<'_>,
    ) -> Result<(), FsError> {
        if name_len > self.name_max() {
            return Err(FsError::NameTooLong);
        }
        if rest != name_len as usize + 1 {
            return Err(FsError::InvalidData);
        }
        let name = fetch_bytes(len - rest, name_len as usize, fetch)?;
        let parent = self.ilookup(parent)?;
        if parent.format != S_IFDIR {
            return Err(FsError::NotADirectory);
        }
        let name = String::from_utf8(name).map_err(|_| FsError::NotFound)?;
        let node = match expires {
            true => parent.expire_entry(&name).then_some(None),
            false => parent.forget_entry(&name),
        };
        let node = node.ok_or(FsError::NotFound)?;
        parent.outdate(STATX_BASIC_STATS);
        parent.names_changed();
        if child != 0 {
            self.names_changed();
        }
        match node.filter(|_| child != 0) {
            Some(node) if node.nodeid != child => Err(FsError::NotFound),
            Some(node) => {
                // `clear_nlink`.
                node.known.lock().attr.nlink = 0;
                Ok(())
            }
            None => Ok(()),
        }
    }

    /// `fuse_request_end`: request `unique` ends with `error`, or with this
    /// answer.
    fn answered(&self, unique: u64, error: i32, body: Vec<u8>) {
        if let Some(background) = self.complete_background(unique) {
            if let Some(end) = background.end {
                end(if error == 0 { Ok(body) } else { Err(error) });
            }
            return;
        }
        let poll_requests = self.poll_requests.lock().remove(&unique);
        if let Some((kh, readiness, registered)) = poll_requests {
            self.replies.lock().remove(&unique);
            let out = pod_from_bytes::<FusePollOut>(&body).filter(|_| error == 0);
            if let Some(out) = out {
                readiness.store(out.revents, Ordering::Release);
                self.poll_handles.lock().insert(kh, (readiness, registered));
            }
            return;
        }
        let mut g = self.replies.lock();
        let wake = match g.get_mut(&unique) {
            Some(slot) if slot.reply.is_none() => {
                slot.reply = Some(FuseReply { error, body });
                if slot.interrupted {
                    // It is too late to tell the daemon.
                    (self.interrupts.lock()).retain(|&other| request_of(other) != unique);
                }
                slot.waker.take()
            }
            // Nobody waits for it: a FUSE_DESTROY, or the caller left.
            _ => None,
        };
        drop(g);
        if let Some(waker) = wake {
            waker.wake();
        }
    }

    /// The daemon answered a FUSE_INTERRUPT for request `unique`, which it need
    /// not do: it has no such operation, or it has not seen the request yet and
    /// wants to be told again.
    fn interrupt_answered(&self, unique: u64, error: i32) {
        const EAGAIN: i32 = 11;
        const ENOSYS: i32 = 38;
        if error == -ENOSYS {
            self.no_interrupt.store(true, Ordering::Release);
        } else if error == -EAGAIN {
            self.interrupt_delivered(unique);
        }
    }

    /// Submit a request and await its reply. On success returns the reply
    /// body bytes; a negative `error` becomes an [`FsError`].
    async fn request(
        self: &TcbArc<Self>,
        opcode: FuseOpcode,
        nodeid: u64,
        body: Vec<u8>,
    ) -> Result<Vec<u8>, FsError> {
        self.exchange(opcode, nodeid, &body).await?.into_result()
    }

    /// [`Self::request`] with the server's error as it is.
    async fn exchange(
        self: &TcbArc<Self>,
        opcode: FuseOpcode,
        nodeid: u64,
        body: &[u8],
    ) -> Result<FuseReply, FsError> {
        // Those that Linux forces do not wait (`fuse_get_req`).
        if opcode != FuseOpcode::Init && opcode != FuseOpcode::ReleaseDir {
            self.admit().await?;
        } else if !self.is_connected() {
            return Err(FsError::NotConnected);
        }
        let unique = self.submit(opcode, nodeid, body);
        self.await_reply(opcode, unique).await
    }

    /// A request that a server need not implement. Linux takes its first
    /// `-ENOSYS` as success and does not send the opcode again on this
    /// connection, which `missing` (`fc->no_flush`, `fc->no_syncfs`) records.
    async fn request_optional(
        self: &TcbArc<Self>,
        context: FuseRequestContext,
        missing: &AtomicBool,
        opcode: FuseOpcode,
        nodeid: u64,
        body: Vec<u8>,
    ) -> Result<(), FsError> {
        if missing.load(Ordering::Acquire) {
            return Ok(());
        }
        if opcode != FuseOpcode::Flush {
            self.admit().await?;
        } else if !self.is_connected() {
            return Err(FsError::NotConnected);
        }
        let unique = self.submit_as(context, opcode, nodeid, &body);
        let reply = self.await_reply(opcode, unique).await?;
        match reply.error {
            0 => Ok(()),
            -38 => {
                missing.store(true, Ordering::Release);
                Ok(())
            }
            error => Err(errno_to_fs_error(error)),
        }
    }

    /// `fuse_priv_ioctl`: an ioctl of the kernel's own on the open file `fh`,
    /// with the server's answer unchanged.
    async fn priv_ioctl(
        self: &TcbArc<Self>,
        nodeid: u64,
        (fh, flags): (u64, u32),
        cmd: u32,
        input: &[u8],
        out_size: usize,
    ) -> Result<Vec<u8>, FsError> {
        self.admit().await?;
        let mut body = pod_as_bytes(&FuseIoctlIn {
            fh,
            flags,
            cmd,
            arg: 0,
            in_size: input.len() as u32,
            out_size: out_size as u32,
        });
        body.extend_from_slice(input);
        let unique = self.submit(FuseOpcode::Ioctl, nodeid, &body);
        let reply = self.await_reply(FuseOpcode::Ioctl, unique).await?;
        let io = FsError::Io(narf_block::BlockError::IOError);
        let mut error = reply.error;
        if error == 0 {
            let out: FuseIoctlOut = pod_from_bytes(&reply.body).ok_or(io)?;
            if out.result >= 0 && out.flags & FUSE_IOCTL_RETRY != 0 {
                return Err(io);
            }
            error = out.result.min(0);
        }
        match error {
            0 => {}
            // `fuse_send_ioctl`: "Translate ENOSYS, which shouldn't be returned
            // from fs."
            -38 => return Err(FsError::NotATty),
            -95 => return Err(FsError::OperationNotSupported),
            error => return Err(errno_to_fs_error(error)),
        }
        let data = reply.body.get(core::mem::size_of::<FuseIoctlOut>()..);
        data.filter(|data| data.len() == out_size)
            .map(<[u8]>::to_vec)
            .ok_or(io)
    }

    /// `fuse_fileattr_get`.
    async fn fileattr_get(
        self: &TcbArc<Self>,
        nodeid: u64,
        file: (u64, u32),
        fsx: bool,
    ) -> Result<FileAttr, FsError> {
        let word = |raw: &[u8], at: usize| {
            u32::from_ne_bytes([raw[at], raw[at + 1], raw[at + 2], raw[at + 3]])
        };
        if !fsx {
            let raw = self
                .priv_ioctl(nodeid, file, FS_IOC_GETFLAGS, &[], 4)
                .await?;
            return Ok(FileAttr::from_flags(word(&raw, 0)));
        }
        let raw = self
            .priv_ioctl(nodeid, file, FS_IOC_FSGETXATTR, &[], FSXATTR_SIZE)
            .await?;
        Ok(FileAttr {
            extsize: word(&raw, 4),
            nextents: word(&raw, 8),
            projid: word(&raw, 12),
            cowextsize: word(&raw, 16),
            ..FileAttr::from_xflags(word(&raw, 0))
        })
    }

    /// `fuse_fileattr_set`.
    async fn fileattr_set(
        self: &TcbArc<Self>,
        nodeid: u64,
        file: (u64, u32),
        attr: FileAttr,
    ) -> Result<(), FsError> {
        let mut raw = [0u8; FSXATTR_SIZE];
        let (cmd, len) = if attr.fsx {
            for (at, word) in [
                attr.xflags,
                attr.extsize,
                attr.nextents,
                attr.projid,
                attr.cowextsize,
            ]
            .into_iter()
            .enumerate()
            {
                raw[at * 4..at * 4 + 4].copy_from_slice(&word.to_ne_bytes());
            }
            (FS_IOC_FSSETXATTR, FSXATTR_SIZE)
        } else {
            raw[..4].copy_from_slice(&attr.flags.to_ne_bytes());
            (FS_IOC_SETFLAGS, 4)
        };
        self.priv_ioctl(nodeid, file, cmd, &raw[..len], 0)
            .await
            .map(|_| ())
    }

    /// `fuse_access`, which `fuse_permission` leaves out with
    /// `default_permissions`. With `real_ids` the server is asked about the
    /// caller's real ids (`access_override_creds`).
    async fn request_access(
        self: &TcbArc<Self>,
        nodeid: u64,
        mask: u32,
        real_ids: bool,
    ) -> Result<(), FsError> {
        if !self.server_decides() {
            return Err(FsError::Unsupported);
        }
        let mut context = request_context();
        if let Some(provider) = caller_provider().filter(|_| real_ids) {
            let caller = (provider.ids)();
            context.uid = caller.uids[0];
            context.gid = caller.gids[0];
        }
        let body = pod_as_bytes(&FuseAccessIn { mask, padding: 0 });
        self.request_optional(context, &self.no_access, FuseOpcode::Access, nodeid, body)
            .await
    }

    /// `fuse_setxattr`, of a file or a directory as those below.
    async fn set_xattr(
        self: &TcbArc<Self>,
        nodeid: u64,
        name: &str,
        value: &[u8],
        flags: u32,
    ) -> Result<(), FsError> {
        let mut body = pod_as_bytes(&FuseSetxattrIn {
            size: value.len() as u32,
            flags,
            ..Default::default()
        });
        if !self.has(FuseInitFlag::SetxattrExt) {
            // `FUSE_COMPAT_SETXATTR_IN_SIZE`.
            body.truncate(8);
        }
        body.extend_from_slice(name.as_bytes());
        body.push(0);
        body.extend_from_slice(value);
        self.request_if_there(FuseOpcode::Setxattr, nodeid, body)
            .await
            .map(|_| ())
    }

    /// `fuse_getxattr`: the size first, then as much.
    async fn get_xattr(self: &TcbArc<Self>, nodeid: u64, name: &str) -> Result<Vec<u8>, FsError> {
        self.sized_xattr_request(FuseOpcode::Getxattr, nodeid, Some(name))
            .await
    }

    /// `fuse_listxattr`.
    async fn list_xattr(self: &TcbArc<Self>, nodeid: u64) -> Result<Vec<u8>, FsError> {
        self.sized_xattr_request(FuseOpcode::Listxattr, nodeid, None)
            .await
    }

    async fn sized_xattr_request(
        self: &TcbArc<Self>,
        opcode: FuseOpcode,
        nodeid: u64,
        name: Option<&str>,
    ) -> Result<Vec<u8>, FsError> {
        let body = |size: u32| {
            let mut body = pod_as_bytes(&FuseGetxattrIn { size, padding: 0 });
            if let Some(name) = name {
                body.extend_from_slice(name.as_bytes());
                body.push(0);
            }
            body
        };
        let reply = self.request_if_there(opcode, nodeid, body(0)).await?;
        let out: FuseGetxattrOut = pod_from_bytes(&reply).ok_or(FsError::InvalidData)?;
        // A request with size 0 asks for the size again.
        if out.size == 0 {
            return Ok(Vec::new());
        }
        self.request(opcode, nodeid, body(out.size.min(XATTR_MAX)))
            .await
    }

    /// `fuse_removexattr`.
    async fn remove_xattr(self: &TcbArc<Self>, nodeid: u64, name: &str) -> Result<(), FsError> {
        let mut body = name.as_bytes().to_vec();
        body.push(0);
        self.request_if_there(FuseOpcode::Removexattr, nodeid, body)
            .await
            .map(|_| ())
    }

    /// `fuse_sync_fs`. A `/dev/fuse` mount sends nothing (`fc->sync_fs` is not
    /// set for it): whoever serves it must not hold sync(2) up with this.
    pub(crate) async fn request_syncfs(self: &TcbArc<Self>) -> Result<(), FsError> {
        if let Some((_, bdi)) = self.page_cache.get() {
            // Nor with the answers to the writes of this.
            crate::writeback::writeback_inodes_sb(bdi, crate::writeback::WbReason::Sync).await;
        }
        if self.access.get().is_some() {
            return Ok(());
        }
        if self.is_unmounted() {
            // The connection may be there still, for the last data.
            return Err(FsError::NotConnected);
        }
        let body = pod_as_bytes(&FuseSyncfsIn::default());
        self.request_optional(
            request_context(),
            &self.no_syncfs,
            FuseOpcode::Syncfs,
            FUSE_ROOT_ID,
            body,
        )
        .await
    }

    async fn await_reply(
        self: &TcbArc<Self>,
        opcode: FuseOpcode,
        unique: u64,
    ) -> Result<FuseReply, FsError> {
        let future = ReplyFuture {
            conn: TcbArc::clone(self),
            unique,
            forced: matches!(
                opcode,
                FuseOpcode::Init
                    | FuseOpcode::Flush
                    | FuseOpcode::Release
                    | FuseOpcode::ReleaseDir
                    | FuseOpcode::Destroy
            ),
            signals: crate::killable::SignalWatch::new(),
        };
        let timeout_secs = self.request_timeout_secs();
        if timeout_secs == 0 {
            return Ok(future.await);
        }
        let deadline = narf_time::Deadline::after_ms(u64::from(timeout_secs) * 1_000);
        match narf_time::timeout(deadline, future).await {
            Ok(reply) => Ok(reply),
            Err(_) => {
                // Linux aborts the entire connection when any queued or
                // in-flight request exceeds the negotiated server timeout.
                self.disconnect();
                Err(FsError::Unsupported)
            }
        }
    }
}

fn parse_connection_limit(data: &[u8]) -> Result<u32, FsError> {
    let value = core::str::from_utf8(data)
        .map_err(|_| FsError::InvalidData)?
        .trim()
        .parse::<u32>()
        .map_err(|_| FsError::InvalidData)?;
    if value > u16::MAX as u32 {
        return Err(FsError::InvalidData);
    }
    Ok(value)
}

/// Future that parks a VFS caller until its FUSE reply lands. A pending poll
/// installs the caller's waker in the reply slot; daemon completion or
/// disconnect takes and wakes it after publishing the result. Registration
/// and result inspection share one lock, closing the lost-wakeup race.
///
/// A signal does not end the wait, but the daemon is told of it, and may answer
/// `EINTR`. A fatal one takes the request back if the daemon has not read it
/// (`request_wait_answer`).
struct ReplyFuture {
    conn: TcbArc<FuseConnection>,
    unique: u64,
    /// The daemon gets this one even if its caller is killed (`FR_FORCE`).
    forced: bool,
    signals: crate::killable::SignalWatch,
}

impl Drop for ReplyFuture {
    fn drop(&mut self) {
        // A cancelled VFS future must not leave an unreachable reply
        // slot or unsent request behind. A late answer of the daemon gets
        // ENOENT.
        self.conn.cancel_request(self.unique);
    }
}

impl core::future::Future for ReplyFuture {
    type Output = FuseReply;

    fn poll(
        self: core::pin::Pin<&mut Self>,
        cx: &mut core::task::Context<'_>,
    ) -> core::task::Poll<Self::Output> {
        let this = self.get_mut();
        let mut replies = this.conn.replies.lock();
        if replies
            .get(&this.unique)
            .and_then(|slot| slot.reply.as_ref())
            .is_some()
        {
            let slot = replies
                .remove(&this.unique)
                .expect("observed FUSE reply slot disappeared under lock");
            return core::task::Poll::Ready(
                slot.reply
                    .expect("observed completed FUSE reply disappeared under lock"),
            );
        }
        if !this.conn.is_connected() {
            replies.remove(&this.unique);
            // Connection died with no reply — synthesize ENOTCONN.
            return core::task::Poll::Ready(FuseReply {
                error: -(ENOTCONN as i32),
                body: Vec::new(),
            });
        }
        let Some(slot) = replies.get_mut(&this.unique) else {
            // A connected request cannot normally lose its slot. Treat a
            // transport-side cancellation as a disconnected request instead
            // of parking forever on an event which can no longer arrive.
            return core::task::Poll::Ready(FuseReply {
                error: -(ENOTCONN as i32),
                body: Vec::new(),
            });
        };
        if slot
            .waker
            .as_ref()
            .is_none_or(|waker| !waker.will_wake(cx.waker()))
        {
            slot.waker = Some(cx.waker().clone());
        }
        let told = slot.interrupted;
        drop(replies);
        this.signals.arm(cx.waker());
        if !told && !this.conn.no_interrupt.load(Ordering::Acquire) {
            if !this.signals.interrupted() {
                this.signals.sleep_interruptible();
                return core::task::Poll::Pending;
            }
            this.conn.interrupt(this.unique);
        }
        if !this.forced && this.signals.killed() && this.conn.remove_pending(this.unique) {
            this.conn.replies.lock().remove(&this.unique);
            return core::task::Poll::Ready(FuseReply {
                error: -(EINTR as i32),
                body: Vec::new(),
            });
        }
        core::task::Poll::Pending
    }
}

const EINTR: u32 = 4;

/// Linux `ENOTCONN` — daemon went away mid-request.
const ENOTCONN: u32 = 107;

/// Translate a FUSE `-errno` reply into an [`FsError`].
/// A daemon's error reply as the caller sees it: Linux hands the errno back
/// unchanged, so each one maps to the `FsError` that turns back into it.
/// ENOSYS stays `Unsupported`: Linux turns it into a per-operation answer
/// (no FUSE_OPEN needed, EOPNOTSUPP for xattrs, success for flush), and the
/// callers here that need one key on `Unsupported`.
pub(crate) fn errno_to_fs_error(neg_errno: i32) -> FsError {
    match -neg_errno {
        1 => FsError::OperationNotPermitted, // EPERM
        2 => FsError::NotFound,              // ENOENT
        3 => FsError::NoSuchProcess,         // ESRCH
        4 => FsError::Interrupted,           // EINTR
        5 => FsError::Io(narf_block::BlockError::IOError),
        6 => FsError::NoDeviceAddress,      // ENXIO
        9 => FsError::BadFd,                // EBADF
        12 => FsError::OutOfMemory,         // ENOMEM
        14 => FsError::BadAddress,          // EFAULT
        18 => FsError::CrossDevice,         // EXDEV
        19 => FsError::NoDevice,            // ENODEV
        27 => FsError::FileTooLarge,        // EFBIG
        32 => FsError::BrokenPipe,          // EPIPE
        40 => FsError::SymlinkLoop,         // ELOOP
        107 => FsError::NotConnected,       // ENOTCONN
        103 => FsError::ConnectionAborted,  // ECONNABORTED
        111 => FsError::ConnectionRefused,  // ECONNREFUSED
        7 => FsError::ArgumentListTooLong,  // E2BIG
        13 => FsError::PermissionDenied,    // EACCES
        11 | 16 | 17 | 39 => FsError::Busy, // EAGAIN / EBUSY / EEXIST / ENOTEMPTY
        20 => FsError::InvalidPath,         // ENOTDIR
        21 => FsError::IsADirectory,        // EISDIR
        25 => FsError::NotATty,             // ENOTTY
        31 => FsError::TooManyLinks,        // EMLINK
        34 => FsError::OutOfRange,          // ERANGE
        36 => FsError::NameTooLong,         // ENAMETOOLONG
        61 => FsError::NoData,              // ENODATA
        71 => FsError::Protocol,            // EPROTO
        74 => FsError::BadChecksum,         // EBADMSG
        75 => FsError::Overflow,            // EOVERFLOW
        110 => FsError::TransferTimedOut,   // ETIMEDOUT
        113 => FsError::HostUnreachable,    // EHOSTUNREACH
        117 => FsError::Corrupted,          // EUCLEAN
        121 => FsError::RemoteIo,           // EREMOTEIO
        125 => FsError::Canceled,           // ECANCELED
        22 => FsError::InvalidData,         // EINVAL
        35 => FsError::Deadlock,            // EDEADLK
        37 => FsError::NoLocks,             // ENOLCK
        28 => FsError::NoSpace,             // ENOSPC
        122 => FsError::QuotaExceeded,      // EDQUOT
        30 => FsError::ReadOnly,            // EROFS
        95 => FsError::Unsupported,         // EOPNOTSUPP
        _ => FsError::Unsupported,
    }
}

// ── /dev/fuse char device ─────────────────────────────────────────────

/// The `/dev/fuse` file node. Each `open()` (via [`DevFuse::open_new`])
/// mints a fresh [`FuseConnection`]; reads pull queued requests toward the
/// daemon and writes push replies back.
#[derive(Debug)]
pub struct DevFuse {
    conn: TcbArc<FuseConnection>,
}

impl DevFuse {
    /// Linux UAPI `_IOR(229, 0, uint32_t)`.
    pub const DEV_IOC_CLONE: u32 = 0x8004_e500;
    pub const DEV_IOC_BACKING_OPEN: u32 = 0x4010_e501;
    pub const DEV_IOC_BACKING_CLOSE: u32 = 0x4004_e502;

    /// Mint a new `/dev/fuse` connection. Returned as a `FileOps` for the
    /// caller's fd table; the mount path later recovers the connection via
    /// [`DevFuse::connection_of`].
    pub fn open_new() -> TcbArc<dyn FileOps> {
        let conn = TcbArc::new(FuseConnection::new());
        conn.ensure_sysfs();
        TcbArc::new(DevFuse { conn })
    }

    /// `fuse_get_dev`: `EPERM` until something is mounted on the connection.
    fn mounted(&self) -> Result<&FuseConnection, FsError> {
        if self.conn.installed.load(Ordering::Acquire) {
            Ok(&self.conn)
        } else {
            Err(FsError::OperationNotPermitted)
        }
    }

    /// The connection this device fd owns.
    pub fn connection(&self) -> TcbArc<FuseConnection> {
        TcbArc::clone(&self.conn)
    }

    /// Recover the [`FuseConnection`] from an `TcbArc<dyn FileOps>` that is a
    /// `/dev/fuse` node (used by `sys_mount` to bind `fd=N`). Returns
    /// `None` if the fd is not a `/dev/fuse` device.
    pub fn connection_of(ops: &TcbArc<dyn FileOps>) -> Option<TcbArc<FuseConnection>> {
        ops.as_any()
            .and_then(|a| a.downcast_ref::<DevFuse>())
            .map(|d| d.connection())
    }

    /// Build a second daemon endpoint for `source` to replace the fresh
    /// `/dev/fuse` endpoint in `target`. The syscall layer owns the actual
    /// fd-table replacement because the ioctl argument names another fd.
    pub fn clone_endpoint(
        target: &TcbArc<dyn FileOps>,
        source: &TcbArc<dyn FileOps>,
    ) -> Result<TcbArc<dyn FileOps>, FsError> {
        let target = target
            .as_any()
            .and_then(|a| a.downcast_ref::<DevFuse>())
            .ok_or(FsError::InvalidData)?;
        let source = source
            .as_any()
            .and_then(|a| a.downcast_ref::<DevFuse>())
            .ok_or(FsError::InvalidData)?;
        if !target.conn.is_fresh_endpoint() || TcbArc::ptr_eq(&target.conn, &source.conn) {
            return Err(FsError::InvalidData);
        }
        source.conn.add_daemon_endpoint();
        Ok(TcbArc::new(DevFuse {
            conn: TcbArc::clone(&source.conn),
        }))
    }
}

impl Drop for DevFuse {
    fn drop(&mut self) {
        self.conn.remove_daemon_endpoint();
    }
}

impl MessageOps for DevFuse {
    /// Daemon read: hand back exactly one complete queued request.
    /// The syscall layer parks blocking reads while the queue is empty.
    fn read_message(&self, max: usize, copy: &mut MessageCopy<'_>) -> Result<usize, FsError> {
        self.mounted()?.read_message(max, copy)
    }

    /// Daemon write: parse a reply (`fuse_out_header` + body) and complete
    /// the matching in-flight request, waking its parked VFS caller.
    fn write_message(&self, len: usize, fetch: &mut MessageFetch<'_>) -> Result<usize, FsError> {
        self.mounted()?.write_message(len, fetch)
    }
}

impl FileOps for DevFuse {
    /// Explicit FRAME declaration: FUSE connection state is shared FRAME core; clone/backing ioctls are syscall-layer FRAME arms. Retained
    /// allocations are shared-heap and FRAME-reachable from
    /// every scope; see `ioctl_domain` module docs.
    fn ioctl_domain(&self) -> narf_lib::id::DomainId {
        narf_lib::id::DomainId::FRAME
    }

    fn read<'a>(&'a self, _offset: u64, buf: &'a mut [u8]) -> FsFuture<'a, usize> {
        Box::pin(async move {
            self.read_message(buf.len(), &mut |at, message| {
                buf[at..at + message.len()].copy_from_slice(message);
                Ok(())
            })
        })
    }

    fn write<'a>(&'a self, _offset: u64, buf: &'a [u8]) -> FsFuture<'a, usize> {
        Box::pin(async move {
            self.write_message(buf.len(), &mut |at, part| {
                part.copy_from_slice(&buf[at..at + part.len()]);
                Ok(())
            })
        })
    }

    fn message_ops(&self) -> Option<&dyn MessageOps> {
        Some(self)
    }

    fn stat(&self) -> Stat {
        Stat {
            size: 0,
            blocks: 0,
            mode: Mode {
                file_type: FileType::Special,
                perms: 0o600,
            },
            mtime_cycles: 0,
        }
    }

    fn rdev(&self) -> u64 {
        crate::devfs::linux_makedev(10, 229)
    }

    fn ino(&self) -> u64 {
        0xd001_0000_0000_0000 | self.rdev().wrapping_add(1)
    }

    /// Readable whenever a request is queued for the daemon; always
    /// writable (replies are accepted at once). An error before the mount and
    /// once the connection is gone.
    fn poll_readiness(&self) -> u32 {
        match self.mounted() {
            Ok(conn) if !conn.is_connected() => POLL_ERR,
            Ok(conn) if conn.has_request() => POLL_IN | POLL_OUT,
            Ok(_) => POLL_OUT,
            Err(_) => POLL_ERR,
        }
    }

    /// `fuse_dev_poll`: `poll_wait(file, &fiq->waitq, wait)`, then the queue
    /// check. Also what a blocking daemon `read` parks on, which an error ends
    /// whatever it is interested in.
    fn arm_readiness(
        &self,
        id: u64,
        interest: u32,
        waker: &core::task::Waker,
    ) -> Option<core::task::Poll<u32>> {
        let level = || match self.poll_readiness() {
            POLL_ERR => POLL_ERR | interest,
            ready => ready,
        };
        Some(self.conn.request_wait.arm(id, interest, waker, level))
    }

    fn arm_readiness_persistent(
        &self,
        id: u64,
        interest: u32,
        waker: &core::task::Waker,
    ) -> Option<u32> {
        Some(
            self.conn
                .request_wait
                .arm_persistent(id, interest, waker, || self.poll_readiness()),
        )
    }

    fn disarm_readiness(&self, id: u64) -> bool {
        self.conn.request_wait.disarm(id);
        true
    }

    fn as_any(&self) -> Option<&dyn core::any::Any> {
        Some(self)
    }
}

// ── FuseFs: VFS ⇒ FUSE translation ────────────────────────────────────

/// A file node in a FUSE filesystem: a `nodeid` on a shared connection.
/// Lazily opens (obtaining a daemon `fh`) on first read; drops (RELEASE)
/// when the last handle disappears.
pub struct FuseFile {
    conn: TcbArc<FuseConnection>,
    inode: TcbArc<FuseInode>,
    /// The open file, or what the kernel opened for itself on the first use.
    handle: IrqSafeSpinLock<Option<TcbArc<FuseHandle>>>,
    poll_kh: u64,
    poll_registered: Arc<AtomicBool>,
    readiness: Arc<AtomicU32>,
}

impl core::fmt::Debug for FuseFile {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("FuseFile")
            .field("nodeid", &self.inode.nodeid)
            .field("size", &self.inode.size())
            .finish_non_exhaustive()
    }
}

impl FuseFile {
    fn new(inode: TcbArc<FuseInode>, handle: Option<TcbArc<FuseHandle>>) -> Self {
        FuseFile {
            conn: TcbArc::clone(&inode.conn),
            poll_kh: inode.conn.alloc_unique(),
            inode,
            handle: IrqSafeSpinLock::new(handle),
            poll_registered: Arc::new(AtomicBool::new(false)),
            readiness: Arc::new(AtomicU32::new(POLL_IN | POLL_OUT)),
        }
    }

    /// The file on the server. One that nobody opened, as a lower file of an
    /// overlay, is opened now, for writing where that is asked for.
    async fn opened(&self, write: bool) -> Result<TcbArc<FuseHandle>, FsError> {
        let known = self.known_handle();
        if let Some(handle) = known.filter(|handle| !write || handle.writable()) {
            self.inode.check_good()?;
            return Ok(handle);
        }
        let flags = O_LARGEFILE | if write { O_RDWR } else { 0 };
        let handle = self.inode.open(flags).await?;
        let old = self.handle.lock().replace(TcbArc::clone(&handle));
        drop(old);
        Ok(handle)
    }

    async fn ensure_open(&self) -> Result<u64, FsError> {
        Ok(self.opened(false).await?.fh)
    }

    fn known_handle(&self) -> Option<TcbArc<FuseHandle>> {
        self.handle.lock().clone()
    }

    /// The file that a change of the attributes comes through, if it is one that
    /// may write.
    fn writable_fh(&self) -> Option<u64> {
        let handle = self.known_handle().filter(|handle| handle.writable());
        handle.map(|handle| handle.fh)
    }

    /// `fuse_getattr`, of the open file if it is one: a directory's handle is of
    /// another kind.
    async fn getattr(&self) -> Result<(), FsError> {
        let handle = self.known_handle();
        let handle = handle.filter(|_| self.inode.format == S_IFREG);
        self.inode.getattr(handle.map(|handle| handle.fh)).await
    }
}

impl Drop for FuseFile {
    fn drop(&mut self) {
        let handle = self.handle.lock().take();
        if let Some(handle) = handle {
            handle.last_use();
        }
    }
}

impl FileOps for FuseFile {
    fn admits_caller(&self) -> bool {
        self.conn.admits_caller()
    }

    fn setattr_forced(&self) -> bool {
        self.conn.server_decides()
    }

    fn access_acl_present(&self) -> Option<bool> {
        if self.conn.has(FuseInitFlag::PosixAcl) {
            None
        } else {
            Some(false)
        }
    }

    fn fs_stack_depth(&self) -> u32 {
        self.conn.stack_depth()
    }

    fn forbid_first_link(&self) {
        self.inode.unlinkable.store(true, Ordering::Relaxed);
    }

    fn read<'a>(&'a self, offset: u64, buf: &'a mut [u8]) -> FsFuture<'a, usize> {
        Box::pin(async move {
            if self.inode.format == S_IFLNK {
                if offset != 0 {
                    return Ok(0);
                }
                let data = self.inode.target().await?;
                let n = core::cmp::min(buf.len(), data.len());
                buf[..n].copy_from_slice(&data[..n]);
                return Ok(n);
            }
            if buf.is_empty() {
                return Ok(0);
            }
            self.opened(false).await?.read(offset, buf).await
        })
    }

    fn read_ahead_pages(&self) -> Option<u32> {
        let handle = self.known_handle()?;
        let cached = !handle.has(FOPEN_DIRECT_IO) && handle.backing.is_none();
        let pages = self.conn.readahead_pages.load(Ordering::Acquire);
        cached.then_some(pages)
    }

    fn read_ahead<'a>(&'a self, offset: u64, len: u64, needed: u64) -> FsFuture<'a, ()> {
        Box::pin(async move {
            let handle = self.opened(false).await?;
            handle.read_ahead(offset, len, needed).await
        })
    }

    fn write<'a>(&'a self, offset: u64, buf: &'a [u8]) -> FsFuture<'a, usize> {
        Box::pin(async move {
            if buf.is_empty() {
                return Ok(0);
            }
            let handle = self.opened(true).await?;
            let written = handle.write(offset, buf, 0).await?;
            narf_block::stats::account_write(written as u64);
            Ok(written)
        })
    }

    fn write_with_options<'a>(
        &'a self,
        offset: u64,
        buf: &'a [u8],
        options: crate::WriteOptions,
    ) -> FsFuture<'a, usize> {
        Box::pin(async move {
            if buf.is_empty() {
                return Ok(0);
            }
            // fuse_write_flags: RWF_DSYNC/RWF_SYNC become O_DSYNC/O_SYNC
            // in fuse_write_in.flags.
            let sync_flags = if options.sync_full {
                0o10000 | 0o4000000
            } else if options.sync_data {
                0o10000
            } else {
                0
            };
            let handle = self.opened(true).await?;
            let written = handle.write(offset, buf, sync_flags).await?;
            narf_block::stats::account_write(written as u64);
            Ok(written)
        })
    }

    fn mmap_closed<'a>(&'a self) -> Option<FsFuture<'a, ()>> {
        let inode = TcbArc::clone(&self.inode);
        Some(Box::pin(async move {
            // fuse_vma_close: filemap_write_and_wait, error to the mapping.
            if let Err(error) = inode.write_back(0, u64::MAX).await {
                if let Some(host) = inode.host() {
                    host.set_error(error);
                }
            }
            Ok(())
        }))
    }

    fn stat(&self) -> Stat {
        self.inode.stat()
    }

    fn inode_attrs(&self) -> InodeAttrs {
        self.inode.inode_attrs()
    }

    fn attrs_due(&self, mask: u32, sync: StatSync) -> bool {
        self.inode.outdated(mask, sync)
    }

    fn refresh_attrs<'a>(&'a self) -> FsFuture<'a, ()> {
        Box::pin(self.getattr())
    }

    fn refresh_mode<'a>(&'a self) -> Option<FsFuture<'a, ()>> {
        let outdated = self.inode.outdated(STATX_PERMISSION, StatSync::AsStat);
        outdated.then(|| Box::pin(self.getattr()) as FsFuture<'a, ()>)
    }

    fn ino(&self) -> u64 {
        self.inode.ino()
    }

    fn inode_key(&self) -> InodeKey {
        self.inode.inode_key()
    }

    fn truncate<'a>(&'a self, len: u64) -> FsFuture<'a, ()> {
        Box::pin(async move {
            let old_size = self.stat().size;
            self.inode.resize(len, self.writable_fh()).await?;
            if len < old_size {
                // The daemon has the new size now; revoke the PTEs that
                // were installed before it, or they keep serving pages the
                // daemon has already truncated away instead of faulting
                // SIGBUS — the same hole ext2's `unmap_mapping_range`
                // call closes for local filesystems.
                crate::unmap_mapping_range(self, len)?;
            }
            Ok(())
        })
    }

    fn owners(&self) -> (u32, u32) {
        let attr = self.inode.attr();
        (attr.uid, attr.gid)
    }

    fn set_owners<'a>(&'a self, uid: u32, gid: u32) -> FsFuture<'a, ()> {
        let input = FuseSetattrIn {
            valid: FATTR_UID | FATTR_GID,
            uid,
            gid,
            ..Default::default()
        };
        Box::pin(self.inode.setattr(input, self.writable_fh()))
    }

    fn set_perms<'a>(&'a self, perms: u16) -> FsFuture<'a, ()> {
        let input = FuseSetattrIn {
            valid: FATTR_MODE,
            mode: self.inode.format | u32::from(perms),
            ..Default::default()
        };
        Box::pin(self.inode.setattr(input, self.writable_fh()))
    }

    fn set_times_async<'a>(
        &'a self,
        atime_ns: Option<WallNs>,
        mtime_ns: Option<WallNs>,
    ) -> FsFuture<'a, ()> {
        self.set_new_times(NewTimes {
            atime_ns,
            mtime_ns,
            ..Default::default()
        })
    }

    fn set_new_times<'a>(&'a self, times: NewTimes) -> FsFuture<'a, ()> {
        Box::pin(self.inode.set_times(times, self.writable_fh()))
    }

    /// `fuse_setattr`: a server that takes the set-user-ID and set-group-ID bits
    /// off itself is not sent another mode for it.
    fn kills_suidgid(&self) -> bool {
        self.conn.has(FuseInitFlag::HandleKillpriv) || self.conn.has(FuseInitFlag::HandleKillprivV2)
    }

    fn open_file<'a>(
        &'a self,
        flags: u32,
        made: bool,
    ) -> Option<FsFuture<'a, TcbArc<dyn FileOps>>> {
        // A name that FUSE_CREATE made is open already.
        if self.inode.format != S_IFREG || (made && self.known_handle().is_some()) {
            return None;
        }
        Some(Box::pin(async move {
            let handle = self.inode.open(flags).await?;
            let file = FuseFile::new(TcbArc::clone(&self.inode), Some(handle));
            Ok(TcbArc::new(file) as TcbArc<dyn FileOps>)
        }))
    }

    fn truncated_by_open(&self) -> bool {
        self.known_handle().is_some_and(|handle| handle.truncated)
    }

    fn unopened(&self) -> Option<TcbArc<dyn FileOps>> {
        self.known_handle()?;
        Some(TcbArc::new(FuseFile::new(TcbArc::clone(&self.inode), None)))
    }

    fn status_flags_changed(&self, flags: u32, mask: u32) {
        if let Some(handle) = self.known_handle() {
            handle.set_flags(flags, mask);
        }
    }

    fn is_stream(&self) -> bool {
        self.known_handle()
            .is_some_and(|handle| handle.has(FOPEN_STREAM))
    }

    fn positioned(&self) -> bool {
        !self
            .known_handle()
            .is_some_and(|handle| handle.has(FOPEN_STREAM | FOPEN_NONSEEKABLE))
    }

    fn stat_async<'a>(&'a self) -> FsFuture<'a, Stat> {
        Box::pin(async move {
            // Refresh via FUSE_GETATTR so size reflects daemon-side writes.
            if self.attrs_due(STATX_BASIC_STATS, StatSync::AsStat) {
                self.refresh_attrs().await?;
            }
            Ok(self.inode.stat())
        })
    }

    fn statx_async<'a>(&'a self, flags: u32, mask: u32) -> FsFuture<'a, FsStatx> {
        Box::pin(async move {
            let fh = self.ensure_open().await?;
            let version = self.conn.attr_version();
            let reply = self
                .conn
                .request(
                    FuseOpcode::Statx,
                    self.inode.nodeid,
                    pod_as_bytes(&FuseStatxIn {
                        getattr_flags: FUSE_GETATTR_FH,
                        reserved: 0,
                        fh,
                        sx_flags: flags,
                        sx_mask: mask,
                    }),
                )
                .await?;
            let out: FuseStatxOut = pod_from_bytes(&reply).ok_or(FsError::InvalidData)?;
            if out.stat.mask & STATX_BASIC_STATS == STATX_BASIC_STATS {
                let sx = &out.stat;
                // `fuse_statx_to_attr`.
                let attr = FuseAttr {
                    ino: sx.ino,
                    size: sx.size,
                    blocks: sx.blocks,
                    atime: sx.atime.tv_sec as u64,
                    mtime: sx.mtime.tv_sec as u64,
                    ctime: sx.ctime.tv_sec as u64,
                    atimensec: sx.atime.tv_nsec,
                    mtimensec: sx.mtime.tv_nsec,
                    ctimensec: sx.ctime.tv_nsec,
                    mode: sx.mode.into(),
                    nlink: sx.nlink,
                    uid: sx.uid,
                    gid: sx.gid,
                    rdev: self.inode.attr().rdev,
                    blksize: sx.blksize,
                    flags: 0,
                };
                if invalid_attr(&attr) || attr.mode & S_IFMT != self.inode.format {
                    self.inode.bad.store(true, Ordering::Release);
                    return Err(EIO);
                }
                let valid = FuseConnection::valid_until(out.attr_valid, out.attr_valid_nsec);
                self.inode.set_attr(&attr, valid, version, false);
            }
            let ts = |time: FuseSxTime| {
                if time.tv_nsec >= 1_000_000_000 {
                    return Err(FsError::InvalidData);
                }
                Ok(FsStatxTimestamp {
                    seconds: time.tv_sec,
                    nanoseconds: time.tv_nsec,
                })
            };
            let mut out = out;
            if self.inode.keeps_size() {
                let attr = self.inode.attr();
                out.stat.size = attr.size;
                (out.stat.mtime.tv_sec, out.stat.mtime.tv_nsec) =
                    (attr.mtime as i64, attr.mtimensec);
                (out.stat.ctime.tv_sec, out.stat.ctime.tv_nsec) =
                    (attr.ctime as i64, attr.ctimensec);
            }
            Ok(FsStatx {
                mask: out.stat.mask,
                block_size: out.stat.blksize,
                attributes: out.stat.attributes,
                attributes_mask: out.stat.attributes_mask,
                nlink: out.stat.nlink,
                uid: out.stat.uid,
                gid: out.stat.gid,
                mode: out.stat.mode,
                ino: out.stat.ino,
                size: out.stat.size,
                blocks: out.stat.blocks,
                atime: ts(out.stat.atime)?,
                btime: ts(out.stat.btime)?,
                ctime: ts(out.stat.ctime)?,
                mtime: ts(out.stat.mtime)?,
                rdev_major: out.stat.rdev_major,
                rdev_minor: out.stat.rdev_minor,
                dev_major: out.stat.dev_major,
                dev_minor: out.stat.dev_minor,
            })
        })
    }

    fn flush<'a>(&'a self, lock_owner: u64) -> FsFuture<'a, ()> {
        Box::pin(async move { self.opened(false).await?.flush(lock_owner).await })
    }

    fn has_flush(&self) -> bool {
        let no_flush = self.conn.no_flush.load(Ordering::Acquire);
        self.known_handle()
            .map_or(!no_flush, |handle| handle.needs_flush())
    }

    fn fsync<'a>(&'a self, data_only: bool) -> FsFuture<'a, ()> {
        self.fsync_range(0, u64::MAX, data_only)
    }

    fn fsync_range<'a>(&'a self, start: u64, end: u64, data_only: bool) -> FsFuture<'a, ()> {
        Box::pin(async move {
            let handle = self.opened(false).await?;
            handle.fsync(start, end, data_only).await
        })
    }

    fn sync_file_range<'a>(&'a self, start: u64, end: u64, flags: u32) -> FsFuture<'a, ()> {
        Box::pin(async move {
            match self.inode.host() {
                Some(host) => crate::writeback::sync_file_range(host, start, end, flags).await,
                None => Ok(()),
            }
        })
    }

    fn validate_mmap(
        &self,
        _offset: u64,
        _len: usize,
        prot: u32,
        flags: u32,
    ) -> Result<u32, FsError> {
        const MAP_TYPE: u32 = 0xf;
        const MAP_PRIVATE: u32 = 0x2;
        const PROT_WRITE: u32 = 0x2;
        if let Some(handle) = self.known_handle() {
            let shared = flags & MAP_TYPE != MAP_PRIVATE;
            handle.may_map(shared, prot & PROT_WRITE != 0)?;
        }
        Ok(prot)
    }

    fn mmap_shared_max_prot(&self, _offset: u64, _prot: u32) -> u32 {
        let handle = self.known_handle();
        let backing = handle.as_ref().and_then(|handle| handle.backing.as_ref());
        match backing.is_some_and(|backing| !backing.writable) {
            true => 5,
            false => 7,
        }
    }

    fn mmap_pinned_file(&self, own: TcbArc<dyn FileOps>) -> TcbArc<dyn FileOps> {
        // `fuse_passthrough_mmap`.
        let handle = self.known_handle();
        let backing = handle.as_ref().and_then(|handle| handle.backing.as_ref());
        match backing {
            Some(backing) => {
                let file = TcbArc::clone(&backing.file);
                file.mmap_pinned_file(TcbArc::clone(&file))
            }
            None => own,
        }
    }

    fn prepare_shared_mmap<'a>(&'a self, _offset: u64, _len: usize) -> Option<FsFuture<'a, ()>> {
        if self.inode.format != S_IFREG {
            return None;
        }
        Some(Box::pin(async move {
            self.opened(false).await?.map_shared().await
        }))
    }

    fn mmap_is_ram(&self) -> bool {
        self.inode.format == S_IFREG
    }

    fn supports_mmap_fault(&self) -> bool {
        self.inode.format == S_IFREG
    }

    /// Every file open on the inode shows the same pages.
    fn mmap_backing_identity(&self) -> usize {
        TcbArc::as_ptr(&self.inode) as *const () as usize
    }

    fn mmap_fault_async<'a>(&'a self, offset: u64) -> FsFuture<'a, u64> {
        Box::pin(async move {
            let handle = self.opened(false).await?;
            handle.fault(offset, self.mmap_backing_identity()).await
        })
    }

    fn syncfs<'a>(&'a self) -> FsFuture<'a, ()> {
        Box::pin(async move { self.conn.request_syncfs().await })
    }

    fn set_xattr<'a>(&'a self, name: &'a str, value: &'a [u8], flags: u32) -> FsFuture<'a, ()> {
        Box::pin(async move {
            let set = self.conn.set_xattr(self.inode.nodeid, name, value, flags);
            set.await?;
            self.inode.touch_ctime();
            Ok(())
        })
    }

    fn get_xattr<'a>(&'a self, name: &'a str) -> FsFuture<'a, Vec<u8>> {
        Box::pin(self.conn.get_xattr(self.inode.nodeid, name))
    }

    fn list_xattr<'a>(&'a self) -> FsFuture<'a, Vec<u8>> {
        Box::pin(self.conn.list_xattr(self.inode.nodeid))
    }

    fn remove_xattr<'a>(&'a self, name: &'a str) -> FsFuture<'a, ()> {
        Box::pin(async move {
            self.conn.remove_xattr(self.inode.nodeid, name).await?;
            self.inode.touch_ctime();
            Ok(())
        })
    }

    fn access<'a>(&'a self, mask: u32, real_ids: bool) -> FsFuture<'a, ()> {
        Box::pin(async move {
            self.conn
                .request_access(self.inode.nodeid, mask, real_ids)
                .await
        })
    }

    fn get_lock<'a>(&'a self, owner: u64, lock: FileLock) -> FsFuture<'a, FileLock> {
        Box::pin(async move {
            let fh = self.ensure_open().await?;
            let reply = self
                .conn
                .request(
                    FuseOpcode::Getlk,
                    self.inode.nodeid,
                    pod_as_bytes(&FuseLkIn {
                        fh,
                        owner,
                        lk: FuseFileLock {
                            start: lock.start,
                            end: lock.end,
                            type_: lock.type_,
                            pid: lock.pid,
                        },
                        ..Default::default()
                    }),
                )
                .await?;
            let out: FuseLkOut = pod_from_bytes(&reply).ok_or(FsError::InvalidData)?;
            Ok(FileLock {
                start: out.lk.start,
                end: out.lk.end,
                type_: out.lk.type_,
                pid: out.lk.pid,
            })
        })
    }

    fn set_lock<'a>(&'a self, owner: u64, lock: FileLock, wait: bool) -> FsFuture<'a, ()> {
        Box::pin(async move {
            let fh = self.ensure_open().await?;
            self.conn
                .request(
                    if wait {
                        FuseOpcode::Setlkw
                    } else {
                        FuseOpcode::Setlk
                    },
                    self.inode.nodeid,
                    pod_as_bytes(&FuseLkIn {
                        fh,
                        owner,
                        lk: FuseFileLock {
                            start: lock.start,
                            end: lock.end,
                            type_: lock.type_,
                            pid: lock.pid,
                        },
                        ..Default::default()
                    }),
                )
                .await
                .map(|_| ())
        })
    }

    fn fallocate_modes(&self) -> u32 {
        // `fuse_file_fallocate`: KEEP_SIZE | PUNCH_HOLE | ZERO_RANGE
        0x13
    }

    fn fallocate<'a>(&'a self, mode: u32, offset: u64, len: u64) -> FsFuture<'a, ()> {
        Box::pin(async move {
            // The others move what is behind the range. The server does not
            // hear of them, not even by a FUSE_OPEN.
            if mode & !self.fallocate_modes() != 0 {
                return Err(FsError::Unsupported);
            }
            let handle = self.opened(true).await?;
            handle.fallocate(mode, offset, len).await
        })
    }

    fn seek_end<'a>(&'a self) -> FsFuture<'a, u64> {
        Box::pin(async move {
            if self.attrs_due(STATX_SIZE, StatSync::AsStat) {
                self.refresh_attrs().await?;
            }
            Ok(self.stat().size)
        })
    }

    fn seek<'a>(&'a self, offset: u64, whence: u32) -> FsFuture<'a, u64> {
        Box::pin(async move {
            let fh = self.ensure_open().await?;
            let reply = self
                .conn
                .request_if_there(
                    FuseOpcode::Lseek,
                    self.inode.nodeid,
                    pod_as_bytes(&FuseLseekIn {
                        fh,
                        offset,
                        whence,
                        padding: 0,
                    }),
                )
                .await?;
            let out: FuseLseekOut = pod_from_bytes(&reply).ok_or(FsError::InvalidData)?;
            Ok(out.offset)
        })
    }

    fn copy_file_range_to<'a>(
        &'a self,
        off_in: u64,
        out: &'a dyn FileOps,
        off_out: u64,
        len: u64,
        flags: u64,
    ) -> FsFuture<'a, u64> {
        Box::pin(async move {
            let target = out
                .as_any()
                .and_then(|any| any.downcast_ref::<FuseFile>())
                .ok_or(FsError::Unsupported)?;
            if !TcbArc::ptr_eq(&self.conn, &target.conn) {
                return Err(FsError::Unsupported);
            }
            let from = self.opened(false).await?;
            let to = target.opened(true).await?;
            from.copy_to(off_in, &to, off_out, len, flags).await
        })
    }

    fn fileattr_get<'a>(&'a self, fsx: bool) -> FsFuture<'a, FileAttr> {
        Box::pin(async move {
            // `fuse_priv_ioctl_prepare`.
            if !self.conn.admits_caller() {
                return Err(FsError::PermissionDenied);
            }
            let fh = self.ensure_open().await?;
            self.conn
                .fileattr_get(self.inode.nodeid, (fh, 0), fsx)
                .await
        })
    }

    fn fileattr_set<'a>(&'a self, attr: FileAttr) -> FsFuture<'a, ()> {
        Box::pin(async move {
            if !self.conn.admits_caller() {
                return Err(FsError::PermissionDenied);
            }
            let fh = self.ensure_open().await?;
            self.conn
                .fileattr_set(self.inode.nodeid, (fh, 0), attr)
                .await
        })
    }

    /// Explicit FRAME declaration: FUSE connection/inode state is shared FRAME core; the daemon is userspace. Retained
    /// allocations are shared-heap and FRAME-reachable from
    /// every scope; see `ioctl_domain` module docs.
    fn ioctl_domain(&self) -> narf_lib::id::DomainId {
        narf_lib::id::DomainId::FRAME
    }
    fn ioctl_async<'a>(
        &'a self,
        cmd: u32,
        arg: u64,
        input: &'a [u8],
        out_size: usize,
    ) -> FsFuture<'a, FsIoctlReply> {
        Box::pin(async move {
            let fh = self.ensure_open().await?;
            let in_size = u32::try_from(input.len()).map_err(|_| FsError::InvalidData)?;
            let out_size_u32 = u32::try_from(out_size).map_err(|_| FsError::InvalidData)?;
            let mut body = pod_as_bytes(&FuseIoctlIn {
                fh,
                flags: 0,
                cmd,
                arg,
                in_size,
                out_size: out_size_u32,
            });
            body.extend_from_slice(input);
            let reply = self
                .conn
                .request(FuseOpcode::Ioctl, self.inode.nodeid, body)
                .await?;
            let out: FuseIoctlOut = pod_from_bytes(&reply).ok_or(FsError::InvalidData)?;
            if out.flags & FUSE_IOCTL_RETRY != 0 {
                // Linux forbids daemon-selected retry iovecs for ordinary
                // FUSE mounts. They are available only to unrestricted CUSE
                // ioctls, which use a separate transport contract.
                return Err(FsError::InvalidData);
            }
            if out.in_iovs != 0 || out.out_iovs != 0 {
                return Err(FsError::InvalidData);
            }
            let data = reply
                .get(core::mem::size_of::<FuseIoctlOut>()..)
                .ok_or(FsError::InvalidData)?;
            if data.len() > out_size {
                return Err(FsError::InvalidData);
            }
            Ok(FsIoctlReply {
                result: out.result,
                output: data.to_vec(),
            })
        })
    }

    fn bmap<'a>(&'a self, block: u64, block_size: u32) -> FsFuture<'a, u64> {
        Box::pin(async move {
            if block_size == 0 || !block_size.is_power_of_two() {
                return Err(FsError::InvalidData);
            }
            let reply = self
                .conn
                .request(
                    FuseOpcode::Bmap,
                    self.inode.nodeid,
                    pod_as_bytes(&FuseBmapIn {
                        block,
                        blocksize: block_size,
                        padding: 0,
                    }),
                )
                .await?;
            let out: FuseBmapOut = pod_from_bytes(&reply).ok_or(FsError::InvalidData)?;
            Ok(out.block)
        })
    }

    fn setup_mapping<'a>(
        &'a self,
        file_offset: u64,
        len: u64,
        flags: u64,
        memory_offset: u64,
    ) -> FsFuture<'a, ()> {
        Box::pin(async move {
            if len == 0
                || file_offset % 4096 != 0
                || len % 4096 != 0
                || memory_offset % 4096 != 0
                || flags == 0
                || flags & !(FUSE_SETUPMAPPING_FLAG_READ | FUSE_SETUPMAPPING_FLAG_WRITE) != 0
            {
                return Err(FsError::InvalidData);
            }
            let fh = self.ensure_open().await?;
            self.conn
                .request(
                    FuseOpcode::SetupMapping,
                    self.inode.nodeid,
                    pod_as_bytes(&FuseSetupMappingIn {
                        fh,
                        file_offset,
                        len,
                        flags,
                        memory_offset,
                    }),
                )
                .await
                .map(|_| ())
        })
    }

    fn remove_mappings<'a>(&'a self, ranges: &'a [FsMappingRange]) -> FsFuture<'a, ()> {
        Box::pin(async move {
            if ranges.is_empty() || ranges.len() > FUSE_REMOVEMAPPING_MAX_ENTRY {
                return Err(FsError::InvalidData);
            }
            let mut body = pod_as_bytes(&FuseRemoveMappingIn {
                count: ranges.len() as u32,
            });
            for range in ranges {
                if range.len == 0 || range.memory_offset % 4096 != 0 || range.len % 4096 != 0 {
                    return Err(FsError::InvalidData);
                }
                body.extend_from_slice(&pod_as_bytes(&FuseRemoveMappingOne {
                    memory_offset: range.memory_offset,
                    len: range.len,
                }));
            }
            self.conn
                .request(FuseOpcode::RemoveMapping, self.inode.nodeid, body)
                .await
                .map(|_| ())
        })
    }

    fn as_any(&self) -> Option<&dyn core::any::Any> {
        Some(self)
    }

    /// Known wait-queue gap: a daemon's `FUSE_NOTIFY_POLL` / poll reply
    /// updates `readiness` without waking any poller (Linux `fuse_file_poll`
    /// waits on `ff->poll_wait`), so a blocking poll keeps a bounded rescan.
    fn poll_requires_rescan(&self) -> bool {
        true
    }

    fn poll_readiness(&self) -> u32 {
        if !self.poll_registered.swap(true, Ordering::AcqRel) {
            if let Some(handle) = self.known_handle() {
                let body = pod_as_bytes(&FusePollIn {
                    fh: handle.fh,
                    kh: self.poll_kh,
                    flags: FUSE_POLL_SCHEDULE_NOTIFY,
                    events: POLL_IN | POLL_OUT,
                });
                let unique = self.conn.submit(FuseOpcode::Poll, self.inode.nodeid, &body);
                self.conn.poll_requests.lock().insert(
                    unique,
                    (
                        self.poll_kh,
                        Arc::clone(&self.readiness),
                        Arc::clone(&self.poll_registered),
                    ),
                );
            } else {
                self.poll_registered.store(false, Ordering::Release);
            }
        }
        self.readiness.load(Ordering::Acquire)
    }
}

/// A directory node in a FUSE filesystem.
pub struct FuseDir {
    conn: TcbArc<FuseConnection>,
    nodeid: u64,
    inode: TcbArc<FuseInode>,
    /// The directory was opened as this.
    open: Option<TcbArc<FuseDirHandle>>,
}

impl core::fmt::Debug for FuseDir {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("FuseDir")
            .field("nodeid", &self.nodeid)
            .finish()
    }
}

impl FuseDir {
    fn dir_of(&self, inode: TcbArc<FuseInode>) -> TcbArc<dyn DirOps> {
        TcbArc::new(FuseDir {
            conn: TcbArc::clone(&self.conn),
            nodeid: inode.nodeid,
            inode,
            open: None,
        })
    }

    /// The attributes, for a filesystem that has a [`FuseAccess`].
    fn shown_attr(&self) -> Option<FuseAttr> {
        self.conn.access.get()?;
        Some(self.inode.attr())
    }

    /// `fuse_dir_changed`: this directory has another name now, or one less.
    fn changed(&self) {
        self.inode.outdate(STATX_BASIC_STATS);
        self.inode.names_changed();
    }

    /// `create_new_entry`: the answer to a request for a new `name` of a node of
    /// the type `format`. `version` as for [`FuseInode::set_attr`].
    fn new_entry(
        &self,
        name: &str,
        format: u32,
        reply: &[u8],
        version: u64,
    ) -> Result<TcbArc<FuseInode>, FsError> {
        let entry: FuseEntryOut = pod_from_bytes(reply).ok_or(EIO)?;
        let node = self.conn.accept(&entry, Some(format), version)?;
        let valid = FuseConnection::valid_until(entry.entry_valid, entry.entry_valid_nsec);
        self.inode.remember(name, Some(&node), valid, None);
        self.changed();
        Ok(node)
    }

    /// `mode` of something new without the bits of `umask`, unless the server
    /// takes them off itself (`fc->dont_mask`).
    fn masked(&self, mode: u32, umask: u32) -> u32 {
        match self.conn.has(FuseInitFlag::DontMask) {
            true => mode,
            false => mode & !umask,
        }
    }

    /// `fuse_create_open`, with FUSE_CREATE for a `name` and with FUSE_TMPFILE
    /// without one: a file made and opened in one, with these flags of open(2).
    /// `None` if the server has no such request.
    async fn create_open(
        &self,
        name: Option<&str>,
        flags: u32,
        mode: u32,
    ) -> Result<Option<TcbArc<dyn FileOps>>, FsError> {
        const ENOSYS: i32 = 38;
        let umask = request_context().umask;
        let kills = self.conn.has(FuseInitFlag::HandleKillprivV2)
            && flags & (O_TRUNC | O_EXCL) == O_TRUNC
            && !caller_keeps_suidgid();
        let prefix = pod_as_bytes(&FuseCreateIn {
            flags: flags & !O_NOCTTY,
            mode: S_IFREG | self.masked(mode, umask),
            umask,
            open_flags: if kills { FUSE_OPEN_KILL_SUIDGID } else { 0 },
        });
        let opcode = match name {
            Some(_) => FuseOpcode::Create,
            None => FuseOpcode::Tmpfile,
        };
        // `slash_name`.
        let names = [name.unwrap_or("/")];
        let reply = self.named_exchange(opcode, &prefix, &names).await?;
        if reply.error == -ENOSYS {
            return Ok(None);
        }
        let reply = reply.into_result()?;
        let open = reply.get(core::mem::size_of::<FuseEntryOut>()..);
        let open: FuseOpenOut = open.and_then(pod_from_bytes).ok_or(EIO)?;
        let node = match name {
            Some(name) => self.new_entry(name, S_IFREG, &reply, 0)?,
            None => {
                let entry: FuseEntryOut = pod_from_bytes(&reply).ok_or(EIO)?;
                self.conn.accept(&entry, Some(S_IFREG), 0)?
            }
        };
        let handle = node.opened(flags, Some(open)).await?;
        Ok(Some(TcbArc::new(FuseFile::new(node, Some(handle)))))
    }

    /// `fuse_mkdir`.
    async fn make_dir(
        &self,
        name: &str,
        mode: u16,
        umask: u16,
    ) -> Result<TcbArc<dyn DirOps>, FsError> {
        let prefix = pod_as_bytes(&FuseMkdirIn {
            mode: self.masked(mode.into(), umask.into()),
            umask: umask.into(),
        });
        let reply = self
            .named_request(FuseOpcode::Mkdir, &prefix, &[name])
            .await?;
        let node = self.new_entry(name, S_IFDIR, &reply, 0)?;
        Ok(self.dir_of(node))
    }

    /// `fuse_mknod`. `mode` has the type of the node and its permissions.
    async fn make_node(
        &self,
        name: &str,
        mode: u32,
        rdev: u32,
    ) -> Result<TcbArc<dyn FileOps>, FsError> {
        let umask = request_context().umask;
        let prefix = pod_as_bytes(&FuseMknodIn {
            mode: self.masked(mode, umask),
            rdev,
            umask,
            padding: 0,
        });
        let reply = self
            .named_request(FuseOpcode::Mknod, &prefix, &[name])
            .await?;
        let node = self.new_entry(name, mode & S_IFMT, &reply, 0)?;
        Ok(TcbArc::new(FuseFile::new(node, None)))
    }

    async fn named_request(
        &self,
        opcode: FuseOpcode,
        prefix: &[u8],
        names: &[&str],
    ) -> Result<Vec<u8>, FsError> {
        let reply = self.named_exchange(opcode, prefix, names).await?;
        reply.into_result()
    }

    async fn named_exchange(
        &self,
        opcode: FuseOpcode,
        prefix: &[u8],
        names: &[&str],
    ) -> Result<FuseReply, FsError> {
        /// `ENOENT`, `EINTR` and `EEXIST`.
        const WRONGLY_KNOWN: [i32; 3] = [-2, -4, -17];
        let name_bytes: usize = names.iter().map(|name| name.len() + 1).sum();
        let mut body = Vec::with_capacity(prefix.len() + name_bytes);
        body.extend_from_slice(prefix);
        for name in names {
            if name.as_bytes().contains(&0) {
                return Err(FsError::InvalidPath);
            }
            body.extend_from_slice(name.as_bytes());
            body.push(0);
        }
        self.inode.check_good()?;
        let extensions = match opcode {
            FuseOpcode::Create
            | FuseOpcode::Tmpfile
            | FuseOpcode::Mknod
            | FuseOpcode::Mkdir
            | FuseOpcode::Symlink => self.create_extensions(),
            _ => Vec::new(),
        };
        let reply = (self.conn)
            .exchange_extended(opcode, self.nodeid, &body, &extensions)
            .await?;
        // A name that is there after all, or one that is not: what is known of
        // it is wrong.
        if WRONGLY_KNOWN.contains(&reply.error) {
            for name in names {
                self.inode.forget_entry(name);
            }
        }
        Ok(reply)
    }

    /// `get_create_ext`: what the server gets to know beside a request for
    /// something new.
    fn create_extensions(&self) -> Vec<u8> {
        let mut extensions = Vec::new();
        let flags = self.conn.negotiated_flags();
        if flags & FUSE_SECURITY_CTX != 0 {
            // No security module here has a context for it.
            extensions.extend(pod_as_bytes(&FuseSecctxHeader {
                size: core::mem::size_of::<FuseSecctxHeader>() as u32,
                nr_secctx: 0,
            }));
        }
        if flags & FUSE_CREATE_SUPP_GROUP != 0 {
            // `get_create_supp_group`: a directory with the set-group-ID bit
            // gives its group on, whoever that is.
            let group = self.inode.attr().gid;
            let in_group = |provider: &FuseCallerProvider| (provider.in_group)(group);
            let supplementary = group != u32::MAX
                && group != request_context().gid
                && caller_provider().is_some_and(in_group);
            if supplementary {
                extensions.extend(pod_as_bytes(&FuseExtHeader {
                    size: 16,
                    type_: FUSE_EXT_GROUPS,
                }));
                extensions.extend(1u32.to_ne_bytes());
                extensions.extend(group.to_ne_bytes());
            }
        }
        extensions
    }

    /// `fuse_lookup`: the node of `name` in this directory. The server is asked
    /// only where it has not said, for some time, what that is.
    async fn find(&self, name: &str) -> Result<TcbArc<FuseInode>, FsError> {
        self.inode.check_good()?;
        let known = self.inode.known_entry(name);
        // Kept until the server has answered: see `known_entry`.
        let _expired = match known {
            Some((node, true)) => {
                if node.as_ref().is_some_and(|node| node.was_listed()) {
                    self.inode.advise_attributes();
                }
                return node.ok_or(FsError::NotFound);
            }
            Some((node, false)) => node,
            None => {
                self.inode.advise_attributes();
                None
            }
        };
        if name.len() > self.conn.name_max() as usize {
            return Err(FsError::NameTooLong);
        }
        // LOOKUP body is the NUL-terminated child name.
        let mut body = Vec::with_capacity(name.len() + 1);
        body.extend_from_slice(name.as_bytes());
        body.push(0);
        let lock = self.inode.lock_names().await?;
        let (changes, version) = (self.conn.entry_changes(), self.conn.attr_version());
        let reply = self
            .conn
            .request(FuseOpcode::Lookup, self.nodeid, body)
            .await;
        drop(lock);
        let reply = match reply {
            // Not there, and nothing said about for how long.
            Err(FsError::NotFound) => {
                self.inode.remember(name, None, 0, Some(changes));
                return Err(FsError::NotFound);
            }
            reply => reply?,
        };
        let entry: FuseEntryOut = pod_from_bytes(&reply).ok_or(EIO)?;
        let valid = FuseConnection::valid_until(entry.entry_valid, entry.entry_valid_nsec);
        // No node: the server says for how long there will be none
        // (`fuse_lookup_name`).
        if entry.nodeid == 0 {
            self.inode.remember(name, None, valid, Some(changes));
            return Err(FsError::NotFound);
        }
        let node = self.conn.accept(&entry, None, version)?;
        (self.inode).remember(name, Some(&node), valid, Some(changes));
        Ok(node)
    }

    /// `name` in this directory is gone (`fuse_entry_unlinked`).
    fn unlinked(&self, name: &str) {
        self.conn.names_changed();
        if let Some(Some(node)) = self.inode.forget_entry(name) {
            {
                let mut known = node.known.lock();
                // An answer from before this does not count.
                known.version = self.conn.next_attr_version();
                known.attr.nlink = match node.format {
                    S_IFDIR => 0,
                    _ => known.attr.nlink.saturating_sub(1),
                };
            }
            node.touch_ctime();
        }
        self.changed();
    }

    /// `fuse_rename_common`, and what becomes of the names. `flags` are of
    /// renameat2(2).
    async fn rename_entry(
        &self,
        name: &str,
        target: &FuseDir,
        new_name: &str,
        flags: u32,
    ) -> Result<(), FsError> {
        const RENAME_EXCHANGE: u32 = 2;
        let (opcode, prefix) = if flags == 0 {
            (
                FuseOpcode::Rename,
                pod_as_bytes(&FuseRenameIn {
                    newdir: target.nodeid,
                }),
            )
        } else {
            (
                FuseOpcode::Rename2,
                pod_as_bytes(&FuseRename2In {
                    newdir: target.nodeid,
                    flags,
                    padding: 0,
                }),
            )
        };
        let renamed = self.named_request(opcode, &prefix, &[name, new_name]).await;
        if let Err(error) = renamed {
            if matches!(error, FsError::NotFound | FsError::Interrupted) {
                target.inode.forget_entry(new_name);
            }
            return Err(error);
        }
        if flags & RENAME_EXCHANGE != 0 {
            self.conn.names_changed();
            for node in [
                self.inode.forget_entry(name),
                target.inode.forget_entry(new_name),
            ]
            .into_iter()
            .flatten()
            .flatten()
            {
                node.touch_ctime();
            }
        } else {
            target.unlinked(new_name);
            if let Some((Some(node), _)) = self.inode.known_entry(name) {
                node.touch_ctime();
            }
            self.inode.move_entry(name, &target.inode, new_name);
        }
        self.changed();
        target.changed();
        Ok(())
    }

    /// `fuse_link`: `name` in this directory for `node`.
    async fn link_entry(&self, node: &FuseInode, name: &str) -> Result<(), FsError> {
        let prefix = pod_as_bytes(&FuseLinkIn {
            oldnodeid: node.nodeid,
        });
        let reply = self
            .named_request(FuseOpcode::Link, &prefix, &[name])
            .await?;
        self.new_entry(name, node.format, &reply, 0)?;
        if node.keeps_size() {
            node.touch_ctime();
        }
        Ok(())
    }
}

impl DirOps for FuseDir {
    fn admits_caller(&self) -> bool {
        self.conn.admits_caller()
    }

    fn mode_check(&self) -> ModeCheck {
        if self.conn.access.get().is_none() {
            ModeCheck::Vfs
        } else if self.conn.server_decides() {
            ModeCheck::Server
        } else if self.inode.outdated(STATX_PERMISSION, StatSync::AsStat) {
            ModeCheck::Refresh
        } else {
            ModeCheck::Cached
        }
    }

    /// `fuse_perm_getattr`.
    fn refresh_mode<'a>(&'a self) -> FsFuture<'a, ()> {
        Box::pin(self.inode.getattr(None))
    }

    fn dir_attrs_due(&self, mask: u32, sync: StatSync) -> bool {
        self.inode.outdated(mask, sync)
    }

    fn inode_attrs(&self) -> InodeAttrs {
        self.inode.inode_attrs()
    }

    fn dir_mtime_ns(&self) -> crate::WallNs {
        self.inode_attrs().mtime_ns
    }

    fn inode_key(&self) -> InodeKey {
        self.inode.inode_key()
    }

    fn dir_fileattr_get<'a>(&'a self, fsx: bool) -> FsFuture<'a, FileAttr> {
        Box::pin(async move {
            if !self.conn.admits_caller() {
                return Err(FsError::PermissionDenied);
            }
            let handle = self.open_handle(O_LARGEFILE).await?;
            let file = (handle.fh(), FUSE_IOCTL_DIR);
            let attr = self.conn.fileattr_get(self.nodeid, file, fsx).await;
            let _ = self.release_handle(handle).await;
            attr
        })
    }

    fn dir_fileattr_set<'a>(&'a self, attr: FileAttr) -> FsFuture<'a, ()> {
        Box::pin(async move {
            if !self.conn.admits_caller() {
                return Err(FsError::PermissionDenied);
            }
            let handle = self.open_handle(O_LARGEFILE).await?;
            let file = (handle.fh(), FUSE_IOCTL_DIR);
            let set = self.conn.fileattr_set(self.nodeid, file, attr).await;
            let _ = self.release_handle(handle).await;
            set
        })
    }

    fn dir_access<'a>(&'a self, mask: u32, real_ids: bool) -> FsFuture<'a, ()> {
        Box::pin(async move { self.conn.request_access(self.nodeid, mask, real_ids).await })
    }

    /// Explicit FRAME declaration: FUSE connection/inode state is shared FRAME core; the daemon is userspace. Retained
    /// allocations are shared-heap and FRAME-reachable from
    /// every scope; see `ioctl_domain` module docs.
    fn ioctl_domain(&self) -> narf_lib::id::DomainId {
        narf_lib::id::DomainId::FRAME
    }
    fn ioctl_async<'a>(
        &'a self,
        cmd: u32,
        arg: u64,
        input: &'a [u8],
        out_size: usize,
    ) -> FsFuture<'a, FsIoctlReply> {
        Box::pin(async move {
            if !self.conn.has(FuseInitFlag::HasIoctlDir) {
                return Err(FsError::Unsupported);
            }
            let handle = self.open_handle(O_LARGEFILE).await?;
            let in_size = u32::try_from(input.len()).map_err(|_| FsError::InvalidData)?;
            let out_size_u32 = u32::try_from(out_size).map_err(|_| FsError::InvalidData)?;
            let mut body = pod_as_bytes(&FuseIoctlIn {
                fh: handle.fh(),
                flags: FUSE_IOCTL_DIR,
                cmd,
                arg,
                in_size,
                out_size: out_size_u32,
            });
            body.extend_from_slice(input);
            let reply = self
                .conn
                .request(FuseOpcode::Ioctl, self.nodeid, body)
                .await;
            let _ = self.release_handle(handle).await;
            let reply = reply?;
            let out: FuseIoctlOut = pod_from_bytes(&reply).ok_or(FsError::InvalidData)?;
            if out.flags & FUSE_IOCTL_RETRY != 0 || out.in_iovs != 0 || out.out_iovs != 0 {
                return Err(FsError::InvalidData);
            }
            let data = reply
                .get(core::mem::size_of::<FuseIoctlOut>()..)
                .ok_or(FsError::InvalidData)?;
            if data.len() > out_size {
                return Err(FsError::InvalidData);
            }
            Ok(FsIoctlReply {
                result: out.result,
                output: data.to_vec(),
            })
        })
    }

    fn set_xattr<'a>(&'a self, name: &'a str, value: &'a [u8], flags: u32) -> FsFuture<'a, ()> {
        Box::pin(async move {
            let set = self.conn.set_xattr(self.nodeid, name, value, flags);
            set.await?;
            self.inode.touch_ctime();
            Ok(())
        })
    }

    fn get_xattr<'a>(&'a self, name: &'a str) -> FsFuture<'a, Vec<u8>> {
        Box::pin(self.conn.get_xattr(self.nodeid, name))
    }

    fn list_xattr<'a>(&'a self) -> FsFuture<'a, Vec<u8>> {
        Box::pin(self.conn.list_xattr(self.nodeid))
    }

    fn remove_xattr<'a>(&'a self, name: &'a str) -> FsFuture<'a, ()> {
        Box::pin(async move {
            self.conn.remove_xattr(self.nodeid, name).await?;
            self.inode.touch_ctime();
            Ok(())
        })
    }

    fn access_acl_present(&self) -> Option<bool> {
        if self.conn.has(FuseInitFlag::PosixAcl) {
            None
        } else {
            Some(false)
        }
    }

    fn dir_mode(&self) -> u16 {
        self.shown_attr()
            .map_or(0o755, |attr| (attr.mode & 0o7777) as u16)
    }

    fn set_dir_mode_async<'a>(&'a self, perms: u16) -> FsFuture<'a, ()> {
        let input = FuseSetattrIn {
            valid: FATTR_MODE,
            mode: S_IFDIR | u32::from(perms),
            ..Default::default()
        };
        Box::pin(self.inode.setattr(input, None))
    }

    fn set_dir_times_async<'a>(
        &'a self,
        atime_ns: Option<WallNs>,
        mtime_ns: Option<WallNs>,
    ) -> FsFuture<'a, ()> {
        self.set_new_dir_times(NewTimes {
            atime_ns,
            mtime_ns,
            ..Default::default()
        })
    }

    fn set_new_dir_times<'a>(&'a self, times: NewTimes) -> FsFuture<'a, ()> {
        Box::pin(self.inode.set_times(times, None))
    }

    fn dir_owners(&self) -> (u32, u32) {
        self.shown_attr()
            .map_or((0, 0), |attr| (attr.uid, attr.gid))
    }

    fn set_dir_owners_async<'a>(&'a self, uid: u32, gid: u32) -> FsFuture<'a, ()> {
        let input = FuseSetattrIn {
            valid: FATTR_UID | FATTR_GID,
            uid,
            gid,
            ..Default::default()
        };
        Box::pin(self.inode.setattr(input, None))
    }

    fn fs_stack_depth(&self) -> u32 {
        self.conn.stack_depth()
    }

    fn ino(&self) -> u64 {
        self.inode.ino()
    }

    fn lookup(&self, _name: &str) -> Option<TcbArc<dyn FileOps>> {
        // Synchronous lookup can't drive the async transport; callers use
        // `lookup_async`. Returning None here forces the async path.
        None
    }

    // No synchronous answer: `lookup`'s `None` is not proof of absence, so
    // the fallible forms say so and the VFS caches nothing from them.
    fn try_lookup(&self, _name: &str) -> Result<TcbArc<dyn FileOps>, FsError> {
        Err(FsError::Unsupported)
    }

    fn try_lookup_dir(&self, _name: &str) -> Result<TcbArc<dyn DirOps>, FsError> {
        Err(FsError::Unsupported)
    }

    fn lookup_async<'a>(&'a self, name: &'a str) -> FsFuture<'a, TcbArc<dyn FileOps>> {
        Box::pin(async move {
            let node = self.find(name).await?;
            if node.format == S_IFDIR {
                // No file: a walk goes on with `lookup_dir_async`.
                return Err(FsError::NotFound);
            }
            Ok(TcbArc::new(FuseFile::new(node, None)) as TcbArc<dyn FileOps>)
        })
    }

    fn lookup_dir(&self, _name: &str) -> Option<TcbArc<dyn DirOps>> {
        None
    }

    fn lookup_dir_async<'a>(&'a self, name: &'a str) -> FsFuture<'a, TcbArc<dyn DirOps>> {
        Box::pin(async move {
            let node = self.find(name).await?;
            if node.format != S_IFDIR {
                return Err(FsError::NotFound);
            }
            Ok(self.dir_of(node))
        })
    }

    fn fsync<'a>(&'a self, data_only: bool) -> FsFuture<'a, ()> {
        Box::pin(async move {
            // `fuse_dir_fsync`.
            let open = match &self.open {
                Some(open) => TcbArc::clone(open),
                None => TcbArc::new(self.open_handle(O_LARGEFILE).await?),
            };
            let body = pod_as_bytes(&FuseFsyncIn {
                fh: open.fh(),
                fsync_flags: if data_only { FUSE_FSYNC_FDATASYNC } else { 0 },
                padding: 0,
            });
            self.conn
                .request_optional(
                    request_context(),
                    &self.conn.no_fsyncdir,
                    FuseOpcode::FsyncDir,
                    self.nodeid,
                    body,
                )
                .await
        })
    }

    fn syncfs<'a>(&'a self) -> FsFuture<'a, ()> {
        Box::pin(async move { self.conn.request_syncfs().await })
    }

    fn iter<'a>(&'a self) -> Box<dyn Iterator<Item = DirEntry> + 'a> {
        // Names live in daemon replies (owned), not `&'static str`; readdir
        // goes through `enumerate_async`.
        Box::new(core::iter::empty())
    }

    fn enumerate_async<'a>(
        &'a self,
        cursor: usize,
        max: usize,
    ) -> FsFuture<'a, Vec<(String, FileType)>> {
        Box::pin(async move {
            // FUSE_READDIR needs a directory `fh` from FUSE_OPENDIR; this
            // stateless form opens one for the whole listing.
            let handle = self.open_handle(O_LARGEFILE).await?;
            let entries = self
                .read_dir_at(&handle, crate::DIR_POS_FIRST, usize::MAX)
                .await;
            let _ = self.release_handle(handle).await;
            Ok(entries?
                .into_iter()
                .filter(|entry| entry.name != "." && entry.name != "..")
                .skip(cursor)
                .take(max)
                .map(|entry| (entry.name, entry.file_type))
                .collect())
        })
    }

    fn readdir_async<'a>(&'a self, pos: u64, max: usize) -> FsFuture<'a, Vec<crate::ReaddirEntry>> {
        Box::pin(async move {
            let handle = self.open_handle(O_LARGEFILE).await?;
            let entries = self.read_dir_at(&handle, pos, max).await;
            let _ = self.release_handle(handle).await;
            entries
        })
    }

    fn open_dir<'a>(&'a self, flags: u32) -> Option<FsFuture<'a, TcbArc<dyn DirOps>>> {
        Some(Box::pin(async move {
            let open = self.open_handle(flags).await?;
            Ok(TcbArc::new(FuseDir {
                conn: TcbArc::clone(&self.conn),
                nodeid: self.nodeid,
                inode: TcbArc::clone(&self.inode),
                open: Some(TcbArc::new(open)),
            }) as TcbArc<dyn DirOps>)
        }))
    }

    fn unopened(&self) -> Option<TcbArc<dyn DirOps>> {
        self.open.as_ref()?;
        Some(self.dir_of(TcbArc::clone(&self.inode)))
    }

    /// `fuse_dir_open`: `nonseekable_open` with FOPEN_NONSEEKABLE and FOPEN_STREAM.
    fn positioned(&self) -> bool {
        self.open.as_ref().is_none_or(|open| open.positioned())
    }

    /// `fuse_readdir`: every read of an open directory goes to the server
    /// with the one handle FUSE_OPENDIR gave that open (`fuse_file::fh`),
    /// which is released when the open goes. Servers keep a directory
    /// stream per handle — libfuse fills it once and serves offsets into
    /// it — so the offsets it hands out stay meaningful between reads.
    fn readdir_stream_async<'a>(
        &'a self,
        stream: &'a crate::DirStream,
        pos: u64,
        max: usize,
    ) -> FsFuture<'a, Vec<crate::ReaddirEntry>> {
        Box::pin(async move {
            let handle = match (&self.open, stream.get::<FuseDirHandle>()) {
                (Some(open), _) => TcbArc::clone(open),
                (None, Some(handle)) => handle,
                (None, None) => {
                    let handle = TcbArc::new(self.open_handle(O_LARGEFILE).await?);
                    stream.set(Some(handle.clone()));
                    handle
                }
            };
            self.read_dir_at(&handle, pos, max).await
        })
    }

    fn create<'a>(&'a self, name: &'a str) -> FsFuture<'a, TcbArc<dyn FileOps>> {
        self.create_with_attrs(name, 0o644, 0, 0)
    }

    /// `fuse_create`. The server gives the file its owner itself: the request
    /// says who is asking.
    fn create_with_attrs<'a>(
        &'a self,
        name: &'a str,
        perms: u16,
        _uid: u32,
        _gid: u32,
    ) -> FsFuture<'a, TcbArc<dyn FileOps>> {
        Box::pin(self.make_node(name, S_IFREG | u32::from(perms & 0o7777), 0))
    }

    /// `fuse_atomic_open`, `fuse_tmpfile` and `fuse_mknod`. A server that has no
    /// FUSE_CREATE (`fc->no_create`) makes the file with FUSE_MKNOD, and it is
    /// opened like any other.
    fn create_served<'a>(
        &'a self,
        what: ServedCreate<'a>,
        mode: u16,
    ) -> Option<FsFuture<'a, TcbArc<dyn FileOps>>> {
        let mode = u32::from(mode & 0o7777);
        Some(Box::pin(async move {
            match what {
                ServedCreate::Open { name, flags } => {
                    if !self.conn.no_create.load(Ordering::Acquire) {
                        if let Some(file) = self.create_open(Some(name), flags, mode).await? {
                            return Ok(file);
                        }
                        self.conn.no_create.store(true, Ordering::Release);
                    }
                    self.make_node(name, S_IFREG | mode, 0).await
                }
                ServedCreate::Tmpfile { flags } => {
                    if !self.conn.no_tmpfile.load(Ordering::Acquire) {
                        if let Some(file) = self.create_open(None, flags, mode).await? {
                            return Ok(file);
                        }
                        self.conn.no_tmpfile.store(true, Ordering::Release);
                    }
                    Err(FsError::OperationNotSupported)
                }
                ServedCreate::Node {
                    name,
                    file_type,
                    rdev,
                } => {
                    let format = node_format(file_type).ok_or(FsError::InvalidData)?;
                    self.make_node(name, format | mode, rdev as u32).await
                }
            }
        }))
    }

    fn mkdir<'a>(&'a self, name: &'a str) -> FsFuture<'a, TcbArc<dyn DirOps>> {
        Box::pin(async move { self.make_dir(name, 0o755, 0).await })
    }

    /// `fuse_mkdir`: here too it is the server that gives the owner.
    fn mkdir_with_attrs<'a>(
        &'a self,
        name: &'a str,
        attrs: crate::NewDirAttrs,
    ) -> FsFuture<'a, TcbArc<dyn DirOps>> {
        Box::pin(async move { self.make_dir(name, attrs.perms, 0).await })
    }

    fn mkdir_with_mode<'a>(
        &'a self,
        name: &'a str,
        mode: u16,
        umask: u16,
    ) -> Option<FsFuture<'a, TcbArc<dyn DirOps>>> {
        Some(Box::pin(
            async move { self.make_dir(name, mode, umask).await },
        ))
    }

    fn mknod<'a>(
        &'a self,
        name: &'a str,
        file_type: FileType,
        rdev: u64,
    ) -> FsFuture<'a, TcbArc<dyn FileOps>> {
        self.mknod_with_attrs(name, file_type, rdev, 0o600, 0, 0)
    }

    /// `fuse_mknod`. As with a file, the owner is the server's to give.
    fn mknod_with_attrs<'a>(
        &'a self,
        name: &'a str,
        file_type: FileType,
        rdev: u64,
        perms: u16,
        _uid: u32,
        _gid: u32,
    ) -> FsFuture<'a, TcbArc<dyn FileOps>> {
        Box::pin(async move {
            let format = node_format(file_type).ok_or(FsError::InvalidData)?;
            let mode = format | u32::from(perms & 0o7777);
            self.make_node(name, mode, rdev as u32).await
        })
    }

    fn create_socket<'a>(&'a self, name: &'a str, perms: u16) -> FsFuture<'a, TcbArc<dyn FileOps>> {
        Box::pin(async move { self.make_node(name, S_IFSOCK | u32::from(perms), 0).await })
    }

    /// As with any node of a FUSE filesystem, it is the server that gives it an
    /// owner: the request says who is asking.
    fn create_socket_with_attrs<'a>(
        &'a self,
        name: &'a str,
        perms: u16,
        _uid: u32,
        _gid: u32,
    ) -> FsFuture<'a, TcbArc<dyn FileOps>> {
        self.create_socket(name, perms)
    }

    fn unlink<'a>(&'a self, name: &'a str) -> FsFuture<'a, ()> {
        Box::pin(async move {
            self.named_request(FuseOpcode::Unlink, &[], &[name]).await?;
            self.unlinked(name);
            Ok(())
        })
    }

    fn rmdir<'a>(&'a self, name: &'a str) -> FsFuture<'a, ()> {
        Box::pin(async move {
            self.named_request(FuseOpcode::Rmdir, &[], &[name]).await?;
            self.unlinked(name);
            Ok(())
        })
    }

    fn rename<'a>(&'a self, old_name: &'a str, new_name: &'a str) -> FsFuture<'a, ()> {
        Box::pin(self.rename_entry(old_name, self, new_name, 0))
    }

    fn supports_exchange(&self) -> bool {
        true
    }

    fn rename_to<'a>(
        &'a self,
        old_name: &'a str,
        new_dir: &'a dyn DirOps,
        new_name: &'a str,
        flags: u32,
    ) -> FsFuture<'a, ()> {
        Box::pin(async move {
            let target = new_dir
                .as_any()
                .and_then(|any| any.downcast_ref::<FuseDir>())
                .ok_or(FsError::Unsupported)?;
            if !TcbArc::ptr_eq(&self.conn, &target.conn) {
                return Err(FsError::Unsupported);
            }
            self.rename_entry(old_name, target, new_name, flags).await
        })
    }

    /// The server makes the whiteout, for the user in the request's header.
    fn rename_whiteout<'a>(
        &'a self,
        old_name: &'a str,
        new_dir: &'a dyn DirOps,
        new_name: &'a str,
        noreplace: bool,
        _owner: (u32, u32),
    ) -> FsFuture<'a, ()> {
        const RENAME_WHITEOUT: u32 = 4;
        let flags = RENAME_WHITEOUT | u32::from(noreplace);
        self.rename_to(old_name, new_dir, new_name, flags)
    }

    fn link<'a>(&'a self, old_name: &'a str, new_name: &'a str) -> FsFuture<'a, ()> {
        Box::pin(async move {
            let old = self.find(old_name).await?;
            self.link_entry(&old, new_name).await
        })
    }

    fn link_to<'a>(
        &'a self,
        old_name: &'a str,
        new_dir: &'a dyn DirOps,
        new_name: &'a str,
    ) -> FsFuture<'a, ()> {
        Box::pin(async move {
            let target = new_dir
                .as_any()
                .and_then(|any| any.downcast_ref::<FuseDir>())
                .ok_or(FsError::Unsupported)?;
            if !TcbArc::ptr_eq(&self.conn, &target.conn) {
                return Err(FsError::Unsupported);
            }
            let old = self.find(old_name).await?;
            target.link_entry(&old, new_name).await
        })
    }

    fn link_node<'a>(&'a self, name: &'a str, node: TcbArc<dyn FileOps>) -> FsFuture<'a, ()> {
        Box::pin(async move {
            // Both rejections are `vfs_link`'s `dir->i_sb != inode->i_sb`:
            // a node that is not a `FuseFile`, and one from a different FUSE
            // connection, are each an inode from another filesystem. Reported
            // as `Unsupported` this reached userspace as EOPNOTSUPP, which
            // says the operation is not available here — when the truth is
            // that it is not available across THESE TWO endpoints, and `cp`
            // and `mv` branch on EXDEV to fall back to a copy.
            let source = node
                .as_any()
                .and_then(|any| any.downcast_ref::<FuseFile>())
                .ok_or(FsError::CrossDevice)?;
            if !TcbArc::ptr_eq(&self.conn, &source.conn) {
                return Err(FsError::CrossDevice);
            }
            if source.inode.unlinkable.load(Ordering::Relaxed) {
                return Err(FsError::NotFound);
            }
            self.link_entry(&source.inode, name).await
        })
    }

    /// `fuse_tmpfile`. As with a file that has a name, the server gives it its
    /// owner.
    fn tmpfile<'a>(&'a self, mode: u32, _uid: u32, _gid: u32) -> FsFuture<'a, TcbArc<dyn FileOps>> {
        Box::pin(async move {
            let made = self.create_open(None, O_RDWR | O_LARGEFILE, mode & 0o7777);
            made.await?.ok_or(FsError::Unsupported)
        })
    }

    fn supports_tmpfile(&self) -> bool {
        true
    }

    fn symlink<'a>(&'a self, name: &'a str, target: &'a str) -> FsFuture<'a, TcbArc<dyn FileOps>> {
        Box::pin(async move {
            let reply = self
                .named_request(FuseOpcode::Symlink, &[], &[name, target])
                .await?;
            let node = self.new_entry(name, S_IFLNK, &reply, 0)?;
            Ok(TcbArc::new(FuseFile::new(node, None)) as TcbArc<dyn FileOps>)
        })
    }

    /// `fuse_symlink`. As with a file, the owner is the server's to give.
    fn symlink_with_owner<'a>(
        &'a self,
        name: &'a str,
        target: &'a str,
        _uid: u32,
        _gid: u32,
    ) -> FsFuture<'a, TcbArc<dyn FileOps>> {
        self.symlink(name, target)
    }

    fn as_any(&self) -> Option<&dyn core::any::Any> {
        Some(self)
    }
}

/// A mounted FUSE filesystem. Holds the shared connection; its root is the
/// well-known nodeid 1.
pub struct FuseFs {
    name: String,
    /// `fuse`, or `fuse.<subtype>` (`show_type` appends `sb->s_subtype`).
    fs_type: String,
    conn: TcbArc<FuseConnection>,
    root: TcbArc<FuseDir>,
    /// This superblock has left the connection's mount count, at its
    /// shutdown ([`FsInstance::kill_sb`]) or, never shut down, at drop.
    removed: AtomicBool,
}

impl core::fmt::Debug for FuseFs {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("FuseFs")
            .field("name", &self.name)
            .field("conn", &self.conn)
            .finish()
    }
}

impl FuseFs {
    /// Build a `FuseFs` over an existing connection (recovered from the
    /// mount's `fd=N`). The FUSE_INIT handshake must be driven separately
    /// via [`FuseFs::init`] before the FS is usable.
    ///
    /// `name` is the subtype (`portal` for a `fuse.portal` mount), or `fuse`
    /// / `fuseblk` for a mount without one; the listed type follows from it.
    pub fn new(name: impl Into<String>, conn: TcbArc<FuseConnection>) -> Self {
        conn.ensure_sysfs();
        let name = name.into();
        let fs_type = match name.as_str() {
            "fuse" | "fuseblk" => name.clone(),
            subtype => alloc::format!("fuse.{subtype}"),
        };
        conn.add_mount();
        // `fuse_get_root_inode`.
        let entry = FuseEntryOut {
            nodeid: FUSE_ROOT_ID,
            attr: FuseAttr {
                mode: S_IFDIR,
                ..Default::default()
            },
            ..Default::default()
        };
        let root = TcbArc::new(FuseDir {
            inode: conn.iget(&entry, 0),
            conn: TcbArc::clone(&conn),
            nodeid: FUSE_ROOT_ID,
            open: None,
        });
        FuseFs {
            name,
            fs_type,
            conn,
            root,
            removed: AtomicBool::new(false),
        }
    }

    /// Restrict who may use the filesystem, as a mount from user space does.
    /// One the kernel sets up itself is open to all, as
    /// `virtio_fs_ctx_set_defaults` sets `allow_other`. A connection keeps
    /// what its first mount gave it.
    pub fn with_access(self, access: FuseAccess) -> Self {
        let _ = self.conn.access.set(access);
        self
    }

    /// The shared connection, e.g. so a caller can drive the daemon side.
    pub fn connection(&self) -> TcbArc<FuseConnection> {
        TcbArc::clone(&self.conn)
    }

    /// Drive the FUSE_INIT handshake: send our version + feature flags and
    /// accept the daemon's negotiated reply. Must be awaited (concurrently
    /// with the daemon) before the mount serves traffic.
    pub async fn init(&self) -> Result<FuseInitOut, FsError> {
        let unique = self.send_init()?;
        self.process_init_reply(unique).await
    }

    /// `fuse_send_init`: queue FUSE_INIT, ahead of every request a user of
    /// the mount can make: those wait for its end. Returns what
    /// [`Self::process_init_reply`] waits for.
    pub fn send_init(&self) -> Result<u64, FsError> {
        if !self.conn.is_connected() {
            return Err(FsError::NotConnected);
        }
        self.conn.init_started();
        let body = pod_as_bytes(&FuseInitIn {
            major: FUSE_KERNEL_VERSION,
            minor: FUSE_KERNEL_MINOR_VERSION,
            max_readahead: cache::READAHEAD_PAGES * PAGE_SIZE as u32,
            flags: FUSE_SUPPORTED_INIT_FLAGS as u32,
            flags2: (FUSE_SUPPORTED_INIT_FLAGS >> 32) as u32,
            unused: [0; 11],
        });
        // FUSE_INIT is addressed to nodeid 0 and names no caller
        // (`args.nocreds`).
        Ok(self
            .conn
            .submit_as(FuseRequestContext::default(), FuseOpcode::Init, 0, &body))
    }

    /// `process_init_reply`: wait for the daemon's answer to the FUSE_INIT
    /// that [`Self::send_init`] queued, and take over what it negotiated.
    pub async fn process_init_reply(&self, unique: u64) -> Result<FuseInitOut, FsError> {
        let out = self.take_init_reply(unique).await;
        self.conn.init_ended(out.is_ok());
        out
    }

    async fn take_init_reply(&self, unique: u64) -> Result<FuseInitOut, FsError> {
        let reply = self.conn.await_reply(FuseOpcode::Init, unique).await?;
        if reply.error != 0 {
            return Err(errno_to_fs_error(reply.error));
        }
        let reply = reply.body;
        if reply.len() < 8 || reply.len() > core::mem::size_of::<FuseInitOut>() {
            return Err(FsError::InvalidData);
        }
        let mut padded = [0u8; core::mem::size_of::<FuseInitOut>()];
        padded[..reply.len()].copy_from_slice(&reply);
        let out: FuseInitOut = pod_from_bytes(&padded).ok_or(FsError::InvalidData)?;
        if out.major != FUSE_KERNEL_VERSION || out.minor < 5 {
            return Err(FsError::Unsupported);
        }
        let minor = core::cmp::min(out.minor, FUSE_KERNEL_MINOR_VERSION);
        let mut flags = (u64::from(out.flags) & FUSE_SUPPORTED_INIT_FLAGS)
            | if out.flags & FuseInitFlag::InitExt as u32 != 0 {
                ((out.flags2 as u64) << 32) & FUSE_SUPPORTED_INIT_FLAGS
            } else {
                0
            };
        // `process_init_reply`: not together with FUSE_WRITEBACK_CACHE, where the
        // size and the times of a file are the kernel's, and not a backing's.
        let depth = match flags & FuseInitFlag::WritebackCache as u64 {
            0 => out.max_stack_depth,
            _ => 0,
        };
        if !self.conn.decide_stack_depth(flags, depth) {
            flags &= !FUSE_PASSTHROUGH;
        }
        let max_write = core::cmp::max(out.max_write, 4096);
        let max_pages = if flags & FuseInitFlag::MaxPages as u64 != 0 {
            out.max_pages.clamp(1, MAX_PAGES_LIMIT)
        } else {
            32
        };
        self.conn.negotiated_minor.store(minor, Ordering::Release);
        self.conn.negotiated_flags.store(flags, Ordering::Release);
        self.conn.max_write.store(max_write, Ordering::Release);
        self.conn.max_pages.store(max_pages, Ordering::Release);
        if (1..=1_000_000_000).contains(&out.time_gran) {
            self.conn.time_gran.store(out.time_gran, Ordering::Release);
        }
        // `process_init_reply`: a server before 7.6 does not say how far.
        let readahead = match minor {
            0..=5 => self.conn.max_read() as u32,
            _ => out.max_readahead,
        };
        let readahead_pages = cache::READAHEAD_PAGES.min(readahead / PAGE_SIZE as u32);
        (self.conn.readahead_pages).store(readahead_pages, Ordering::Release);
        if flags & FUSE_REQUEST_TIMEOUT != 0 && out.request_timeout != 0 {
            self.conn
                .request_timeout_secs
                .store(core::cmp::max(out.request_timeout, 15), Ordering::Release);
            self.conn.watch_background();
        }
        if minor >= 13 {
            if out.max_background != 0 {
                self.conn
                    .max_background
                    .store(u32::from(out.max_background), Ordering::Release);
            }
            if out.congestion_threshold != 0 {
                self.conn
                    .congestion_threshold
                    .store(u32::from(out.congestion_threshold), Ordering::Release);
            }
        }
        Ok(out)
    }
}

impl Drop for FuseConnection {
    fn drop(&mut self) {
        if let Some((_, bdi)) = self.page_cache.get() {
            bdi.unregister();
        }
        {
            if !self.sysfs_registered.load(Ordering::Acquire) {
                return;
            }
            let root = crate::sysfs::get_root();
            if let Some(connections) = root
                .get_child("fs")
                .and_then(|fs| fs.get_child("fuse"))
                .and_then(|fuse| fuse.get_child("connections"))
            {
                connections.remove_child(&alloc::format!("{}", self.connection_id));
            }
        }
    }
}

impl Drop for FuseFs {
    fn drop(&mut self) {
        let last = !self.removed.swap(true, Ordering::AcqRel) && self.conn.remove_mount();
        if !self.conn.is_unmounted() {
            self.conn.send_destroy();
        }
        if last {
            self.conn.clear_entries();
        }
    }
}

impl FsInstance for FuseFs {
    /// `fuse_sb_destroy`: the connection's last superblock sends DESTROY
    /// and aborts the connection (`fuse_conn_destroy`) before the generic
    /// shutdown syncs, so that sync's FUSE_SYNCFS fails with -ENOTCONN. It
    /// waited on the daemon instead: one that had stopped answering, or a
    /// descriptor nobody served, held the shutdown, and every superblock
    /// queued behind it on the deferred worker, forever.
    fn kill_sb(&self) {
        if !self.removed.swap(true, Ordering::AcqRel) && self.conn.remove_mount() {
            self.conn.unmounted();
        }
    }

    fn root(&self) -> TcbArc<dyn DirOps> {
        TcbArc::clone(&self.root) as TcbArc<dyn DirOps>
    }

    fn show_options(&self) -> String {
        self.conn
            .access
            .get()
            .map_or_else(String::new, FuseAccess::show_options)
    }

    /// `fuse_parse_param` ignores the options of a mount(2) remount, which
    /// mount(8) takes from the mount listing. LINUX-GAP: `fsconfig(2)` on an
    /// `fspick(2)` context gets EINVAL for them, and here ignores them too.
    fn reconfigure(&self, _options: &str) -> Result<(), FsError> {
        Ok(())
    }

    fn name(&self) -> &str {
        &self.name
    }

    fn fs_type(&self) -> &str {
        &self.fs_type
    }

    /// `process_init_reply`: `fuse_export_fid_operations`, which only encode.
    fn finds_by_handle(&self) -> bool {
        !self.conn.no_export_support()
    }

    /// `fuse_get_dentry`: `if (!fc->export_support) goto out_err;`.
    fn looks_up_handles(&self) -> bool {
        self.conn.export_support()
    }

    fn bdi(&self) -> Option<TcbArc<BackingDevInfo>> {
        self.conn.page_cache.get().map(|(_, bdi)| bdi.clone())
    }

    /// `fuse_statfs` zero-fills the result and `convert_fuse_statfs` copies
    /// no fsid from the daemon.
    fn statfs_fsid(&self) -> Option<u64> {
        Some(0)
    }

    /// `fuse_fill_super`: `sb->s_magic = FUSE_SUPER_MAGIC` whatever the
    /// subtype this instance is named by.
    fn magic(&self) -> u64 {
        crate::super_magic::FUSE_SUPER_MAGIC
    }

    /// `fuse_statfs`: a caller that may not use the filesystem gets the magic
    /// number and zeroes, and the server is not asked.
    fn statfs<'a>(&'a self) -> FsFuture<'a, FsStat> {
        Box::pin(async move {
            if !self.conn.admits_caller() {
                return Ok(FsStat::default());
            }
            let reply = self
                .conn
                .request(FuseOpcode::Statfs, FUSE_ROOT_ID, Vec::new())
                .await?;
            let out: FuseStatfsOut = pod_from_bytes(&reply).ok_or(FsError::InvalidData)?;
            Ok(FsStat {
                blocks: out.st.blocks,
                blocks_free: out.st.bfree,
                blocks_available: out.st.bavail,
                files: out.st.files,
                files_free: out.st.ffree,
                block_size: out.st.bsize,
                name_len: out.st.namelen,
                fragment_size: out.st.frsize,
            })
        })
    }
}
