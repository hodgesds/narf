// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! `DevFs` — Linux-compatible writable `devtmpfs` surface.
//!
//! Real C programs reach for these almost universally — discarding
//! debug output via `> /dev/null`, zero-filling buffers via `dd
//! if=/dev/zero`, etc. Without them user programs that mention the
//! paths in a never-taken branch still need them to *exist* (or
//! the open call surfaces a NotFound that the caller doesn't
//! distinguish from a real failure).
//!
//! `DevFs::new()` returns an `FsInstance` named `devtmpfs`. Its root contains
//! the standard NARF device nodes, driver-installed nodes, Unix98 PTYs, block
//! device aliases, and a writable runtime tree for udev-created device nodes,
//! directories, and symlinks.
//!
//! Semantics:
//!   - `/dev/null`: read returns 0 (immediate EOF); write returns
//!     the requested length (bytes silently discarded).
//!   - `/dev/zero`: read fills the user buffer with zeros and
//!     returns the requested length; write discards.
//!
//! Character and block devices report distinct `FileType::Special` and
//! `FileType::Block` values so Linux `stat` and `getdents` consumers see
//! `S_IFCHR`/`DT_CHR` and `S_IFBLK`/`DT_BLK` respectively.

use crate::tcb_map::{ArenaString, TcbMap};
use alloc::boxed::Box;
use alloc::string::String;
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use narf_lib::sync::IrqSafeSpinLock;

use crate::{
    DirEntry, DirOps, FileOps, FileType, FsError, FsFuture, FsInstance, Mode, Stat, POLL_OUT,
};

// ── mknod-created device nodes ────────────────────────────────────────
//
// udev's coldplug creates /dev nodes with `mknod(path, S_IFCHR|mode, dev_t)`
// (and `mknodat`). NARF's built-in /dev entries are static, but a device udev
// discovers via a coldplug uevent that has no built-in node still needs one to
// EXIST and `stat` as the right char/block device with the right `st_rdev`, or
// `udevadm test` / a driver's open() fails. These dynamically-created nodes
// live in a small in-memory registry keyed by name; `DevDir::lookup`/
// `enumerate` surface them alongside the static entries. Linux ref:
// `drivers/base/devtmpfs.c` (the kernel's own devtmpfs mknod bookkeeping).

/// Linux's compact dev_t encoding for majors below 4096. The high minor bits
/// occupy bits 20+, matching `new_encode_dev()`.
pub const fn linux_makedev(major: u32, minor: u32) -> u64 {
    ((minor & 0xff) | (major << 8) | ((minor & !0xff) << 12)) as u64
}

pub(crate) fn device_inode(rdev: u64, kind: u64) -> u64 {
    0xd000_0000_0000_0000 | (kind << 48) | rdev.wrapping_add(1)
}

/// The devfs inode number of the character-device node for `rdev`.
///
/// For FileOps that stand in for a `/dev` node without being looked up
/// through devfs (the boot console behind init's fds 0/1/2, DRM minors
/// served by a driver's directory delegate): on Linux they are opens of
/// the devtmpfs node, so they must report the same inode it does.
pub fn char_device_inode(rdev: u64) -> u64 {
    device_inode(rdev, 1)
}

pub(crate) fn named_inode(name: &str, kind: u64) -> u64 {
    let mut hash = 0xcbf2_9ce4_8422_2325u64 ^ kind;
    for byte in name.bytes() {
        hash ^= u64::from(byte);
        hash = hash.wrapping_mul(0x1000_0000_01b3);
    }
    hash | (1 << 63)
}

#[derive(Copy, Clone)]
struct MknodMetadata {
    file_type: FileType,
    rdev: u64,
    perms: u16,
    uid: u32,
    gid: u32,
}

impl MknodMetadata {
    fn device(file_type: FileType, rdev: u64) -> Self {
        Self {
            file_type,
            rdev,
            perms: 0o600,
            uid: 0,
            gid: 0,
        }
    }
}

pub(crate) struct MknodNode {
    inode: u64,
    metadata: IrqSafeSpinLock<MknodMetadata>,
}

#[derive(Clone)]
pub(crate) enum DynamicNode {
    Node(Arc<MknodNode>),
    Symlink { target: ArenaString, inode: u64 },
    Directory(Arc<DynamicDirectory>),
}

pub(crate) type DynamicMap = TcbMap<ArenaString, DynamicNode>;

pub(crate) struct DynamicDirectory {
    inode: u64,
    perms: IrqSafeSpinLock<u16>,
    entries: IrqSafeSpinLock<DynamicMap>,
    this: Weak<DynamicDirectory>,
    /// The directory that has this one, `None` for one that the kernel made.
    /// Changes under [`TREE`].
    parent: IrqSafeSpinLock<Option<Weak<DynamicDirectory>>>,
    /// Has no name any more, and takes none (`IS_DEADDIR`). Changes under
    /// [`TREE`].
    removed: AtomicBool,
}

/// Before the locks of two maps, in either order, and before those of a map
/// and of a directory in it. It has the role of `s_vfs_rename_mutex`.
static TREE: IrqSafeSpinLock<()> = IrqSafeSpinLock::new(());

/// A name in a directory of devtmpfs, for a rename from or to it
/// ([`DirOps::devtmpfs_name`]).
pub struct RuntimeName<'a> {
    /// What programs made in the directory.
    map: &'a IrqSafeSpinLock<DynamicMap>,
    /// The directory, if a program made it.
    dir: Option<&'a DynamicDirectory>,
    /// The kernel has a node of this name.
    kernel: bool,
    /// And a program's cannot take its place.
    fixed: bool,
    /// The directory has aliases, and no directories.
    aliases: bool,
}

impl core::fmt::Debug for RuntimeName<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("RuntimeName")
            .field("kernel", &self.kernel)
            .field("fixed", &self.fixed)
            .finish_non_exhaustive()
    }
}

impl<'a> RuntimeName<'a> {
    /// A name of a directory whose nodes from the kernel, among them this one
    /// if `kernel`, keep their names.
    pub(crate) fn beside_fixed(map: &'a IrqSafeSpinLock<DynamicMap>, kernel: bool) -> Self {
        Self {
            map,
            dir: None,
            kernel,
            fixed: kernel,
            aliases: false,
        }
    }

    /// A name of a directory of aliases. One that the kernel derived, as this
    /// one if `kernel`, gives way to a program's of the same name.
    pub(crate) fn alias(map: &'a IrqSafeSpinLock<DynamicMap>, kernel: bool) -> Self {
        Self {
            map,
            dir: None,
            kernel,
            fixed: false,
            aliases: true,
        }
    }

    /// `node` is in this directory from now on.
    fn adopt(&self, node: &DynamicNode) {
        if let DynamicNode::Directory(dir) = node {
            *dir.parent.lock() = self.dir.map(|parent| parent.this.clone());
        }
    }
}

/// Runtime-created devtmpfs entries. Keeping devices and symlinks in one map
/// makes name creation, replacement, rename, and unlink atomic across types.
static DYNAMIC_NODES: IrqSafeSpinLock<DynamicMap> = IrqSafeSpinLock::new(TcbMap::new());

static NEXT_DYNAMIC_INO: AtomicU64 = AtomicU64::new(0x1000);

/// Metadata shared by lookups of a runtime device or pathname socket.
struct MknodFile {
    node: Arc<MknodNode>,
}

impl FileOps for MknodFile {
    fn open_instance_checked(&self, _write: bool) -> Result<Option<Arc<dyn FileOps>>, FsError> {
        // `mknod` records a dev_t before a driver has necessarily bound it.
        // Preserve that node for stat, udev ownership rules and O_PATH, but
        // never turn an unclaimed char/block number into a fake EOF or
        // write-discard device. Linux rejects an ordinary open of a node
        // with no bound implementation as ENXIO
        // (`fs/char_dev.c::chrdev_open`, `block/bdev.c`).
        Err(FsError::NoDeviceAddress)
    }
    fn read<'a>(&'a self, _offset: u64, _buf: &'a mut [u8]) -> FsFuture<'a, usize> {
        Box::pin(async move { Err(FsError::NoDeviceAddress) })
    }
    fn write<'a>(&'a self, _offset: u64, buf: &'a [u8]) -> FsFuture<'a, usize> {
        let _ = buf;
        Box::pin(async move { Err(FsError::NoDeviceAddress) })
    }
    fn stat(&self) -> Stat {
        let metadata = *self.node.metadata.lock();
        Stat {
            size: 0,
            blocks: 0,
            mode: Mode {
                file_type: metadata.file_type,
                perms: metadata.perms,
            },
            mtime_cycles: 0,
        }
    }
    fn rdev(&self) -> u64 {
        self.node.metadata.lock().rdev
    }
    fn ino(&self) -> u64 {
        self.node.inode
    }
    fn owners(&self) -> (u32, u32) {
        let metadata = *self.node.metadata.lock();
        (metadata.uid, metadata.gid)
    }
    fn set_owners<'a>(&'a self, uid: u32, gid: u32) -> FsFuture<'a, ()> {
        let mut metadata = self.node.metadata.lock();
        metadata.uid = uid;
        metadata.gid = gid;
        Box::pin(async { Ok(()) })
    }
    fn set_perms<'a>(&'a self, perms: u16) -> FsFuture<'a, ()> {
        self.node.metadata.lock().perms = perms & 0o7777;
        Box::pin(async { Ok(()) })
    }
}

fn mknod_register(
    nodes: &IrqSafeSpinLock<DynamicMap>,
    name: &str,
    metadata: MknodMetadata,
) -> Result<Arc<dyn FileOps>, FsError> {
    if !valid_leaf_name(name) {
        return Err(FsError::InvalidPath);
    }
    let mut nodes = nodes.lock();
    if nodes.contains_key(name) {
        return Err(FsError::Busy);
    }
    let node = Arc::new(MknodNode {
        inode: NEXT_DYNAMIC_INO.fetch_add(1, Ordering::Relaxed),
        metadata: IrqSafeSpinLock::new(metadata),
    });
    nodes.insert(name.into(), DynamicNode::Node(node.clone()));
    Ok(Arc::new(MknodFile { node }))
}

fn dynamic_socket<'a>(
    nodes: &'a IrqSafeSpinLock<DynamicMap>,
    name: &'a str,
    perms: u16,
    uid: u32,
    gid: u32,
) -> FsFuture<'a, Arc<dyn FileOps>> {
    Box::pin(async move {
        mknod_register(
            nodes,
            name,
            MknodMetadata {
                file_type: FileType::Socket,
                rdev: 0,
                perms: perms & 0o7777,
                uid,
                gid,
            },
        )
    })
}

/// Reset the dynamic-node registry (test isolation).
#[doc(hidden)]
pub fn __reset_mknod_for_test() {
    DYNAMIC_NODES.lock().clear();
    NEXT_DYNAMIC_INO.store(0x1000, Ordering::Relaxed);
}

/// `/dev/null` — read = EOF, write = discard.
struct DevNull;

impl FileOps for DevNull {
    fn read<'a>(&'a self, _offset: u64, _buf: &'a mut [u8]) -> FsFuture<'a, usize> {
        Box::pin(async move { Ok(0) })
    }

    fn write<'a>(&'a self, _offset: u64, buf: &'a [u8]) -> FsFuture<'a, usize> {
        let len = buf.len();
        Box::pin(async move { Ok(len) })
    }

    fn stat(&self) -> Stat {
        Stat {
            size: 0,
            blocks: 0,
            mode: Mode {
                file_type: FileType::Special,
                perms: 0o666,
            },
            mtime_cycles: 0,
        }
    }
    fn rdev(&self) -> u64 {
        linux_makedev(1, 3)
    }
    fn ino(&self) -> u64 {
        device_inode(self.rdev(), 1)
    }
}

/// `/dev/random` and `/dev/urandom` — ChaCha20-based CSPRNG.
///
/// Post-Linux-5.18 semantics: both files are identical — both deliver
/// bytes from the same ChaCha20 CSPRNG seeded from hardware entropy
/// through `narf-crypto` (see `csprng`'s module docs for the seed
/// classes; issue #1026). Neither blocks once the pool is seeded, and
/// the pool seeds synchronously during kernel init via
/// `csprng::init_csprng()` on any machine with a hardware RNG source.
///
/// On entropy-less hardware the pool never seeds, and reads fail with
/// `FsError::WouldBlock` (`EAGAIN`) instead of serving predictable
/// bytes — Linux's not-ready signal for an unseeded pool.
///
/// What is written is mixed into the pool's input without credit
/// (`write_pool_user`): the next reseed takes it in, but it never makes an
/// unseeded pool ready.
///
/// Linux ref: `drivers/char/random.c::random_fops`.
struct DevRandom;

impl FileOps for DevRandom {
    fn read<'a>(&'a self, _offset: u64, buf: &'a mut [u8]) -> FsFuture<'a, usize> {
        // Refusal (pool unseeded, #1026) maps to WouldBlock/EAGAIN —
        // see the struct doc. try_fill writes nothing on refusal.
        let result = match crate::csprng::try_fill(buf) {
            Ok(()) => Ok(buf.len()),
            Err(crate::csprng::CsprngError::EntropyUnavailable) => Err(FsError::WouldBlock),
        };
        Box::pin(async move { result })
    }

    fn write<'a>(&'a self, _offset: u64, buf: &'a [u8]) -> FsFuture<'a, usize> {
        crate::csprng::add_uncredited(buf);
        let len = buf.len();
        Box::pin(async move { Ok(len) })
    }

    /// The pool's ioctls (`random_ioctl`), with Linux's checks and errors.
    /// `RNDGETENTCNT` returns `entropy_avail_bits()`: a full 4096-bit pool once
    /// seeded, 0 before (#1026), the same truth that reads and getrandom(2)
    /// enforce. The bytes of `RNDADDENTROPY` are mixed in, but no credit that
    /// userspace gives counts: only a hardware source seeds the pool.
    /// Explicit FRAME declaration: the entropy pool is shared FRAME/crypto core touched from every domain. Retained
    /// allocations are shared-heap and FRAME-reachable from
    /// every scope; see `ioctl_domain` module docs.
    fn ioctl_domain(&self) -> narf_lib::id::DomainId {
        narf_lib::id::DomainId::FRAME
    }
    fn ioctl(&self, cmd: u32, arg: usize) -> Result<u64, FsError> {
        const RNDGETENTCNT: u32 = 0x8004_5200;
        const RNDADDTOENTCNT: u32 = 0x4004_5201;
        const RNDADDENTROPY: u32 = 0x4008_5203;
        const RNDZAPENTCNT: u32 = 0x5204;
        const RNDCLEARPOOL: u32 = 0x5206;
        const RNDRESEEDCRNG: u32 = 0x5207;
        const CAP_SYS_ADMIN: u32 = 21;
        let admin = || {
            if crate::caller_capable(CAP_SYS_ADMIN) {
                Ok(())
            } else {
                Err(FsError::OperationNotPermitted)
            }
        };
        let int_at = |at: usize| -> Result<i32, FsError> {
            let mut raw = [0u8; 4];
            // SAFETY: an ioctl runs in the caller's context with no lock held;
            // the copy checks the range and survives a fault.
            unsafe { crate::uaccess::copy_in(at, &mut raw)? };
            Ok(i32::from_ne_bytes(raw))
        };
        // The credit, which must not be negative.
        let credit = || -> Result<(), FsError> {
            match int_at(arg)? {
                0.. => Ok(()),
                _ => Err(FsError::InvalidData),
            }
        };
        match cmd {
            RNDGETENTCNT => {
                // SAFETY: `arg` is the caller's `int*`; write_user_i32
                // range-checks it and survives a fault on it.
                unsafe {
                    crate::devfs_pty::write_user_i32(
                        arg,
                        crate::csprng::entropy_avail_bits() as i32,
                    )?
                };
            }
            RNDADDTOENTCNT => {
                admin()?;
                credit()?;
            }
            RNDADDENTROPY => {
                admin()?;
                credit()?;
                let len = int_at(arg.wrapping_add(4))?;
                let len = usize::try_from(len).map_err(|_| FsError::BadAddress)?;
                let from = arg.wrapping_add(8);
                let signals = crate::killable::SignalWatch::new();
                let mut piece = zeroize::Zeroizing::new([0u8; 256]);
                for done in (0..len).step_by(piece.len()) {
                    // `write_pool_user` looks once a page, and what it leaves
                    // out makes the call fail.
                    if done != 0 && done % 4096 == 0 && signals.interrupted() {
                        return Err(FsError::BadAddress);
                    }
                    let count = (len - done).min(piece.len());
                    let piece = &mut piece[..count];
                    // SAFETY: as in `int_at`.
                    unsafe { crate::uaccess::copy_in(from.wrapping_add(done), piece)? };
                    crate::csprng::add_uncredited(piece);
                }
            }
            RNDZAPENTCNT | RNDCLEARPOOL => admin()?,
            RNDRESEEDCRNG => {
                admin()?;
                crate::csprng::reseed().map_err(|_| FsError::NoData)?;
            }
            _ => return Err(FsError::InvalidData),
        }
        Ok(0)
    }

    fn stat(&self) -> Stat {
        Stat {
            size: 0,
            blocks: 0,
            mode: Mode {
                file_type: FileType::Special,
                perms: 0o666,
            },
            mtime_cycles: 0,
        }
    }

    fn rdev(&self) -> u64 {
        linux_makedev(1, 9)
    }

    fn ino(&self) -> u64 {
        device_inode(self.rdev(), 1)
    }
}

/// `/dev/random` has the same CSPRNG behavior as urandom after Linux 5.18,
/// but retains its historical device identity (1:8).
struct DevBlockingRandom;

impl FileOps for DevBlockingRandom {
    fn read<'a>(&'a self, offset: u64, buf: &'a mut [u8]) -> FsFuture<'a, usize> {
        DevRandom.read(offset, buf)
    }
    fn write<'a>(&'a self, offset: u64, buf: &'a [u8]) -> FsFuture<'a, usize> {
        DevRandom.write(offset, buf)
    }
    /// Explicit FRAME declaration: the entropy pool is shared FRAME/crypto core touched from every domain. Retained
    /// allocations are shared-heap and FRAME-reachable from
    /// every scope; see `ioctl_domain` module docs.
    fn ioctl_domain(&self) -> narf_lib::id::DomainId {
        narf_lib::id::DomainId::FRAME
    }
    fn ioctl(&self, cmd: u32, arg: usize) -> Result<u64, FsError> {
        DevRandom.ioctl(cmd, arg)
    }
    fn stat(&self) -> Stat {
        DevRandom.stat()
    }
    fn rdev(&self) -> u64 {
        linux_makedev(1, 8)
    }
    fn ino(&self) -> u64 {
        device_inode(self.rdev(), 1)
    }
}

/// `/dev/zero` — read = zero-fill the buffer, write = discard.
struct DevZero;

impl FileOps for DevZero {
    fn read<'a>(&'a self, _offset: u64, buf: &'a mut [u8]) -> FsFuture<'a, usize> {
        let len = buf.len();
        // Zero-fill happens here so the future body owns the slice
        // mutation; the async-block move keeps `buf` borrowed for
        // the future's lifetime.
        for slot in buf.iter_mut() {
            *slot = 0;
        }
        Box::pin(async move { Ok(len) })
    }

    fn write<'a>(&'a self, _offset: u64, buf: &'a [u8]) -> FsFuture<'a, usize> {
        let len = buf.len();
        Box::pin(async move { Ok(len) })
    }

    fn stat(&self) -> Stat {
        Stat {
            size: 0,
            blocks: 0,
            mode: Mode {
                file_type: FileType::Special,
                perms: 0o666,
            },
            mtime_cycles: 0,
        }
    }
    fn rdev(&self) -> u64 {
        linux_makedev(1, 5)
    }
    fn ino(&self) -> u64 {
        device_inode(self.rdev(), 1)
    }
}

/// `/dev/kmsg` — record interface to the kernel log store
/// (`kernel/printk/printk.c::kmsg_fops`, `Documentation/ABI/testing/dev-kmsg`).
///
/// * `read` returns exactly ONE record per call, formatted
///   `"<prio>,<seq>,<ts_usec>,<flags>;<message>\n"` with non-printable bytes
///   and `\` hex-escaped. A buffer too small for the record is `EINVAL`
///   (and the record is skipped, as Linux advances first); a reader whose
///   next record was overwritten gets `EPIPE` once and is moved to the
///   oldest surviving record; a caught-up reader gets `WouldBlock`, which
///   `sys_read` turns into `EAGAIN` for `O_NONBLOCK` or a park otherwise.
/// * Each open has its own sequence cursor, starting at the oldest record
///   (`devkmsg_open`). The file offset `sys_read` passes in is ignored.
/// * `lseek(fd, 0, SEEK_SET)` = oldest record, `SEEK_END` = after the
///   newest, `SEEK_DATA` = the first record after the last
///   `SYSLOG_ACTION_CLEAR`; a non-zero offset is `ESPIPE`, any other whence
///   `EINVAL` (`devkmsg_llseek`).
/// * `write` injects one record: an optional `<N>` prefix gives level
///   (`N & 7`) and facility (`N >> 3 & 0xff`, `LOG_USER` when 0 or absent);
///   writes over `PRINTKRB_RECORD_MAX` bytes are `EINVAL` (`devkmsg_write`).
///
/// LINUX-GAP: `printk.devkmsg=`/`kernel/printk_devkmsg` (off / ratelimit)
/// is not enforced — injections are never rate-limited or refused — and
/// opening for read does not apply `check_syslog_permissions` (the node is
/// root-only 0600, so DAC still gates it).
struct DevKmsg {
    /// `devkmsg_user.seq` behind `devkmsg_user.lock`: this open's next
    /// record. Readiness keys off it, never off the (stale) offset epoll
    /// snapshots at `EPOLL_CTL_ADD`, so a caught-up journald parks instead
    /// of spinning.
    seq: IrqSafeSpinLock<u64>,
}

impl DevKmsg {
    fn new() -> Self {
        Self {
            seq: IrqSafeSpinLock::new(narf_console::klog::first_seq()),
        }
    }

    /// `devkmsg_poll`: `EPOLLIN | EPOLLRDNORM` for a waiting record.
    fn readable(&self) -> u32 {
        let seq = *self.seq.lock();
        let ready = crate::POLL_IN | crate::POLL_RDNORM;
        match narf_console::klog::kmsg_poll(seq) {
            None => 0,
            Some(false) => ready,
            // "return error when data has vanished underneath us"
            Some(true) => ready | crate::POLL_ERR | crate::POLL_PRI,
        }
    }
}

/// `devkmsg_write`'s `<[0-9]*>` prefix: `(facility, level, message)`.
fn kmsg_parse_prefix(buf: &[u8]) -> (u8, u8, &[u8]) {
    let mut level = narf_console::klog::DEFAULT_MESSAGE_LOGLEVEL as u8;
    let mut facility = narf_console::klog::LOG_USER;
    let mut line = buf;
    if buf.first() == Some(&b'<') {
        // `simple_strtoul(line + 1, &endp, 10)`: digits (possibly none),
        // accumulated into an unsigned long, then truncated to `unsigned
        // int u`.
        let digits = buf[1..].iter().take_while(|b| b.is_ascii_digit()).count();
        if buf.get(1 + digits) == Some(&b'>') {
            let u = buf[1..1 + digits].iter().fold(0u64, |v, &d| {
                v.wrapping_mul(10).wrapping_add((d - b'0') as u64)
            }) as u32;
            level = (u & 7) as u8;
            let fac = ((u >> 3) & 0xff) as u8;
            if fac != 0 {
                facility = fac;
            }
            line = &buf[2 + digits..];
        }
    }
    // `devkmsg_emit(facility, level, "%s", line)` stops at a NUL.
    let end = line.iter().position(|&b| b == 0).unwrap_or(line.len());
    (facility, level, &line[..end])
}

impl FileOps for DevKmsg {
    fn poll_readiness_at(&self, _offset: u64) -> u32 {
        self.readable()
    }

    fn poll_readiness(&self) -> u32 {
        self.readable()
    }

    /// `devkmsg_poll`: `poll_wait(file, &log_wait, wait)`, then the cursor
    /// check against the record store.
    fn arm_readiness(
        &self,
        id: u64,
        interest: u32,
        waker: &core::task::Waker,
    ) -> Option<core::task::Poll<u32>> {
        Some(narf_console::klog::KMSG_WAIT.arm(id, interest, waker, || self.readable()))
    }

    fn arm_readiness_persistent(
        &self,
        id: u64,
        interest: u32,
        waker: &core::task::Waker,
    ) -> Option<u32> {
        Some(narf_console::klog::KMSG_WAIT.arm_persistent(id, interest, waker, || self.readable()))
    }

    fn disarm_readiness(&self, id: u64) -> bool {
        narf_console::klog::KMSG_WAIT.disarm(id);
        true
    }

    fn read<'a>(&'a self, _offset: u64, buf: &'a mut [u8]) -> FsFuture<'a, usize> {
        if buf.is_empty() {
            // `sys_read` answers a zero-count read before reaching here.
            return Box::pin(async { Ok(0) });
        }
        let r = {
            let mut seq = self.seq.lock();
            narf_console::klog::kmsg_read(&mut seq, buf)
        };
        let out = match r {
            narf_console::klog::KmsgRead::Record(n) => Ok(n),
            narf_console::klog::KmsgRead::Empty => Err(FsError::WouldBlock),
            // -EPIPE: "our last seen message is gone, return error and reset"
            narf_console::klog::KmsgRead::Dropped => Err(FsError::BrokenPipe),
            // -EINVAL: `pmsg.outbuf_len > count`
            narf_console::klog::KmsgRead::TooSmall => Err(FsError::InvalidData),
        };
        Box::pin(async move { out })
    }

    fn write<'a>(&'a self, _offset: u64, buf: &'a [u8]) -> FsFuture<'a, usize> {
        let len = buf.len();
        if len > narf_console::klog::PRINTKRB_RECORD_MAX {
            return Box::pin(async { Err(FsError::InvalidData) });
        }
        let (facility, level, msg) = kmsg_parse_prefix(buf);
        narf_console::klog::emit(facility, level, msg);
        // Like any printk, an injected record also reaches the console when
        // its level passes `console_loglevel`. systemd's kmsg log target —
        // PID 1 and sd-executor's pre-exec failures — writes here, so this
        // keeps those visible on a serial capture. Console only: the record
        // itself was stored above.
        let shown = msg.strip_suffix(b"\n").unwrap_or(msg);
        if let Ok(text) = core::str::from_utf8(shown) {
            if !text.is_empty() {
                let lvl = level as u32;
                narf_console::write_str_console_only_level(lvl, "kmsg: ");
                narf_console::write_str_console_only_level(lvl, text);
                narf_console::write_str_console_only_level(lvl, "\n");
            }
        }
        Box::pin(async move { Ok(len) })
    }

    fn llseek(&self, offset: i64, whence: u32) -> Option<Result<u64, i64>> {
        const SEEK_SET: u32 = 0;
        const SEEK_END: u32 = 2;
        const SEEK_DATA: u32 = 3;
        if offset != 0 {
            return Some(Err(narf_lib::errno::ESPIPE));
        }
        let mut seq = self.seq.lock();
        match whence {
            SEEK_SET => *seq = narf_console::klog::first_seq(),
            SEEK_DATA => *seq = narf_console::klog::clear_seq(),
            SEEK_END => *seq = narf_console::klog::next_seq(),
            _ => return Some(Err(narf_lib::errno::EINVAL)),
        }
        Some(Ok(0))
    }

    fn stat(&self) -> Stat {
        Stat {
            // Character devices have no seekable file size.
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
        linux_makedev(1, 11)
    }
    fn ino(&self) -> u64 {
        device_inode(self.rdev(), 1)
    }
}

/// Stable `/dev/fuse` path inode. Each successful open clones a fresh daemon
/// connection; lookup/stat alone must not allocate one.
struct DevFuseNode;

impl FileOps for DevFuseNode {
    fn read<'a>(&'a self, _offset: u64, _buf: &'a mut [u8]) -> FsFuture<'a, usize> {
        Box::pin(async { Err(FsError::Unsupported) })
    }
    fn write<'a>(&'a self, _offset: u64, _buf: &'a [u8]) -> FsFuture<'a, usize> {
        Box::pin(async { Err(FsError::Unsupported) })
    }
    fn stat(&self) -> Stat {
        Stat {
            size: 0,
            blocks: 0,
            mode: Mode {
                file_type: FileType::Special,
                // Linux distributions expose the FUSE clone device to
                // unprivileged filesystem daemons. Fedora reinforces this
                // with tmpfiles/udev rules, but the synthetic path must have
                // the correct mode before those best-effort updates run.
                perms: 0o666,
            },
            mtime_cycles: 0,
        }
    }
    fn rdev(&self) -> u64 {
        linux_makedev(10, 229)
    }
    fn ino(&self) -> u64 {
        device_inode(self.rdev(), 1)
    }
    fn open_instance(&self) -> Option<Arc<dyn FileOps>> {
        Some(crate::fuse_conn::DevFuse::open_new())
    }
}

// ── /dev/fb0 ─────────────────────────────────────────────────────────

/// Optional `FileOps` delegate for `/dev/fb0`. Installed by the FB
/// initcall when a scanout is active. Exposes the active framebuffer
/// as a Linux-compatible character device.
static FB0_NODE: IrqSafeSpinLock<Option<Arc<dyn FileOps>>> = IrqSafeSpinLock::new(None);

/// Register the `/dev/fb0` file node. Called from the `fb-devfs`
/// initcall after the scanout-picker confirms a backend is active.
pub fn register_fb0(node: Arc<dyn FileOps>) {
    narf_memory::debug_assert_shared(&*node);
    *FB0_NODE.lock() = Some(node);
}

/// Test hook: another `/dev/fb0` file node, or none. Returns the one before, for
/// the case to put back.
#[doc(hidden)]
pub fn __test_swap_fb0(node: Option<Arc<dyn FileOps>>) -> Option<Arc<dyn FileOps>> {
    core::mem::replace(&mut *FB0_NODE.lock(), node)
}

// Driver families share one typed registry; these wrappers preserve the
// existing driver-facing API while new drivers register a DeviceProvider.
mod providers;
pub use providers::{register_provider, unregister_provider, DeviceProvider};

pub fn install_rfcomm_hooks(
    lookup: providers::DeviceLookup,
    enumerate: providers::DeviceEnumeration,
) {
    register_provider(DeviceProvider {
        name: "rfcomm",
        lookup,
        lookup_dir: |_| None,
        enumerate,
    });
}

pub fn install_tty_usb_hooks(
    lookup: providers::DeviceLookup,
    enumerate: providers::DeviceEnumeration,
) {
    register_provider(DeviceProvider {
        name: "tty_usb",
        lookup,
        lookup_dir: |_| None,
        enumerate,
    });
}

pub fn install_ccid_hooks(
    lookup: providers::DeviceLookup,
    enumerate: providers::DeviceEnumeration,
) {
    register_provider(DeviceProvider {
        name: "ccid",
        lookup,
        lookup_dir: |_| None,
        enumerate,
    });
}

pub fn install_fp_hooks(lookup: providers::DeviceLookup, enumerate: providers::DeviceEnumeration) {
    register_provider(DeviceProvider {
        name: "fp",
        lookup,
        lookup_dir: |_| None,
        enumerate,
    });
}

pub fn install_tty_acm_hooks(
    lookup: providers::DeviceLookup,
    enumerate: providers::DeviceEnumeration,
) {
    register_provider(DeviceProvider {
        name: "tty_acm",
        lookup,
        lookup_dir: |_| None,
        enumerate,
    });
}

pub fn install_video_hooks(
    lookup: providers::DeviceLookup,
    enumerate: providers::DeviceEnumeration,
) {
    register_provider(DeviceProvider {
        name: "video",
        lookup,
        lookup_dir: |_| None,
        enumerate,
    });
}

// ── /dev/dri/ delegate ────────────────────────────────────────────────

/// Delegate for `/dev/dri/*`, installed by the DRM GPU driver bridge.
///
/// Provides `/dev/dri/card<N>` and `/dev/dri/renderD<N+128>` entries.
/// Same hook/delegate pattern as `SND_DIR` (sound subsystem) to avoid a
/// circular dependency between `narf-filesystem` and `narf-drivers-gpu`.
///
/// Linux ref: `drivers/gpu/drm/drm_drv.c::drm_dev_register` — minor allocation.
static DRI_DIR: IrqSafeSpinLock<Option<Arc<dyn DirOps>>> = IrqSafeSpinLock::new(None);

/// Register (or replace) the `/dev/dri/` directory delegate.
///
/// Called once from `narf_drivers_gpu::drm_devfs_bridge::install_dri_dir()`.
/// Idempotent.
///
/// Linux ref: `drm_dev_register` (drivers/gpu/drm/drm_drv.c).
pub fn register_dri_dir(dir: Arc<dyn DirOps>) {
    let _shared = narf_lib::shared_alloc::SharedAllocScope::enter();
    narf_memory::debug_assert_shared(&*dir);
    // udev manages `/dev/dri/by-path` itself; see `devfs/delegate.rs`.
    *DRI_DIR.lock() = Some(Arc::new(delegate::DelegateDir {
        inner: dir,
        inode: named_inode("dri", 3),
        overlay: &delegate::DRI_DYNAMIC,
    }));
}

// ── /dev/snd/ delegate ────────────────────────────────────────────────

/// Delegate for `/dev/snd/*`, installed by the sound driver.
///
/// Same hook/delegate pattern as the fingerprint provider to avoid a
/// circular dependency between `narf-filesystem` and `narf-drivers-sound`.
static SND_DIR: IrqSafeSpinLock<Option<Arc<dyn DirOps>>> = IrqSafeSpinLock::new(None);

/// Register (or replace) the `/dev/snd/` directory delegate.
///
/// Called once from `narf_drivers_sound::sound_fs_initcall()` after the
/// first card is probed.  Idempotent.
pub fn register_snd_dir(dir: Arc<dyn DirOps>) {
    let _shared = narf_lib::shared_alloc::SharedAllocScope::enter();
    narf_memory::debug_assert_shared(&*dir);
    // udev manages `/dev/snd/by-path` itself; see `devfs/delegate.rs`.
    *SND_DIR.lock() = Some(Arc::new(delegate::DelegateDir {
        inner: dir,
        inode: named_inode("snd", 3),
        overlay: &delegate::SND_DYNAMIC,
    }));
}

/// `/dev/fb0` — proxy to the installed FB FileOps.
struct DevFb0Proxy;

impl FileOps for DevFb0Proxy {
    fn read<'a>(&'a self, offset: u64, buf: &'a mut [u8]) -> FsFuture<'a, usize> {
        let _instance_scope = crate::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_2);
        let __inner = {
            let node = FB0_NODE.lock().clone();
            Box::pin(async move {
                match node {
                    Some(n) => n.read(offset, buf).await,
                    None => Ok(0),
                }
            })
        };
        crate::ioctl_domain::scope_future(narf_lib::id::DomainId::DRIVER_2, __inner)
    }
    fn write<'a>(&'a self, offset: u64, buf: &'a [u8]) -> FsFuture<'a, usize> {
        let _instance_scope = crate::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_2);
        let __inner = {
            let node = FB0_NODE.lock().clone();
            Box::pin(async move {
                match node {
                    Some(n) => n.write(offset, buf).await,
                    None => Ok(0),
                }
            })
        };
        crate::ioctl_domain::scope_future(narf_lib::id::DomainId::DRIVER_2, __inner)
    }
    fn stat(&self) -> Stat {
        let _instance_scope = crate::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_2);
        FB0_NODE
            .lock()
            .as_ref()
            .map(|n| n.stat())
            .unwrap_or_else(|| Stat {
                size: 0,
                blocks: 0,
                mode: Mode {
                    file_type: FileType::Special,
                    perms: 0o660,
                },
                mtime_cycles: 0,
            })
    }
    fn mmap_frames(&self, offset: u64, len: usize) -> Result<alloc::vec::Vec<u64>, FsError> {
        let _instance_scope = crate::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_2);
        let fb0_node = FB0_NODE.lock().clone();
        match fb0_node {
            Some(n) => n.mmap_frames(offset, len),
            None => Err(FsError::Unsupported),
        }
    }
    fn mmap_backing(&self, offset: u64, len: usize) -> Result<crate::MmapBacking, FsError> {
        let _instance_scope = crate::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_2);
        let fb0_node = FB0_NODE.lock().clone();
        match fb0_node {
            Some(node) => node.mmap_backing(offset, len),
            None => Err(FsError::Unsupported),
        }
    }
    fn ioctl_domain(&self) -> narf_lib::id::DomainId {
        narf_lib::id::DomainId::DRIVER_2
    }
    fn ioctl(&self, cmd: u32, arg: usize) -> Result<u64, FsError> {
        let _instance_scope = crate::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_2);
        // The node's user copies may sleep on a fault, so not under the lock.
        let node = FB0_NODE.lock().clone();
        match node {
            Some(n) => n.ioctl(cmd, arg),
            None => Err(FsError::Unsupported),
        }
    }
    fn rdev(&self) -> u64 {
        let _instance_scope = crate::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_2);
        FB0_NODE
            .lock()
            .as_ref()
            .map(|node| node.rdev())
            .unwrap_or(0)
    }
    fn ino(&self) -> u64 {
        let _instance_scope = crate::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_2);
        named_inode("fb0", 1)
    }
    fn owners(&self) -> (u32, u32) {
        let _instance_scope = crate::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_2);
        FB0_NODE
            .lock()
            .as_ref()
            .map(|node| node.owners())
            .unwrap_or((0, 0))
    }
}

// ── /dev/nvme<C> ─────────────────────────────────────────────────────

/// One NVMe controller character device: the driver's `FileOps` plus the
/// block names of the controller's namespaces (what the write policy
/// checks).
#[derive(Clone)]
struct NvmeCtrlNode {
    node: Arc<dyn FileOps>,
    namespaces: narf_lib::tcb_arena::TcbVec<&'static str>,
}

/// `/dev/nvme<C>` delegates by controller instance — the NVMe controller
/// character devices. Installed by the NVMe driver after `bring_up`, each
/// serves the `NVME_IOCTL_ADMIN_CMD` passthrough interface so `smartctl -d
/// nvme` / `nvme-cli` can read SMART/Health logs, Identify, etc.
///
/// Stored as a global so the NVMe crate registers nodes without devfs
/// depending on the driver (same pattern as `FB0_NODE` / `TPM0_NODE`),
/// projected into `/dev` through a [`DeviceProvider`].
static NVME_CTRL_NODES: IrqSafeSpinLock<TcbMap<u32, NvmeCtrlNode>> =
    IrqSafeSpinLock::new(TcbMap::new());

/// Register (or replace) `/dev/nvme<instance>`. `namespaces` are the block
/// registry names of the controller's namespaces (`nvme<C>n<N>`).
pub fn register_nvme_controller(
    instance: u32,
    node: Arc<dyn FileOps>,
    namespaces: Vec<&'static str>,
) {
    narf_memory::debug_assert_shared(&*node);
    NVME_CTRL_NODES.lock().insert(
        instance,
        NvmeCtrlNode {
            node,
            namespaces: namespaces.into_iter().collect(),
        },
    );
    register_provider(DeviceProvider {
        name: "nvme-ctrl",
        lookup: nvme_ctrl_lookup,
        lookup_dir: |_| None,
        enumerate: nvme_ctrl_enumerate,
    });
}

/// Unregister `/dev/nvme<instance>` (controller removed).
pub fn unregister_nvme_controller(instance: u32) {
    NVME_CTRL_NODES.lock().remove(&instance);
}

/// Register (or replace) `/dev/nvme0` with no namespace list: its
/// passthrough is then writable only under `narf.disks=all`.
pub fn register_nvme0(node: Arc<dyn FileOps>) {
    register_nvme_controller(0, node, Vec::new());
}

/// Unregister the `/dev/nvme0` node (controller removed).
pub fn unregister_nvme0() {
    unregister_nvme_controller(0);
}

/// `nvme<digits>` → instance (no leading zeros, nothing after the digits,
/// so `nvme0n1` is left to the block registry).
fn nvme_ctrl_instance(name: &str) -> Option<u32> {
    let digits = name.strip_prefix("nvme")?;
    if digits.is_empty()
        || !digits.bytes().all(|b| b.is_ascii_digit())
        || (digits.len() > 1 && digits.starts_with('0'))
    {
        return None;
    }
    digits.parse().ok()
}

fn nvme_ctrl_lookup(name: &str) -> Option<Arc<dyn FileOps>> {
    let instance = nvme_ctrl_instance(name)?;
    NVME_CTRL_NODES
        .lock()
        .contains_key(&instance)
        .then(|| Arc::new(DevNvmeCtrlProxy { instance }) as Arc<dyn FileOps>)
}

fn nvme_ctrl_enumerate() -> Vec<(String, FileType)> {
    NVME_CTRL_NODES
        .lock()
        .keys()
        .map(|i| (alloc::format!("nvme{i}"), FileType::Special))
        .collect()
}

/// `/dev/nvme<C>` — proxy to the installed controller `FileOps`.
struct DevNvmeCtrlProxy {
    instance: u32,
}

impl DevNvmeCtrlProxy {
    fn node(&self) -> Option<NvmeCtrlNode> {
        NVME_CTRL_NODES.lock().get(&self.instance).cloned()
    }
}

/// Whether raw commands through controller node `ctrl` may change media.
///
/// Under `narf.disks=boot-only` the controller node is the one path that
/// reaches an internal disk without the block layer's write guard: its
/// passthrough ioctls submit arbitrary admin/IO opcodes (Format NVM,
/// Sanitize, Firmware Commit, Write) against any namespace. So it is
/// writable only when EVERY namespace of that controller is the
/// identified boot medium (and it has at least one); under
/// `narf.disks=all` it always is; under `root-ro`/`root-rw` it never is.
fn nvme_ctrl_writable(ctrl: &NvmeCtrlNode) -> bool {
    match narf_block::disk_policy::policy() {
        narf_block::disk_policy::DiskPolicy::All => true,
        // The root modes restrict writes at least as tightly as boot-only:
        // a namespace counts only if the policy lets it be written.
        narf_block::disk_policy::DiskPolicy::BootOnly
        | narf_block::disk_policy::DiskPolicy::RootRo
        | narf_block::disk_policy::DiskPolicy::RootRw => {
            !ctrl.namespaces.is_empty()
                && ctrl
                    .namespaces
                    .iter()
                    .all(|n| narf_block::disk_policy::write_allowed(n))
        }
    }
}

/// Unless the controller is writable (see [`nvme_ctrl_writable`]), only
/// `NVME_IOCTL_ID` (`_IO('N', 0x40)`, namespace id query) is allowed and
/// `write` is refused.
fn nvme_passthrough_allowed(ctrl: &NvmeCtrlNode, cmd: u32) -> bool {
    const NVME_IOCTL_ID: u32 = 0x4E40;
    cmd == NVME_IOCTL_ID || nvme_ctrl_writable(ctrl)
}

impl FileOps for DevNvmeCtrlProxy {
    fn read<'a>(&'a self, offset: u64, buf: &'a mut [u8]) -> FsFuture<'a, usize> {
        let node = self.node();
        Box::pin(async move {
            match node {
                Some(n) => n.node.read(offset, buf).await,
                None => Ok(0),
            }
        })
    }
    fn write<'a>(&'a self, offset: u64, buf: &'a [u8]) -> FsFuture<'a, usize> {
        let node = self.node();
        Box::pin(async move {
            match node {
                Some(n) if !nvme_ctrl_writable(&n) => Err(FsError::ReadOnly),
                Some(n) => n.node.write(offset, buf).await,
                None => Err(FsError::ReadOnly),
            }
        })
    }
    fn stat(&self) -> Stat {
        self.node().map(|n| n.node.stat()).unwrap_or(Stat {
            size: 0,
            blocks: 0,
            mode: Mode {
                file_type: FileType::Special,
                perms: 0o600,
            },
            mtime_cycles: 0,
        })
    }
    fn ioctl_domain(&self) -> narf_lib::id::DomainId {
        self.node()
            .map(|n| n.node.ioctl_domain())
            .unwrap_or(narf_lib::id::DomainId::DRIVER_1)
    }
    fn ioctl_user<'a>(
        &'a self,
        cmd: u32,
        arg: u64,
        context: &'a dyn crate::IoctlContext,
    ) -> FsFuture<'a, u64> {
        let node = self.node();
        Box::pin(async move {
            match node {
                Some(n) if !nvme_passthrough_allowed(&n, cmd) => Err(FsError::ReadOnly),
                Some(n) => n.node.ioctl_user_scoped(cmd, arg, context).await,
                None => Err(FsError::NoDevice),
            }
        })
    }
    fn rdev(&self) -> u64 {
        self.node().map(|n| n.node.rdev()).unwrap_or(0)
    }
    fn ino(&self) -> u64 {
        named_inode(&alloc::format!("nvme{}", self.instance), 1)
    }
}

/// Test hook: the policy decision for `/dev/nvme<instance>` with `cmd`.
#[doc(hidden)]
pub fn __nvme_passthrough_allowed_for_test(instance: u32, cmd: u32) -> Option<bool> {
    let node = NVME_CTRL_NODES.lock().get(&instance).cloned()?;
    Some(nvme_passthrough_allowed(&node, cmd))
}

// ── NVMe namespace ioctl handlers (block fd) ─────────────────────────

/// Per-namespace ioctl handler keyed by block name (`nvme<C>n<N>`):
/// Linux routes `NVME_IOCTL_ID` / IO_CMD / IO64 / SUBMIT_IO on the
/// namespace block fd to `nvme_ns_ioctl`. The block node itself
/// stays the block registry's; `devfs_block` delegates 'N'-magic
/// ioctls here. Same writable gate as the controller node, scoped
/// to this one namespace; `NVME_IOCTL_ID` is always allowed.
static NVME_NS_NODES: IrqSafeSpinLock<TcbMap<&'static str, Arc<dyn FileOps>>> =
    IrqSafeSpinLock::new(TcbMap::new());

/// Register the namespace ioctl handler for block name `name`.
pub fn register_nvme_namespace(name: &'static str, node: Arc<dyn FileOps>) {
    narf_memory::debug_assert_shared(&*node);
    NVME_NS_NODES.lock().insert(name, node);
}

/// Withdraw every namespace handler of controller `instance`.
pub fn unregister_nvme_namespaces(instance: u32) {
    let prefix = alloc::format!("nvme{instance}n");
    NVME_NS_NODES
        .lock()
        .retain(|name, _| !name.starts_with(&prefix));
}

/// Route an 'N'-magic ioctl on namespace block fd `name`; `None`
/// when no handler is registered (not an NVMe namespace).
pub fn nvme_ns_ioctl<'a>(
    name: &str,
    cmd: u32,
    arg: u64,
    context: &'a dyn crate::IoctlContext,
) -> Option<FsFuture<'a, u64>> {
    let node = NVME_NS_NODES.lock().get(name).cloned()?;
    const NVME_IOCTL_ID: u32 = 0x4E40;
    let writable = match narf_block::disk_policy::policy() {
        narf_block::disk_policy::DiskPolicy::All => true,
        _ => narf_block::disk_policy::write_allowed(name),
    };
    if cmd != NVME_IOCTL_ID && !writable {
        return Some(Box::pin(async { Err(FsError::ReadOnly) }));
    }
    Some(Box::pin(async move {
        node.ioctl_user_scoped(cmd, arg, context).await
    }))
}

// ── /dev/tpm0 + /dev/tpmrm0 ──────────────────────────────────────────

/// Optional `FileOps` delegate for `/dev/tpm0`.  Installed by the TPM
/// driver after the CRB/TIS transport is probed.  Reads/writes from
/// `/dev/tpm0` route to the TPM2 command/response path.
///
/// Linux ref: `drivers/char/tpm/tpm-dev.c` — per-fd buffer model.
static TPM0_NODE: IrqSafeSpinLock<Option<Arc<dyn FileOps>>> = IrqSafeSpinLock::new(None);

/// Optional `FileOps` delegate for `/dev/tpmrm0`.  Tracks transient
/// handles and flushes them on close.
static TPMRM0_NODE: IrqSafeSpinLock<Option<Arc<dyn FileOps>>> = IrqSafeSpinLock::new(None);

/// Register both TPM device nodes at once.  Called by `tpm::devfs_bridge::register_dev_nodes()`.
pub fn register_tpm(tpm0: Arc<dyn FileOps>, tpmrm0: Arc<dyn FileOps>) {
    narf_memory::debug_assert_shared(&*tpm0);
    narf_memory::debug_assert_shared(&*tpmrm0);
    *TPM0_NODE.lock() = Some(tpm0);
    *TPMRM0_NODE.lock() = Some(tpmrm0);
}

/// Unregister both TPM device nodes (driver tear-down / test reset).
pub fn unregister_tpm() {
    *TPM0_NODE.lock() = None;
    *TPMRM0_NODE.lock() = None;
}

/// `/dev/tpm0` — proxy to the installed TPM FileOps.
struct DevTpm0Proxy;

impl FileOps for DevTpm0Proxy {
    fn read<'a>(&'a self, offset: u64, buf: &'a mut [u8]) -> FsFuture<'a, usize> {
        let node = TPM0_NODE.lock().clone();
        Box::pin(async move {
            match node {
                Some(n) => n.read(offset, buf).await,
                None => Err(FsError::Io(narf_block::BlockError::IOError)),
            }
        })
    }

    fn write<'a>(&'a self, offset: u64, buf: &'a [u8]) -> FsFuture<'a, usize> {
        let node = TPM0_NODE.lock().clone();
        Box::pin(async move {
            match node {
                Some(n) => n.write(offset, buf).await,
                None => Err(FsError::Io(narf_block::BlockError::IOError)),
            }
        })
    }

    fn open_instance(&self) -> Option<Arc<dyn FileOps>> {
        // Forward the per-open clone to the installed delegate
        // (#940): the TPM nodes carry per-fd state (response slot;
        // the RM node's transient-handle set, flushed at close), so
        // an open must not share the registered prototype instance.
        // The delegate Arc is cloned out of the slot first — no lock
        // is held across the delegate call. A delegate without
        // per-open state falls back to itself.
        let node = TPM0_NODE.lock().clone()?;
        Some(node.open_instance().unwrap_or(node))
    }

    fn stat(&self) -> Stat {
        TPM0_NODE
            .lock()
            .as_ref()
            .map(|node| node.stat())
            .unwrap_or(Stat {
                size: 0,
                blocks: 0,
                mode: Mode {
                    file_type: FileType::Special,
                    perms: 0o600,
                },
                mtime_cycles: 0,
            })
    }

    fn poll_readiness(&self) -> u32 {
        let node = TPM0_NODE.lock().clone();
        match node {
            Some(n) => n.poll_readiness(),
            None => POLL_OUT,
        }
    }
    fn rdev(&self) -> u64 {
        TPM0_NODE
            .lock()
            .as_ref()
            .map(|node| node.rdev())
            .unwrap_or(0)
    }
    fn ino(&self) -> u64 {
        named_inode("tpm0", 1)
    }
}

/// `/dev/tpmrm0` — proxy to the installed TPM resource-manager FileOps.
struct DevTpmRm0Proxy;

impl FileOps for DevTpmRm0Proxy {
    fn read<'a>(&'a self, offset: u64, buf: &'a mut [u8]) -> FsFuture<'a, usize> {
        let node = TPMRM0_NODE.lock().clone();
        Box::pin(async move {
            match node {
                Some(n) => n.read(offset, buf).await,
                None => Err(FsError::Io(narf_block::BlockError::IOError)),
            }
        })
    }

    fn write<'a>(&'a self, offset: u64, buf: &'a [u8]) -> FsFuture<'a, usize> {
        let node = TPMRM0_NODE.lock().clone();
        Box::pin(async move {
            match node {
                Some(n) => n.write(offset, buf).await,
                None => Err(FsError::Io(narf_block::BlockError::IOError)),
            }
        })
    }

    fn open_instance(&self) -> Option<Arc<dyn FileOps>> {
        // Forward the per-open clone to the installed delegate
        // (#940) — see `DevTpm0Proxy::open_instance`.
        let node = TPMRM0_NODE.lock().clone()?;
        Some(node.open_instance().unwrap_or(node))
    }

    fn stat(&self) -> Stat {
        TPMRM0_NODE
            .lock()
            .as_ref()
            .map(|node| node.stat())
            .unwrap_or(Stat {
                size: 0,
                blocks: 0,
                mode: Mode {
                    file_type: FileType::Special,
                    perms: 0o600,
                },
                mtime_cycles: 0,
            })
    }

    fn poll_readiness(&self) -> u32 {
        let node = TPMRM0_NODE.lock().clone();
        match node {
            Some(n) => n.poll_readiness(),
            None => POLL_OUT,
        }
    }
    fn rdev(&self) -> u64 {
        TPMRM0_NODE
            .lock()
            .as_ref()
            .map(|node| node.rdev())
            .unwrap_or(0)
    }
    fn ino(&self) -> u64 {
        named_inode("tpmrm0", 1)
    }
}

/// `/dev/console` — typed-byte stream backed by `narf_input`.
///
/// Reads pull pending key-press events off `narf_input`'s global
/// ring, translate them into ASCII bytes (printable keys, Enter
/// → `\n`, Backspace → `0x7F`), and copy into the user buffer.
/// Releases / modifier keys / non-translatable codes are
/// dropped silently. Returns 0 immediately when nothing is queued
/// (non-blocking semantics — callers that want blocking reads
/// poll-and-yield in user space until the next key arrives).
///
/// Writes go to the kernel console (UART + framebuffer if
/// installed) so user code can `write(open("/dev/console"))` for
/// stdout-equivalent output without an explicit fd-table lookup
/// against fd 1/2.
#[derive(Copy, Clone)]
enum ConsoleNodeKind {
    Console,
    CurrentTty,
    Virtual(u32),
    /// `/dev/ttyS<n>` (char 4:64+n): an 8250 UART's own tty, separate
    /// from the VTs. `Serial(0)` is [`crate::console_tty::SERIAL`];
    /// `Serial(n)` for n >= 1 is the probed-UART tty of the same name
    /// (see [`crate::console_tty::serial_port_by_index`]). Writes go to
    /// the UART and are not subject to a TIOCCONS redirect, which applies to
    /// `/dev/console` only.
    Serial(u32),
}

struct DevConsole {
    kind: ConsoleNodeKind,
    /// The tty an open file is on; `None` for the node in `/dev`. See
    /// [`FileOps::open_instance`] below.
    opened: Option<crate::console_tty::OpenTty>,
}

impl DevConsole {
    const fn node(kind: ConsoleNodeKind) -> Self {
        Self { kind, opened: None }
    }

    /// The tty this node opens: `/dev/console` (and `/dev/tty` reached
    /// without a controlling-terminal lookup) is the preferred `console=`;
    /// `/dev/tty0` is the foreground VT's; `/dev/ttyN` VT N's; `/dev/ttyS0`
    /// the UART's; `/dev/ttyS<n>` (n >= 1) the probed-UART tty of the same
    /// name.
    fn port(&self) -> &'static crate::console_tty::TtyPort {
        if let Some(opened) = &self.opened {
            return opened.port();
        }
        match self.kind {
            ConsoleNodeKind::Console | ConsoleNodeKind::CurrentTty => crate::console_tty::console(),
            ConsoleNodeKind::Virtual(0) => crate::console_tty::vt_port(crate::vt::active_vt()),
            ConsoleNodeKind::Virtual(n) => crate::console_tty::vt_port(n),
            ConsoleNodeKind::Serial(0) => &crate::console_tty::SERIAL,
            // Lookup and `console_tty_node` only build a `Serial(n)`
            // node when the port exists, and the port table never
            // shrinks, so this cannot miss in practice.
            ConsoleNodeKind::Serial(n) => crate::console_tty::serial_port_by_index(n)
                .expect("ttyS node without a registered port"),
        }
    }
}

/// The devfs node of a console tty id (`/dev/tty<n>` for a VT's,
/// `/dev/ttyS0` for the UART's, `/dev/ttyS<n>` for a probed UART's):
/// what `/dev/tty` opens for a process whose controlling terminal is
/// that tty.
pub fn console_tty_node(id: u32) -> Option<Arc<dyn FileOps>> {
    if let Some(n) = crate::vt_of_tty_id(id) {
        return Some(Arc::new(DevConsole::node(ConsoleNodeKind::Virtual(n))));
    }
    let kind = match id {
        crate::TTY_ID_SERIAL0 => ConsoleNodeKind::Serial(0),
        id if crate::is_console_tty_id(id) => {
            let n = crate::TTY_ID_SERIAL0 - id;
            crate::console_tty::serial_port_by_index(n)?;
            ConsoleNodeKind::Serial(n)
        }
        _ => return None,
    };
    Some(Arc::new(DevConsole::node(kind)))
}

/// Install the console's signal-character hook. Compatibility shim —
/// the hook now lives in the unified `console_tty` module (one console,
/// one hook); this forwards there so existing boot wiring keeps working.
/// Pass a `fn(u8) -> bool` returning `true` iff the byte was consumed as
/// a signal (and should NOT appear in the read buffer).
pub fn install_console_signal_hook(hook: fn(u8) -> bool) {
    crate::console_tty::install_signal_hook(hook);
}

impl DevConsole {
    /// `tty_hung_up_p` for this open file. A file of `/dev/console` is never
    /// hung up (`cons_filp`).
    fn hung_up(&self) -> bool {
        !matches!(self.kind, ConsoleNodeKind::Console)
            && self
                .opened
                .as_ref()
                .is_some_and(crate::console_tty::OpenTty::hung_up)
    }
}

impl FileOps for DevConsole {
    /// `tty_lookup_driver`: `/dev/tty0`, and `/dev/console` when that is a VT,
    /// name the VT in the foreground at the time of the open, and the open
    /// file keeps it when another VT comes to the foreground. Every open file
    /// counts on its tty.
    fn open_instance(&self) -> Option<Arc<dyn FileOps>> {
        Some(Arc::new(Self {
            kind: self.kind,
            opened: Some(crate::console_tty::OpenTty::new(self.port())),
        }))
    }

    fn read<'a>(&'a self, _offset: u64, buf: &'a mut [u8]) -> FsFuture<'a, usize> {
        // The line discipline of the file's own tty, with its termios and its
        // input. Every other open file of that tty, fd 0/1/2's `ConsoleFile`
        // among them, reads the same stream. A file that is hung up has no
        // more input (`hung_up_tty_read`).
        let got = match &self.opened {
            Some(opened) if !matches!(self.kind, ConsoleNodeKind::Console) => opened.read(buf),
            _ => self.port().read(buf),
        };
        Box::pin(async move { got.ok_or(FsError::WouldBlock) })
    }

    /// `poll(2)` readiness: writable unless the output is stopped, readable only
    /// when a read would return without blocking. The `FileOps` default (always
    /// readable) sent plymouthd's event loop into a blocking read of `/dev/tty1`
    /// that never returned, wedging every console writer behind it.
    fn poll_readiness(&self) -> u32 {
        if self.hung_up() {
            return crate::devfs_pty::HUNG_UP_MASK;
        }
        self.port().poll_mask()
    }

    /// `n_tty_poll`: queue on the port's input wait queue, then recompute.
    fn arm_readiness(
        &self,
        id: u64,
        interest: u32,
        waker: &core::task::Waker,
    ) -> Option<core::task::Poll<u32>> {
        self.port()
            .arm_input(id, interest, waker, || self.poll_readiness())
    }

    fn arm_readiness_persistent(
        &self,
        id: u64,
        interest: u32,
        waker: &core::task::Waker,
    ) -> Option<u32> {
        self.port()
            .arm_input_persistent(id, interest, waker, || self.poll_readiness())
    }

    fn disarm_readiness(&self, id: u64) -> bool {
        self.port().disarm_input(id)
    }

    /// A probed `ttyS1+` UART is polled, not interrupt-driven: nothing wakes
    /// a poller when a byte lands, so its poll keeps a bounded rescan.
    fn poll_requires_rescan(&self) -> bool {
        self.port().input_unnotified()
    }

    /// Park an empty `/dev/console` read on the input waker rather than
    /// returning a spurious 0 (EOF). Mirrors fd-0 `ConsoleFile`; true
    /// when the line discipline has no completed input buffered.
    fn block_on_input(&self) -> bool {
        !self.hung_up() && self.port().block_on_input()
    }

    /// Job control: a console node is its port's tty — same tty id,
    /// foreground pgrp, and TOSTOP as every other front-end of that port
    /// (fd 0 when the port is `/dev/console`), so a background process
    /// reading it is sent SIGTTIN just like one reading fd 0. A hung-up file
    /// is no terminal to job control any more.
    fn tty_id(&self) -> Option<u32> {
        (!self.hung_up()).then(|| self.port().tty_id())
    }
    fn tty_fg_pgrp(&self) -> Option<u64> {
        Some(self.port().fg_pgrp())
    }
    fn tty_acquire_controlling(&self, arg: usize, readable: bool) -> Result<bool, crate::FsError> {
        crate::console_tty::tiocsctty(self.port(), arg, readable)?;
        Ok(true)
    }
    fn tty_tostop(&self) -> bool {
        self.port().tostop()
    }
    fn tty_hung_up(&self) -> bool {
        self.hung_up()
    }
    fn tty_write_lock(&self) -> Option<crate::devfs_pty::PtyWriter<'_>> {
        self.port().write_lock()
    }
    fn tty_redirect(&self) -> Option<Arc<dyn FileOps>> {
        matches!(self.kind, ConsoleNodeKind::Console)
            .then(crate::console_tty::redirect)
            .flatten()
    }

    fn write<'a>(&'a self, _offset: u64, buf: &'a [u8]) -> FsFuture<'a, usize> {
        if self.hung_up() {
            // `hung_up_tty_write`.
            return Box::pin(async { Err(FsError::Io(narf_block::BlockError::IOError)) });
        }
        // `redirected_tty_write`: while a TIOCCONS redirect is set, writes
        // to `/dev/console` (not the VTs or `/dev/tty`) go to that tty.
        if matches!(self.kind, ConsoleNodeKind::Console) {
            if let Some(target) = crate::console_tty::redirect() {
                return Box::pin(async move { target.write(0, buf).await });
            }
        }
        if self.port().output_stopped() && !buf.is_empty() {
            return Box::pin(async { Err(FsError::WouldBlock) });
        }
        // The tty write path, same as `sys_write` to fd 1/2: OPOST runs in
        // the node's port, and the bytes reach its device (the UART for
        // `ttyS0`, the framebuffer console for the VT) verbatim afterwards.
        // Using `write_str` (the printk path) instead would skip `c_oflag`,
        // hardcode a CR the line discipline had not asked for, and copy VT
        // output to the serial line.
        let n = self.port().write_user(buf);
        Box::pin(async move { Ok(n) })
    }

    fn stat(&self) -> Stat {
        let perms = match self.kind {
            ConsoleNodeKind::Console => 0o600,
            ConsoleNodeKind::CurrentTty => 0o666,
            ConsoleNodeKind::Virtual(_) => 0o620,
            // devtmpfs creates a UART node 0600 and udev's
            // 50-udev-default.rules makes it 0660 group uucp.
            ConsoleNodeKind::Serial(_) => 0o660,
        };
        Stat {
            size: 0,
            blocks: 0,
            mode: Mode {
                file_type: FileType::Special,
                perms,
            },
            mtime_cycles: 0,
        }
    }

    fn rdev(&self) -> u64 {
        match self.kind {
            ConsoleNodeKind::Console => linux_makedev(5, 1),
            ConsoleNodeKind::CurrentTty => linux_makedev(5, 0),
            ConsoleNodeKind::Virtual(index) => linux_makedev(4, index),
            ConsoleNodeKind::Serial(index) => linux_makedev(4, 64 + index),
        }
    }

    fn ino(&self) -> u64 {
        device_inode(self.rdev(), 1)
    }

    fn owners(&self) -> (u32, u32) {
        match self.kind {
            // A VT node's owner is mutable: logind chowns a session's VT to the
            // session user (and back to root on restore). Default root:tty.
            ConsoleNodeKind::Virtual(index) => crate::vt::owner(index),
            _ => (0, 0),
        }
    }

    fn set_owners<'a>(&'a self, uid: u32, gid: u32) -> FsFuture<'a, ()> {
        Box::pin(async move {
            match self.kind {
                // `chown(/dev/ttyN, uid, gid)` — logind assigns a session's VT
                // to its user so the compositor can drive it. Console/tty
                // aliases stay root-owned (a chown there is a no-op success,
                // matching devtmpfs semantics for the shared console).
                ConsoleNodeKind::Virtual(index) => {
                    crate::vt::set_owner(index, uid, gid);
                    Ok(())
                }
                _ => Ok(()),
            }
        })
    }

    fn set_perms<'a>(&'a self, _perms: u16) -> FsFuture<'a, ()> {
        // `fchmod(/dev/ttyN, ...)` — logind sets a session's VT to root:tty 0620
        // on acquire and restores it on release (`session_restore_vt` ->
        // `vt_restore`, which fchmods the VT fd). NARF has a single logical
        // console whose permissions are advisory (the compositor drives the VT),
        // and owner is tracked via `set_owners` while perms are not surfaced, so
        // accept the mode as a no-op success. The FileOps default returns
        // `Unsupported`, which `sys_fchmod` maps to -EOPNOTSUPP — that made
        // logind log "Failed to restore VT, ignoring: Operation not supported"
        // for the seat0 greeter session on teardown.
        Box::pin(async move { Ok(()) })
    }

    /// Explicit FRAME declaration: console/tty state is shared FRAME core (printk, IRQ, every session). Retained
    /// allocations are shared-heap and FRAME-reachable from
    /// every scope; see `ioctl_domain` module docs.
    fn ioctl_domain(&self) -> narf_lib::id::DomainId {
        narf_lib::id::DomainId::FRAME
    }
    fn ioctl_user<'a>(
        &'a self,
        cmd: u32,
        arg: u64,
        _context: &'a dyn crate::IoctlContext,
    ) -> FsFuture<'a, u64> {
        // VT_WAITACTIVE and VT_WAITEVENT sleep on the VT layer's wake. The wait is
        // available through the console aliases (/dev/console, /dev/tty)
        // whichever port backs the console, and through VT ttys: the
        // switch it waits for is a logical VT-layer event, not UART
        // state. A UART's own tty (/dev/ttyS<n>) keeps the sync
        // fallback below, which answers -ENOTTY (#2137).
        if (matches!(
            self.kind,
            ConsoleNodeKind::Console | ConsoleNodeKind::CurrentTty
        ) || self.port().kind() != crate::console_tty::PortKind::Serial)
            && !self.hung_up()
        {
            if let Some(wait) = crate::console_tty::wait_ioctl(self.port(), cmd, arg) {
                return wait;
            }
        }
        Box::pin(async move { self.ioctl(cmd, arg as usize) })
    }

    /// Terminal ioctls so `/dev/console` looks like a real tty: a
    /// successful `TCGETS` (returning a cooked-mode termios) makes
    /// `isatty(0)` true, which is what flips a shell into interactive
    /// mode. `TCSETS*` round-trips the caller's termios (so a program
    /// can switch raw/cooked); `TIOCGWINSZ` reports the window size.
    /// Other requests fall through to `-ENOTTY`.
    fn ioctl(&self, cmd: u32, arg: usize) -> Result<u64, crate::FsError> {
        use crate::devfs_pty::{
            read_user_i32, read_user_termios, read_user_termios2, read_user_vt_mode,
            read_user_winsize, write_user_i32, write_user_termios, write_user_termios2,
            write_user_vt_mode, write_user_vt_stat, write_user_winsize, WireWinsize, FIONREAD,
            KDGETMODE, KDGKBMODE, KDSETMODE, KDSIGACCEPT, KDSKBMODE, TCFLSH, TCGETS, TCGETS2,
            TCSBRK, TCSETS, TCSETS2, TCSETSF, TCSETSF2, TCSETSW, TCSETSW2, TCXONC, TIOCGPGRP,
            TIOCGSID, TIOCGWINSZ, TIOCNOTTY, TIOCSCTTY, TIOCSPGRP, TIOCSWINSZ, VT_ACTIVATE,
            VT_DISALLOCATE, VT_GETMODE, VT_GETSTATE, VT_LOCKSWITCH, VT_OPENQRY, VT_RELDISP,
            VT_SETMODE, VT_UNLOCKSWITCH, VT_WAITACTIVE,
        };
        if self.hung_up() {
            return Err(crate::devfs_pty::hung_up_tty_ioctl(cmd));
        }
        // Termios + winsize + foreground pgrp are owned by the node's
        // `console_tty` port, so a TCSETS / tcsetpgrp on /dev/console is
        // visible to fd 0 (and to /dev/ttyS0 or /dev/tty1, whichever the
        // console is) and vice versa.
        //
        // The VT a per-fd VT ioctl (VT_GETMODE / VT_SETMODE) applies to: the
        // one whose tty this is, else (`/dev/console` on the UART) the
        // currently active VT.
        let this_vt = self.port().ioctl_vt();
        // The KD ioctls are `vt_ioctl`'s, installed on VT ttys only; a UART
        // answers them -ENOTTY (`tty_ioctl` -> `-ENOIOCTLCMD`), also through
        // `/dev/console` when the console is `ttyS0`, and on a probed-UART
        // tty exactly as on `ttyS0`. The VT ioctls are different: they are
        // logical VT-layer operations (`vt::activate` only flips the
        // active-VT number and notifies — no UART hardware is involved), so
        // the console aliases (`/dev/console`, `/dev/tty`) forward them to
        // the VT layer whichever port backs the console (#2137). Only a
        // UART's own tty (`/dev/ttyS<n>`) answers the VT ioctls -ENOTTY,
        // as on Linux.
        let console_alias = matches!(
            self.kind,
            ConsoleNodeKind::Console | ConsoleNodeKind::CurrentTty
        );
        if self.port().kind().is_serial()
            && (matches!(
                cmd,
                KDGETMODE | KDGKBMODE | KDSETMODE | KDSIGACCEPT | KDSKBMODE
            ) || (!console_alias
                && matches!(
                    cmd,
                    VT_ACTIVATE
                        | VT_DISALLOCATE
                        | VT_GETMODE
                        | VT_GETSTATE
                        | VT_LOCKSWITCH
                        | VT_OPENQRY
                        | VT_RELDISP
                        | VT_SETMODE
                        | VT_UNLOCKSWITCH
                        | VT_WAITACTIVE
                )))
        {
            return Err(crate::FsError::Unsupported);
        }
        match cmd {
            TCGETS => {
                let raw = self.port().termios();
                // SAFETY: ioctl syscall context; the helper checks `arg` (`struct termios *`) itself.
                unsafe { write_user_termios(arg, &raw)? };
                Ok(0)
            }
            TCSETS | TCSETSW | TCSETSF => {
                // SAFETY: ioctl syscall context; the helper checks `arg` (`struct termios *`) itself.
                let raw = unsafe { read_user_termios(arg)? };
                if cmd == TCSETSF {
                    self.port().flush_input();
                }
                self.port().set_termios(raw);
                Ok(0)
            }
            TCGETS2 => {
                let raw = self.port().termios();
                // SAFETY: ioctl syscall context; the helper checks `arg` (`struct termios2 *`) itself.
                unsafe { write_user_termios2(arg, &raw)? };
                Ok(0)
            }
            TCSETS2 | TCSETSW2 | TCSETSF2 => {
                // SAFETY: ioctl syscall context; the helper checks `arg` (`struct termios2 *`) itself.
                let raw = unsafe { read_user_termios2(arg)? };
                if cmd == TCSETSF2 {
                    self.port().flush_input();
                }
                self.port().set_termios(raw);
                Ok(0)
            }
            TIOCGWINSZ => {
                let cur = self.port().winsize();
                let ws = WireWinsize {
                    ws_row: cur.rows,
                    ws_col: cur.cols,
                    ws_xpixel: cur.xpixel,
                    ws_ypixel: cur.ypixel,
                };
                // SAFETY: ioctl syscall context; the helper checks `arg` (`struct winsize *`) itself.
                unsafe { write_user_winsize(arg, ws)? };
                Ok(0)
            }
            TIOCSWINSZ => {
                // SAFETY: ioctl syscall context; the helper checks `arg` (`struct winsize *`) itself.
                let ws = unsafe { read_user_winsize(arg)? };
                let size = crate::devfs_pty::WinSize {
                    rows: ws.ws_row,
                    cols: ws.ws_col,
                    xpixel: ws.ws_xpixel,
                    ypixel: ws.ws_ypixel,
                };
                crate::console_tty::set_winsize(self.port(), size)?;
                Ok(0)
            }
            TIOCGPGRP => {
                // tcgetpgrp on /dev/console — the singleton fg pgrp. No
                // auto-install here (the caller's pgrp isn't reachable from
                // this crate); fd 0's TIOCGPGRP handles that fallback, and
                // getty sets the fg pgrp explicitly via tcsetpgrp.
                let pgrp = self.port().fg_pgrp() as i32;
                // SAFETY: ioctl syscall context; the helper checks `arg` (`pid_t *`) itself.
                unsafe { write_user_i32(arg, pgrp)? };
                Ok(0)
            }
            TIOCSPGRP => {
                // SAFETY: ioctl syscall context; the helper checks `arg` (`pid_t *`) itself.
                let pgrp = unsafe { read_user_i32(arg)? };
                if pgrp < 0 {
                    return Err(crate::FsError::InvalidData);
                }
                self.port().set_fg_pgrp(pgrp as u64);
                Ok(0)
            }
            TIOCSCTTY => {
                // Make /dev/console the caller's controlling terminal. The
                // per-task ctty table lives in userspace; reach it via the
                // hook installed at boot (see `install_ctty_hooks`).
                crate::console_tty::tiocsctty(self.port(), arg, true)?;
                Ok(0)
            }
            TIOCNOTTY => {
                // Give up the controlling terminal (login's pre-claim reset).
                let _ = arg;
                crate::console_tty::tiocnotty(self.port())?;
                Ok(0)
            }
            TIOCGSID => {
                // tcgetsid(3): the tty session's leader sid (visible-pid).
                let sid = crate::console_tty::tiocgsid() as i32;
                // SAFETY: ioctl syscall context; the helper checks `arg` (`pid_t *`) itself.
                unsafe { write_user_i32(arg, sid)? };
                Ok(0)
            }
            FIONREAD => {
                let n = self.port().readable_bytes() as i32;
                // SAFETY: ioctl syscall context; the helper checks `arg` (`int *`) itself.
                unsafe { write_user_i32(arg, n)? };
                Ok(0)
            }
            TCSBRK => {
                // Unbuffered output, no hardware BREAK on the singleton
                // console — drain has nothing to do. Linux accepts any
                // TCSBRK argument (0 sends BREAK, nonzero drains).
                Ok(0)
            }
            TCFLSH => {
                // `drivers/tty/tty_ioctl.c::__tty_perform_flush`:
                // TCIFLUSH(0)/TCOFLUSH(1)/TCIOFLUSH(2); anything else is
                // -EINVAL, as the pty path already reports. Output is not
                // queued.
                if arg > 2 {
                    return Err(FsError::InvalidData);
                }
                if arg != 1 {
                    self.port().flush_input();
                }
                Ok(0)
            }
            TCXONC => self.port().flow_control(arg),
            KDGETMODE => {
                // `vc->vc_mode`.
                // SAFETY: ioctl syscall context; the helper checks `arg` (`int *`) itself.
                unsafe { write_user_i32(arg, crate::vt::kd_mode(this_vt) as i32)? };
                Ok(0)
            }
            KDGKBMODE => {
                // `vt_do_kdgkbmode`. This reported 0 — `K_RAW`, not the
                // `K_XLATE` its comment claimed — so systemd-vconsole-setup
                // took every VT for one an X server owns ("not in K_XLATE or
                // K_UNICODE") and never configured the keyboard.
                // SAFETY: ioctl syscall context; the helper checks `arg` (`int *`) itself.
                unsafe { write_user_i32(arg, crate::vt::kbd_mode(this_vt) as i32)? };
                Ok(0)
            }
            KDSKBMODE => {
                // `if (!perm) return -EPERM; vt_do_kdskbmode(console, arg)`.
                if !crate::console_tty::vt_perm(self.port()) {
                    return Err(crate::FsError::OperationNotPermitted);
                }
                crate::vt::set_kbd_mode(this_vt, arg as u32)
                    .map_err(|()| crate::FsError::InvalidData)?;
                // `tty_ldisc_flush`.
                self.port().flush_input();
                Ok(0)
            }
            KDSIGACCEPT => crate::console_tty::kdsigaccept(self.port(), arg),
            KDSETMODE => {
                if !crate::console_tty::vt_perm(self.port()) {
                    return Err(crate::FsError::OperationNotPermitted);
                }
                // KD_TEXT / KD_GRAPHICS, a compositor's "take over the VT"
                // step. Linux ref: drivers/tty/vt/vt_ioctl.c `vt_kdsetmode`.
                let mode = u32::try_from(arg).map_err(|_| crate::FsError::InvalidData)?;
                crate::vt::set_kd_mode(this_vt, mode)
                    .map(|()| 0)
                    .map_err(|()| crate::FsError::InvalidData)
            }
            // ── VT layer ─────────────────────────────────────────────
            // seat0 is VT-owning in logind, so the DM/compositor drive session
            // activation through these. See `crate::vt`. The VT a per-fd op
            // applies to is `this_vt` above.
            VT_OPENQRY => {
                // The lowest VT that nobody has open, for the DM to run its
                // session on, or -1.
                let n = crate::vt::openqry().map(|n| n as i32).unwrap_or(-1);
                // SAFETY: ioctl syscall context; the helper checks `arg` (`int *`) itself.
                unsafe { write_user_i32(arg, n)? };
                Ok(0)
            }
            VT_GETSTATE => {
                let active = crate::vt::active_vt() as u16;
                let state = crate::vt::in_use_mask();
                // SAFETY: ioctl syscall context; the helper checks `arg` (`struct vt_stat *`) itself.
                unsafe { write_user_vt_stat(arg, active, 0, state)? };
                Ok(0)
            }
            VT_ACTIVATE => {
                if !crate::console_tty::vt_perm(self.port()) {
                    return Err(crate::FsError::OperationNotPermitted);
                }
                let target = u32::try_from(arg).map_err(|_| crate::FsError::NoDeviceAddress)?;
                crate::vt::activate(target)
                    .map(|()| 0)
                    .map_err(|()| crate::FsError::NoDeviceAddress)
            }
            VT_LOCKSWITCH | VT_UNLOCKSWITCH => {
                crate::vt::lock_switch(cmd == VT_LOCKSWITCH).map(|()| 0)
            }
            VT_WAITACTIVE => {
                if !crate::console_tty::vt_perm(self.port()) {
                    return Err(crate::FsError::OperationNotPermitted);
                }
                // The async ioctl_user path waits on a durable wake. Direct
                // sync callers may only succeed when the target is active.
                if !(1..=crate::vt::MAX_VT as usize).contains(&arg) {
                    Err(crate::FsError::NoDeviceAddress)
                } else if crate::vt::active_vt() as usize == arg {
                    Ok(0)
                } else {
                    Err(crate::FsError::WouldBlock)
                }
            }
            VT_DISALLOCATE => crate::vt::disallocate(arg).map(|()| 0),
            VT_GETMODE => {
                let m = crate::vt::get_mode(this_vt);
                // SAFETY: ioctl syscall context; the helper checks `arg` (`struct vt_mode *`) itself.
                unsafe { write_user_vt_mode(arg, m.mode, m.waitv, m.relsig, m.acqsig, m.frsig)? };
                Ok(0)
            }
            VT_SETMODE => {
                if !crate::console_tty::vt_perm(self.port()) {
                    return Err(crate::FsError::OperationNotPermitted);
                }
                // SAFETY: ioctl syscall context; the helper checks `arg` (`struct vt_mode *`) itself.
                let (mode, waitv, relsig, acqsig, frsig) = unsafe { read_user_vt_mode(arg)? };
                crate::vt::set_mode(
                    this_vt,
                    crate::vt::VtMode {
                        mode,
                        waitv,
                        relsig,
                        acqsig,
                        frsig,
                    },
                )
                .map(|()| 0)
                .map_err(|()| crate::FsError::InvalidData)
            }
            VT_RELDISP => {
                if !crate::console_tty::vt_perm(self.port()) {
                    return Err(crate::FsError::OperationNotPermitted);
                }
                crate::vt::release_display(this_vt, arg as u64)
                    .map(|()| 0)
                    .map_err(|()| crate::FsError::InvalidData)
            }
            _ => crate::console_tty::keyboard_ioctl(self.port(), cmd, arg),
        }
    }
}

// ── /dev/fd + /dev/stdin /dev/stdout /dev/stderr ─────────────────────
//
// Linux models these as symlinks that tools like `bash -c 'cat /dev/fd/0'`
// and musl `fopen("/dev/stdin", …)` rely on.  They point into /proc/self:
//
//   /dev/fd      → /proc/self/fd          (directory symlink)
//   /dev/stdin   → /proc/self/fd/0        (character-device symlink)
//   /dev/stdout  → /proc/self/fd/1
//   /dev/stderr  → /proc/self/fd/2
//
// Linux ref: `init/do_mounts.c` — the /dev/fd symlink is created by the
// devtmpfs init path; /dev/stdin etc. live in glibc's `/lib/udev/rules.d`
// or are created by `mknod` in the distro's initrd.  In any case the
// standard targets are /proc/self/fd/*.
//
// [[devfs-symlinks]] The VFS walker in `resolve_async` follows any node
// whose stat() reports `FileType::Symlink` by reading its target and
// re-resolving, so a simple readable node with the right stat suffices.

/// A symlink inside /dev — stat() is S_IFLNK, read() returns the
/// target string verbatim (the shape sys_readlink and resolve_async use).
#[derive(Debug)]
struct DevSymlink {
    /// Symlink target (absolute path).
    target: ArenaString,
    inode: u64,
}

pub(crate) fn symlink_file(name: &str, target: String) -> Arc<dyn FileOps> {
    Arc::new(DevSymlink {
        target: ArenaString::copy_from_str(&target),
        inode: named_inode(name, 2),
    })
}

impl FileOps for DevSymlink {
    fn read<'a>(&'a self, offset: u64, buf: &'a mut [u8]) -> FsFuture<'a, usize> {
        let bytes = self.target.as_bytes();
        let start = offset as usize;
        let n = if start >= bytes.len() {
            0
        } else {
            let avail = bytes.len() - start;
            let n = avail.min(buf.len());
            buf[..n].copy_from_slice(&bytes[start..start + n]);
            n
        };
        Box::pin(async move { Ok(n) })
    }
    fn write<'a>(&'a self, _offset: u64, _buf: &'a [u8]) -> FsFuture<'a, usize> {
        Box::pin(async move { Err(FsError::ReadOnly) })
    }
    fn stat(&self) -> Stat {
        // size MUST equal the target length: sys_readlink sizes its
        // staging buffer from st.size so size:0 makes readlink return
        // an empty string.  See the same note in ProcFdFile::stat.
        Stat {
            size: self.target.len() as u64,
            blocks: 0,
            mode: Mode {
                file_type: FileType::Symlink,
                perms: 0o777,
            },
            mtime_cycles: 0,
        }
    }
    fn ino(&self) -> u64 {
        self.inode
    }
}

/// An empty directory node used purely as a **mountpoint stub** under
/// `/dev` (e.g. `/dev/shm`, `/dev/mqueue`, `/dev/hugepages`). An init
/// system `open()`s these O_PATH|O_DIRECTORY to get a target fd and then
/// mounts tmpfs / mqueue / hugetlbfs over them; the mount is tracked by the
/// registry at that path, so this stub's (empty) contents are shadowed and
/// never observed once mounted.
struct DevEmptyDir {
    inode: u64,
}

impl DirOps for DevEmptyDir {
    fn ino(&self) -> u64 {
        self.inode
    }
    fn lookup(&self, _name: &str) -> Option<Arc<dyn FileOps>> {
        None
    }
    fn iter(&self) -> Box<dyn Iterator<Item = crate::DirEntry> + '_> {
        Box::new(core::iter::empty())
    }
    fn enumerate(&self, _cursor: usize, _max: usize) -> Vec<(String, FileType)> {
        Vec::new()
    }
    fn symlink<'a>(&'a self, _name: &'a str, _target: &'a str) -> FsFuture<'a, Arc<dyn FileOps>> {
        Box::pin(async move { Err(FsError::ReadOnly) })
    }
}

fn valid_leaf_name(name: &str) -> bool {
    !name.is_empty() && name != "." && name != ".." && !name.contains('/') && !name.contains('\0')
}

pub(crate) fn dynamic_lookup_file(
    nodes: &IrqSafeSpinLock<DynamicMap>,
    name: &str,
) -> Option<Arc<dyn FileOps>> {
    let current_nodes = nodes.lock().get(name).cloned()?;
    match current_nodes {
        DynamicNode::Node(node) => Some(Arc::new(MknodFile { node }) as Arc<dyn FileOps>),
        DynamicNode::Symlink { target, inode } => {
            Some(Arc::new(DevSymlink { target, inode }) as Arc<dyn FileOps>)
        }
        DynamicNode::Directory(_) => None,
    }
}

fn dynamic_lookup_dir(nodes: &IrqSafeSpinLock<DynamicMap>, name: &str) -> Option<Arc<dyn DirOps>> {
    match nodes.lock().get(name).cloned()? {
        DynamicNode::Directory(dir) => Some(dir as Arc<dyn DirOps>),
        DynamicNode::Node(_) | DynamicNode::Symlink { .. } => None,
    }
}

pub(crate) fn dynamic_enumerate(nodes: &IrqSafeSpinLock<DynamicMap>) -> Vec<(String, FileType)> {
    crate::tcb_map::list_locked(
        nodes,
        |nodes| nodes.len(),
        |nodes, out| {
            out.extend(nodes.iter().map(|(name, node)| {
                let file_type = match node {
                    DynamicNode::Node(node) => node.metadata.lock().file_type,
                    DynamicNode::Symlink { .. } => FileType::Symlink,
                    DynamicNode::Directory(_) => FileType::Dir,
                };
                (String::from(name.as_str()), file_type)
            }));
        },
    )
    .unwrap_or_default()
}

pub(crate) fn dynamic_symlink(
    nodes: &IrqSafeSpinLock<DynamicMap>,
    name: &str,
    target: &str,
) -> Result<Arc<dyn FileOps>, FsError> {
    if !valid_leaf_name(name) {
        return Err(FsError::InvalidPath);
    }
    let mut entries = nodes.lock();
    if entries.contains_key(name) {
        return Err(FsError::Busy);
    }
    let inode = NEXT_DYNAMIC_INO.fetch_add(1, Ordering::Relaxed);
    entries.insert(
        name.into(),
        DynamicNode::Symlink {
            target: target.into(),
            inode,
        },
    );
    Ok(Arc::new(DevSymlink {
        target: target.into(),
        inode,
    }) as Arc<dyn FileOps>)
}

fn dynamic_mkdir(
    nodes: &IrqSafeSpinLock<DynamicMap>,
    name: &str,
    perms: u16,
    parent: Option<Weak<DynamicDirectory>>,
) -> Result<Arc<dyn DirOps>, FsError> {
    if !valid_leaf_name(name) {
        return Err(FsError::InvalidPath);
    }
    let dir = Arc::new_cyclic(|this| DynamicDirectory {
        inode: NEXT_DYNAMIC_INO.fetch_add(1, Ordering::Relaxed),
        perms: IrqSafeSpinLock::new(perms & 0o7777),
        entries: IrqSafeSpinLock::new(TcbMap::new()),
        this: this.clone(),
        parent: IrqSafeSpinLock::new(parent),
        removed: AtomicBool::new(false),
    });
    let mut entries = nodes.lock();
    if entries.contains_key(name) {
        return Err(FsError::Busy);
    }
    entries.insert(name.into(), DynamicNode::Directory(dir.clone()));
    Ok(dir as Arc<dyn DirOps>)
}

pub(crate) fn dynamic_unlink(
    nodes: &IrqSafeSpinLock<DynamicMap>,
    name: &str,
) -> Result<(), FsError> {
    let mut entries = nodes.lock();
    match entries.get(name) {
        Some(DynamicNode::Directory(_)) => Err(FsError::Busy),
        Some(_) => {
            entries.remove(name);
            Ok(())
        }
        None => Err(FsError::NotFound),
    }
}

fn dynamic_rmdir(nodes: &IrqSafeSpinLock<DynamicMap>, name: &str) -> Result<(), FsError> {
    let _tree = TREE.lock();
    let mut entries = nodes.lock();
    match entries.get(name) {
        Some(DynamicNode::Directory(dir)) if dir.entries.lock_nested(1).is_empty() => {
            dir.removed.store(true, Ordering::Release);
            entries.remove(name);
            Ok(())
        }
        Some(DynamicNode::Directory(_)) => Err(FsError::Busy),
        Some(_) => Err(FsError::InvalidPath),
        None => Err(FsError::NotFound),
    }
}

pub(crate) fn dynamic_rename(
    nodes: &IrqSafeSpinLock<DynamicMap>,
    old_name: &str,
    new_name: &str,
) -> Result<(), FsError> {
    let name = RuntimeName::beside_fixed(nodes, false);
    runtime_rename((&name, old_name), (&name, new_name), 0, None)
}

/// Whether `node` is directory `of` or one that `of` is somewhere below. The
/// caller holds [`TREE`].
fn is_above(node: &DynamicNode, of: Option<&DynamicDirectory>) -> bool {
    let DynamicNode::Directory(top) = node else {
        return false;
    };
    let mut at = of.map(|dir| dir.this.clone());
    while let Some(dir) = at.take().and_then(|dir| dir.upgrade()) {
        if Arc::ptr_eq(&dir, top) {
            return true;
        }
        at = dir.parent.lock().clone();
    }
    false
}

/// `shmem_rename2`, which devtmpfs has with `CONFIG_TMPFS`: `RENAME_NOREPLACE`,
/// `RENAME_EXCHANGE` and, with the user and group of `whiteout`,
/// `RENAME_WHITEOUT`.
///
/// LINUX-GAP: Linux gives every node of devtmpfs any name. Here one that the
/// kernel provides is not in a map and keeps its name, and a directory of
/// aliases takes no directory (`OperationNotPermitted`).
fn runtime_rename(
    (from, old_name): (&RuntimeName<'_>, &str),
    (to, new_name): (&RuntimeName<'_>, &str),
    flags: u32,
    whiteout: Option<(u32, u32)>,
) -> Result<(), FsError> {
    const RENAME_NOREPLACE: u32 = 1;
    const RENAME_EXCHANGE: u32 = 2;
    if !matches!(flags, 0 | RENAME_NOREPLACE | RENAME_EXCHANGE) {
        return Err(FsError::Unsupported);
    }
    if !valid_leaf_name(new_name) {
        return Err(FsError::InvalidPath);
    }
    if flags == RENAME_NOREPLACE && to.kernel {
        return Err(FsError::AlreadyExists);
    }
    if from.fixed || to.fixed {
        return Err(FsError::OperationNotPermitted);
    }
    // `shmem_whiteout`, with no lock held.
    let whiteout = whiteout.map(|(uid, gid)| {
        let metadata = MknodMetadata {
            file_type: FileType::Special,
            rdev: 0,
            perms: 0,
            uid,
            gid,
        };
        DynamicNode::Node(Arc::new(MknodNode {
            inode: NEXT_DYNAMIC_INO.fetch_add(1, Ordering::Relaxed),
            metadata: IrqSafeSpinLock::new(metadata),
        }))
    });
    let is_dir = |node: &DynamicNode| matches!(node, DynamicNode::Directory(_));
    // Goes once the locks, which keep interrupts off, are free.
    let _gone;
    let _tree = TREE.lock();
    let one_map = core::ptr::eq(from.map, to.map);
    let mut source = from.map.lock();
    // `TREE` lets no other rename take the two the other way round.
    let mut target = (!one_map).then(|| to.map.lock_nested(1));
    let missing = |name: &RuntimeName<'_>| {
        if name.kernel {
            FsError::OperationNotPermitted
        } else {
            FsError::NotFound
        }
    };
    let moved = source.get(old_name).cloned().ok_or(missing(from))?;
    if one_map && old_name == new_name {
        return if flags == RENAME_NOREPLACE {
            Err(FsError::AlreadyExists)
        } else {
            Ok(())
        };
    }
    let map: &DynamicMap = match &target {
        Some(target) => target,
        None => &source,
    };
    let there = map.get(new_name).cloned();
    if is_above(&moved, to.dir) {
        return Err(FsError::InvalidPath);
    }
    // As mkdir there.
    if to.aliases && is_dir(&moved) {
        return Err(FsError::OperationNotPermitted);
    }
    if flags == RENAME_EXCHANGE {
        let there = there.ok_or(missing(to))?;
        if from.aliases && is_dir(&there) {
            return Err(FsError::OperationNotPermitted);
        }
        if is_above(&there, from.dir) {
            return Err(FsError::InvalidPath);
        }
        from.adopt(&there);
        to.adopt(&moved);
        source.insert(old_name.into(), there);
        let map: &mut DynamicMap = match &mut target {
            Some(target) => target,
            None => &mut source,
        };
        map.insert(new_name.into(), moved);
        _gone = None;
        return Ok(());
    }
    if let Some(there) = &there {
        if flags == RENAME_NOREPLACE {
            return Err(FsError::AlreadyExists);
        }
        if is_dir(there) != is_dir(&moved) || is_above(there, from.dir) {
            return Err(FsError::Busy);
        }
        if let DynamicNode::Directory(dir) = there {
            if !dir.entries.lock_nested(2).is_empty() {
                return Err(FsError::Busy);
            }
        }
    }
    if to
        .dir
        .is_some_and(|dir| dir.removed.load(Ordering::Acquire))
    {
        return Err(FsError::NotFound);
    }
    if let Some(DynamicNode::Directory(dir)) = &there {
        dir.removed.store(true, Ordering::Release);
    }
    to.adopt(&moved);
    source.remove(old_name);
    let map: &mut DynamicMap = match &mut target {
        Some(target) => target,
        None => &mut source,
    };
    map.insert(new_name.into(), moved);
    if let Some(whiteout) = whiteout {
        source.insert(old_name.into(), whiteout);
    }
    _gone = there;
    Ok(())
}

/// [`runtime_rename`] between two directories.
pub(crate) fn rename_into(
    old_dir: &dyn DirOps,
    old_name: &str,
    new_dir: &dyn DirOps,
    new_name: &str,
    flags: u32,
    whiteout: Option<(u32, u32)>,
) -> Result<(), FsError> {
    let from = old_dir
        .devtmpfs_name(old_name)
        .ok_or(FsError::Unsupported)?;
    let to = new_dir
        .devtmpfs_name(new_name)
        .ok_or(FsError::CrossDevice)?;
    runtime_rename((&from, old_name), (&to, new_name), flags, whiteout)
}

/// The renames of a directory that has [`DirOps::devtmpfs_name`], within its
/// `impl DirOps`.
macro_rules! runtime_renames {
    () => {
        fn supports_exchange(&self) -> bool {
            true
        }

        fn rename_to<'a>(
            &'a self,
            old_name: &'a str,
            new_dir: &'a dyn $crate::DirOps,
            new_name: &'a str,
            flags: u32,
        ) -> $crate::FsFuture<'a, ()> {
            let result = $crate::devfs::rename_into(self, old_name, new_dir, new_name, flags, None);
            alloc::boxed::Box::pin(async move { result })
        }

        fn rename_whiteout<'a>(
            &'a self,
            old_name: &'a str,
            new_dir: &'a dyn $crate::DirOps,
            new_name: &'a str,
            noreplace: bool,
            owner: (u32, u32),
        ) -> $crate::FsFuture<'a, ()> {
            let (flags, whiteout) = (u32::from(noreplace), Some(owner));
            let result =
                $crate::devfs::rename_into(self, old_name, new_dir, new_name, flags, whiteout);
            alloc::boxed::Box::pin(async move { result })
        }
    };
}
pub(crate) use runtime_renames;

impl DirOps for DynamicDirectory {
    fn ino(&self) -> u64 {
        self.inode
    }

    fn dir_mode(&self) -> u16 {
        *self.perms.lock()
    }

    fn set_dir_mode(&self, perms: u16) {
        *self.perms.lock() = perms & 0o7777;
    }

    fn lookup(&self, name: &str) -> Option<Arc<dyn FileOps>> {
        dynamic_lookup_file(&self.entries, name)
    }

    fn lookup_dir(&self, name: &str) -> Option<Arc<dyn DirOps>> {
        dynamic_lookup_dir(&self.entries, name)
    }

    fn iter(&self) -> Box<dyn Iterator<Item = DirEntry> + '_> {
        Box::new(
            self.enumerate(0, usize::MAX)
                .into_iter()
                .map(|(name, file_type)| DirEntry {
                    name: alloc::borrow::Cow::Owned(name),
                    file_type,
                }),
        )
    }

    fn enumerate(&self, cursor: usize, max: usize) -> Vec<(String, FileType)> {
        dynamic_enumerate(&self.entries)
            .into_iter()
            .skip(cursor)
            .take(max)
            .collect()
    }

    fn mknod<'a>(
        &'a self,
        name: &'a str,
        file_type: FileType,
        rdev: u64,
    ) -> FsFuture<'a, Arc<dyn FileOps>> {
        Box::pin(async move {
            if !matches!(file_type, FileType::Special | FileType::Block) {
                return Err(FsError::Unsupported);
            }
            mknod_register(&self.entries, name, MknodMetadata::device(file_type, rdev))
        })
    }

    fn create_socket<'a>(&'a self, name: &'a str, perms: u16) -> FsFuture<'a, Arc<dyn FileOps>> {
        self.create_socket_with_attrs(name, perms, 0, 0)
    }

    fn create_socket_with_attrs<'a>(
        &'a self,
        name: &'a str,
        perms: u16,
        uid: u32,
        gid: u32,
    ) -> FsFuture<'a, Arc<dyn FileOps>> {
        dynamic_socket(&self.entries, name, perms, uid, gid)
    }

    fn symlink<'a>(&'a self, name: &'a str, target: &'a str) -> FsFuture<'a, Arc<dyn FileOps>> {
        let result = dynamic_symlink(&self.entries, name, target);
        Box::pin(async move { result })
    }

    fn mkdir<'a>(&'a self, name: &'a str) -> FsFuture<'a, Arc<dyn DirOps>> {
        let parent = Some(self.this.clone());
        let result = dynamic_mkdir(&self.entries, name, 0o755, parent);
        Box::pin(async move { result })
    }

    fn unlink<'a>(&'a self, name: &'a str) -> FsFuture<'a, ()> {
        let result = dynamic_unlink(&self.entries, name);
        Box::pin(async move { result })
    }

    fn rmdir<'a>(&'a self, name: &'a str) -> FsFuture<'a, ()> {
        let result = dynamic_rmdir(&self.entries, name);
        Box::pin(async move { result })
    }

    fn rename<'a>(&'a self, old_name: &'a str, new_name: &'a str) -> FsFuture<'a, ()> {
        let result = dynamic_rename(&self.entries, old_name, new_name);
        Box::pin(async move { result })
    }

    fn devtmpfs_name(&self, _name: &str) -> Option<RuntimeName<'_>> {
        Some(RuntimeName {
            map: &self.entries,
            dir: Some(self),
            kernel: false,
            fixed: false,
            aliases: false,
        })
    }

    runtime_renames!();
}

// A static node has one descriptor for lookup, visibility, type and readdir.
// Device-family extensions live in the provider registry.
mod delegate;
mod entries;

fn static_entry_type(name: &str) -> Option<FileType> {
    entries::find(name)
        .map(|entry| entry.file_type)
        .or_else(|| {
            if crate::devfs_vt::parse_vcs(name).is_some()
                || vt_number(name).is_some()
                || serial_number(name)
                    .is_some_and(|n| crate::console_tty::serial_port_by_index(n).is_some())
            {
                Some(FileType::Special)
            } else {
                None
            }
        })
}

fn vt_number(name: &str) -> Option<u32> {
    let value = name.strip_prefix("tty")?;
    if !value.bytes().all(|c| c.is_ascii_digit()) {
        return None;
    }
    value
        .parse()
        .ok()
        .filter(|v| (2..=crate::vt::MAX_VT).contains(v))
}

/// The `ttyS<n>` number of a probed-UART node name (`ttyS1`, `ttyS2`,
/// …), or `None` for anything else — including `ttyS0`, which is the
/// static entry and always wins on lookup before this fallback runs.
/// Same shape as [`vt_number`]: a name-level parse only; whether the
/// port exists is the caller's check, via `serial_port_by_index`.
fn serial_number(name: &str) -> Option<u32> {
    let value = name.strip_prefix("ttyS")?;
    if value.is_empty() || !value.bytes().all(|c| c.is_ascii_digit()) {
        return None;
    }
    value.parse().ok().filter(|&n| n >= 1)
}

/// `DevFs` root directory. Static device paths have precedence, while the
/// runtime tree accepts udev-style device nodes, directories, and symlinks.
struct DevDir;

impl DevDir {
    /// The node `name` of the kernel.
    fn kernel_file(name: &str) -> Option<Arc<dyn FileOps>> {
        if let Some(entry) = entries::find(name) {
            return (entry.file)();
        }
        if let Some(vt) = vt_number(name) {
            return Some(Arc::new(DevConsole::node(ConsoleNodeKind::Virtual(vt))));
        }
        // Probed-UART ttys: only when the port exists, so opening a
        // `ttyS<n>` with no such UART is ENOENT, never an alias of
        // another port. (Like the `vt_number` fallback, these names
        // resolve on open but are not enumerated in readdir.)
        if let Some(n) = serial_number(name) {
            if crate::console_tty::serial_port_by_index(n).is_some() {
                return Some(Arc::new(DevConsole::node(ConsoleNodeKind::Serial(n))));
            }
        }
        if let Some(id) = crate::devfs_rtc::secondary_rtc_id(name) {
            return Some(Arc::new(crate::devfs_rtc::DevRtcSecondary { id }));
        }
        if let Some((kind, vt)) = crate::devfs_vt::parse_vcs(name) {
            return Some(Arc::new(crate::devfs_vt::DevVcs::new(kind, vt)));
        }
        providers::lookup(name)
            .or_else(|| crate::devfs_loop::lookup_loop_file(name))
            .or_else(|| crate::devfs_zram::lookup_zram_file(name))
            .or_else(|| crate::devfs_block::lookup_block_file(name))
    }

    /// The directory `name` of the kernel.
    fn kernel_dir(name: &str) -> Option<Arc<dyn DirOps>> {
        if let Some(entry) = entries::find(name) {
            return (entry.directory)();
        }
        providers::lookup_dir(name)
    }
}

impl DirOps for DevDir {
    fn ino(&self) -> u64 {
        2
    }

    fn create_socket<'a>(&'a self, name: &'a str, perms: u16) -> FsFuture<'a, Arc<dyn FileOps>> {
        self.create_socket_with_attrs(name, perms, 0, 0)
    }

    fn create_socket_with_attrs<'a>(
        &'a self,
        name: &'a str,
        perms: u16,
        uid: u32,
        gid: u32,
    ) -> FsFuture<'a, Arc<dyn FileOps>> {
        if static_entry_type(name).is_some()
            || self.lookup(name).is_some()
            || self.lookup_dir(name).is_some()
        {
            return Box::pin(async { Err(FsError::Busy) });
        }
        dynamic_socket(&DYNAMIC_NODES, name, perms, uid, gid)
    }

    fn symlink<'a>(&'a self, name: &'a str, target: &'a str) -> FsFuture<'a, Arc<dyn FileOps>> {
        if !valid_leaf_name(name) || static_entry_type(name).is_some() {
            return Box::pin(async move { Err(FsError::Busy) });
        }
        let result = dynamic_symlink(&DYNAMIC_NODES, name, target);
        Box::pin(async move { result })
    }

    fn unlink<'a>(&'a self, name: &'a str) -> FsFuture<'a, ()> {
        let result = dynamic_unlink(&DYNAMIC_NODES, name);
        Box::pin(async move { result })
    }

    fn rename<'a>(&'a self, old_name: &'a str, new_name: &'a str) -> FsFuture<'a, ()> {
        if !valid_leaf_name(new_name) {
            return Box::pin(async { Err(FsError::Busy) });
        }
        if static_entry_type(new_name).is_some() {
            return Box::pin(async move {
                // udev stages every alias and then renameat()s it, including
                // /dev/rtc -> rtc0. Static paths remain protected: only an
                // equivalent symlink is an idempotent success. Consume the
                // staged link without replacing the static inode or target.
                let entry = entries::find(new_name).ok_or(FsError::Busy)?;
                if entry.file_type != FileType::Symlink {
                    return Err(FsError::Busy);
                }
                let node = (entry.file)().ok_or(FsError::Busy)?;
                let size = usize::try_from(node.stat().size).map_err(|_| FsError::Busy)?;
                if size > 4096 {
                    return Err(FsError::Busy);
                }
                let mut target = alloc::vec![0; size];
                if node.read(0, &mut target).await? != size {
                    return Err(FsError::Busy);
                }
                let target = core::str::from_utf8(&target).map_err(|_| FsError::Busy)?;
                let mut entries = DYNAMIC_NODES.lock();
                match entries.get(old_name) {
                    Some(DynamicNode::Symlink { target: source, .. })
                        if source == target
                            || (!source.starts_with('/')
                                && target.strip_prefix("/dev/") == Some(source.as_str())) =>
                    {
                        entries.remove(old_name);
                        Ok(())
                    }
                    _ => Err(FsError::Busy),
                }
            });
        }
        let result = dynamic_rename(&DYNAMIC_NODES, old_name, new_name);
        Box::pin(async move { result })
    }

    fn devtmpfs_name(&self, name: &str) -> Option<RuntimeName<'_>> {
        let kernel = static_entry_type(name).is_some()
            || Self::kernel_file(name).is_some()
            || Self::kernel_dir(name).is_some();
        Some(RuntimeName::beside_fixed(&DYNAMIC_NODES, kernel))
    }

    runtime_renames!();

    fn mkdir<'a>(&'a self, name: &'a str) -> FsFuture<'a, Arc<dyn DirOps>> {
        if !valid_leaf_name(name) || static_entry_type(name).is_some() {
            return Box::pin(async { Err(FsError::Busy) });
        }
        let result = dynamic_mkdir(&DYNAMIC_NODES, name, 0o755, None);
        Box::pin(async move { result })
    }

    fn rmdir<'a>(&'a self, name: &'a str) -> FsFuture<'a, ()> {
        if static_entry_type(name).is_some() {
            return Box::pin(async { Err(FsError::Busy) });
        }
        let result = dynamic_rmdir(&DYNAMIC_NODES, name);
        Box::pin(async move { result })
    }

    fn lookup(&self, name: &str) -> Option<Arc<dyn FileOps>> {
        // A static name wins also where it is a directory, or not there.
        if entries::find(name).is_some() {
            return Self::kernel_file(name);
        }
        Self::kernel_file(name).or_else(|| dynamic_lookup_file(&DYNAMIC_NODES, name))
    }

    fn lookup_dir(&self, name: &str) -> Option<Arc<dyn DirOps>> {
        if entries::find(name).is_some() {
            return Self::kernel_dir(name);
        }
        Self::kernel_dir(name).or_else(|| dynamic_lookup_dir(&DYNAMIC_NODES, name))
    }

    fn lookup_async<'a>(&'a self, name: &'a str) -> FsFuture<'a, Arc<dyn FileOps>> {
        Box::pin(async move { self.lookup(name).ok_or(FsError::NotFound) })
    }

    fn lookup_dir_async<'a>(&'a self, name: &'a str) -> FsFuture<'a, Arc<dyn DirOps>> {
        Box::pin(async move { self.lookup_dir(name).ok_or(FsError::NotFound) })
    }

    /// `mknod(/dev/<name>, S_IFCHR|S_IFBLK, dev_t)` — udev's coldplug node
    /// creation. Registers a dynamic node that `stat`s as the right special
    /// device with `st_rdev == rdev`; the node is then visible via `lookup`
    /// and `enumerate`. A static name of the same basename wins on lookup, so
    /// a re-mknod of e.g. "null" is inert. Linux ref: `devtmpfs`'s mknod path.
    fn mknod<'a>(
        &'a self,
        name: &'a str,
        file_type: FileType,
        rdev: u64,
    ) -> FsFuture<'a, Arc<dyn FileOps>> {
        Box::pin(async move {
            // Char/block only — a FIFO/socket/regular mknod under /dev is not a
            // device node; reject so the caller falls back to a plain file.
            if !matches!(file_type, FileType::Special | FileType::Block) {
                return Err(FsError::Unsupported);
            }
            if !valid_leaf_name(name) || static_entry_type(name).is_some() {
                return Err(FsError::Busy);
            }
            // Linux devtmpfs's conservative root-owned mode, which the caller's
            // mode and owners follow (`DirOps::mknod_with_attrs`).
            mknod_register(&DYNAMIC_NODES, name, MknodMetadata::device(file_type, rdev))
        })
    }

    fn iter<'a>(&'a self) -> Box<dyn Iterator<Item = DirEntry> + 'a> {
        Box::new(
            self.enumerate(0, usize::MAX)
                .into_iter()
                .map(|(name, file_type)| DirEntry {
                    name: alloc::borrow::Cow::Owned(name),
                    file_type,
                }),
        )
    }

    fn enumerate(&self, cursor: usize, max: usize) -> Vec<(String, FileType)> {
        // Loop devices exist (and enumerate) before they are bound,
        // when the block registry does not know them yet; bound
        // ones dedupe against `block_extras` by name below.
        let loop_extras = crate::devfs_loop::enumerate_loop_devices();
        let block_extras = crate::devfs_block::enumerate_block_devices()
            .into_iter()
            .filter(|(name, _)| static_entry_type(name).is_none());
        let provider_extras = providers::enumerate();
        let vcs_extras: Vec<(String, FileType)> = crate::devfs_vt::vcs_names()
            .into_iter()
            .map(|name| (name, FileType::Special))
            .collect();
        // Runtime-created files, symlinks, and directories that don't collide
        // with a static name.
        let dynamic_extras: Vec<(String, FileType)> = dynamic_enumerate(&DYNAMIC_NODES)
            .into_iter()
            .filter(|(name, _)| static_entry_type(name).is_none())
            .collect();

        let tty_extras =
            (2..=crate::vt::MAX_VT).map(|v| (alloc::format!("tty{v}"), FileType::Special));
        let mut seen = alloc::collections::BTreeSet::new();
        entries::ENTRIES
            .iter()
            .filter(|entry| (entry.visible)())
            .map(|entry| (entry.name.into(), entry.file_type))
            .chain(
                provider_extras
                    .into_iter()
                    .filter(|(name, _)| static_entry_type(name).is_none()),
            )
            .chain(loop_extras)
            .chain(block_extras)
            .chain(vcs_extras)
            .chain(tty_extras)
            .chain(dynamic_extras)
            .filter(|(name, _)| seen.insert(name.clone()))
            .skip(cursor)
            .take(max)
            .collect()
    }

    fn enumerate_async<'a>(
        &'a self,
        cursor: usize,
        max: usize,
    ) -> FsFuture<'a, Vec<(String, FileType)>> {
        let v = self.enumerate(cursor, max);
        Box::pin(async move { Ok(v) })
    }
}

/// Mountable handle. `DevFs::new()` returns one suitable for
/// `registry().mount("/dev", DevFs::new())`.
#[derive(Debug)]
pub struct DevFs {
    name: String,
}

impl DevFs {
    pub fn new() -> Self {
        Self {
            name: "devtmpfs".into(),
        }
    }
}

impl Default for DevFs {
    fn default() -> Self {
        Self::new()
    }
}

impl FsInstance for DevFs {
    fn root(&self) -> Arc<dyn DirOps> {
        Arc::new(DevDir)
    }
    fn name(&self) -> &str {
        &self.name
    }
    fn inode_identity(&self) -> usize {
        crate::shared_inodes::DEVTMPFS
    }
}

/// Boot helper: mount DevFs at `/dev` if no FS is already mounted
/// there. Idempotent — re-running silently no-ops on `Busy`.
/// Use during kernel init to give every user task /dev/null,
/// /dev/zero, /dev/random, /dev/urandom out of the box.
pub fn mount_default() {
    let auth = crate::bootstrap_mount_authority();
    let _ = crate::registry().mount(&auth, "/dev", DevFs::new());
    // A Linux init mounts devpts at /dev/pts before anything opens a pty
    // (systemd: `mode=620,gid=5`); a ptmx open fails ENODEV without one.
    let _ = crate::registry().mount(
        &auth,
        "/dev/pts",
        crate::devfs_pty::DevPtsFs::with_instance(crate::devfs_pty::boot_devpts()),
    );
}

// ── DevSymlink + /dev/fd smokes ───────────────────────────────────────

use narf_kernel_test::{kernel_test_in, TestResult};

/// Poll one future exactly once using a no-op waker (same helper
/// pattern as `procfs::poll_once`, duplicated here to avoid an
/// inter-module `pub(crate)` dependency).
fn poll_once_devfs<F: core::future::Future>(fut: F) -> Option<F::Output> {
    use core::task::{Context, Poll, RawWaker, RawWakerVTable, Waker};
    static VTABLE: RawWakerVTable =
        RawWakerVTable::new(|data| RawWaker::new(data, &VTABLE), |_| {}, |_| {}, |_| {});
    let raw = RawWaker::new(core::ptr::null(), &VTABLE);
    // SAFETY: VTABLE is a valid no-op vtable; the waker never outlives this stack frame.
    let waker = unsafe { Waker::from_raw(raw) };
    let mut cx = Context::from_waker(&waker);
    let mut pinned = core::pin::pin!(fut);
    match pinned.as_mut().poll(&mut cx) {
        Poll::Ready(v) => Some(v),
        Poll::Pending => None,
    }
}

/// Smoke: /dev/fd lookup returns a Symlink-typed node.
fn smoke_dev_fd_is_symlink() -> TestResult {
    let dir = DevDir;
    match dir.lookup("fd") {
        Some(f) if f.stat().mode.file_type == FileType::Symlink => TestResult::Pass,
        Some(_) => TestResult::Fail("/dev/fd not reported as a symlink"),
        None => TestResult::Fail("/dev/fd lookup returned None"),
    }
}
kernel_test_in!("filesystem/devfs", smoke_dev_fd_is_symlink);

/// Split one `/dev/kmsg` record `"prio,seq,ts,flags;msg\n"` into its fields.
fn kmsg_fields(rec: &[u8]) -> Option<(u64, u64, u64, u8, &[u8])> {
    let semi = rec.iter().position(|&b| b == b';')?;
    let body = rec[semi + 1..].strip_suffix(b"\n")?;
    let hdr = core::str::from_utf8(&rec[..semi]).ok()?;
    let mut it = hdr.split(',');
    let prio = it.next()?.parse().ok()?;
    let seq = it.next()?.parse().ok()?;
    let ts = it.next()?.parse().ok()?;
    let flags = it.next()?.bytes().next()?;
    Some((prio, seq, ts, flags, body))
}

/// A `/dev/kmsg` open positioned after the newest record, so a test sees only
/// what it records itself.
fn kmsg_at_end() -> DevKmsg {
    let k = DevKmsg::new();
    let _ = k.llseek(0, 2);
    k
}

/// `devkmsg_write`: `<N>` sets level `N & 7` and facility `N >> 3` (forced to
/// LOG_USER when 0 or absent); malformed prefixes are message text.
fn smoke_dev_kmsg_write_prefix_sets_level() -> TestResult {
    let cases: [(&[u8], u8, u8, &[u8]); 8] = [
        (b"<6>hello\n", 1, 6, b"hello\n"),
        (b"<30>udevd[80]: up", 3, 6, b"udevd[80]: up"),
        (b"<0>kern?", 1, 0, b"kern?"), // LOG_KERN is never injectable
        (b"plain", 1, 4, b"plain"),    // default_message_loglevel
        (b"<>x", 1, 0, b"x"),          // strtoul of no digits is 0
        (b"<6x>y", 1, 4, b"<6x>y"),    // no '>' after the digits
        (b"<14", 1, 4, b"<14"),
        (b"a\0b", 1, 4, b"a"), // "%s" stops at NUL
    ];
    for (input, fac, lvl, msg) in cases {
        if kmsg_parse_prefix(input) != (fac, lvl, msg) {
            return TestResult::Fail("kmsg <N> prefix parse differs from devkmsg_write");
        }
    }
    // End to end: the injected record reads back with prio = fac<<3 | lvl.
    let k = kmsg_at_end();
    if poll_once_devfs(k.write(0, b"<3>narf-kmsg-inject-probe\n")) != Some(Ok(26)) {
        return TestResult::Fail("kmsg write must report the full length");
    }
    let mut buf = [0u8; 256];
    let n = match poll_once_devfs(k.read(0, &mut buf)) {
        Some(Ok(n)) => n,
        _ => return TestResult::Fail("injected record not readable"),
    };
    match kmsg_fields(&buf[..n]) {
        Some((11, _, _, b'-', b"narf-kmsg-inject-probe")) => {}
        _ => return TestResult::Fail("injected record has wrong prio or text"),
    }
    // Negative: a write over PRINTKRB_RECORD_MAX is EINVAL and stores nothing.
    let big = [b'z'; narf_console::klog::PRINTKRB_RECORD_MAX + 1];
    if poll_once_devfs(k.write(0, &big)) != Some(Err(FsError::InvalidData)) {
        return TestResult::Fail("oversized kmsg write must be EINVAL");
    }
    if poll_once_devfs(k.read(0, &mut buf)) != Some(Err(FsError::WouldBlock)) {
        return TestResult::Fail("rejected kmsg write must not store a record");
    }
    TestResult::Pass
}
kernel_test_in!("filesystem/devfs", smoke_dev_kmsg_write_prefix_sets_level);

/// Regression: `/dev/kmsg` readiness must CLEAR once the reader is caught up,
/// including for epoll's stale `poll_readiness_at(snapshot_offset)`. Keying
/// readiness off that offset (the `EPOLL_CTL_ADD` snapshot, ~0) once made
/// journald's epoll_wait report /dev/kmsg readable forever while read got
/// WouldBlock — a 100% CPU spin that starved the box. Readiness follows the
/// open's record cursor (`devkmsg_poll`).
fn smoke_dev_kmsg_poll_clears_when_drained() -> TestResult {
    let k = kmsg_at_end();
    if k.poll_readiness() & crate::POLL_IN != 0 {
        return TestResult::Fail("kmsg at SEEK_END must not report POLLIN");
    }
    narf_console::klog::record("kmsg-drain-probe\n");
    if k.poll_readiness() & crate::POLL_IN == 0 {
        return TestResult::Fail("kmsg with an unread record must report POLLIN");
    }
    let mut buf = [0u8; 1024];
    for _ in 0..64 {
        match poll_once_devfs(k.read(0, &mut buf)) {
            Some(Ok(n)) if n > 0 => {}
            _ => break,
        }
    }
    if k.poll_readiness() & crate::POLL_IN != 0 {
        return TestResult::Fail("caught-up /dev/kmsg still POLLIN (poll_readiness)");
    }
    if k.poll_readiness_at(0) & crate::POLL_IN != 0 {
        return TestResult::Fail(
            "caught-up /dev/kmsg still POLLIN via stale offset (journald spin)",
        );
    }
    narf_console::klog::record("kmsg-drain-probe-2\n");
    if k.poll_readiness_at(0) & crate::POLL_IN == 0 {
        return TestResult::Fail("new klog record did not re-arm POLLIN");
    }
    TestResult::Pass
}
kernel_test_in!("filesystem/devfs", smoke_dev_kmsg_poll_clears_when_drained);

/// One record per read, in Linux's `prio,seq,ts,flags;msg\n` format; a buffer
/// too small for the record is EINVAL and skips it; fragments of one line
/// are one record.
fn smoke_dev_kmsg_one_record_per_read() -> TestResult {
    let k = kmsg_at_end();
    let first = narf_console::klog::next_seq();
    narf_console::klog::record("kmsg-rec-");
    narf_console::klog::record("a\nkmsg-rec-b\nkmsg-rec-c\n");
    let mut buf = [0u8; 512];
    let n = match poll_once_devfs(k.read(0, &mut buf)) {
        Some(Ok(n)) => n,
        _ => return TestResult::Fail("record not readable"),
    };
    // Kernel record at default_message_loglevel: prio 4, flags '-'.
    match kmsg_fields(&buf[..n]) {
        Some((4, seq, _, b'-', b"kmsg-rec-a")) if seq == first => {}
        _ => return TestResult::Fail("first read must be exactly the first record"),
    }
    if buf[..n].iter().filter(|&&b| b == b'\n').count() != 1 {
        return TestResult::Fail("a read returned more than one record");
    }
    let mut tiny = [0u8; 4];
    if poll_once_devfs(k.read(0, &mut tiny)) != Some(Err(FsError::InvalidData)) {
        return TestResult::Fail("too-small buffer must be EINVAL");
    }
    // The too-small record was consumed; the next read is the third one.
    let n = match poll_once_devfs(k.read(0, &mut buf)) {
        Some(Ok(n)) => n,
        _ => return TestResult::Fail("record after EINVAL not readable"),
    };
    match kmsg_fields(&buf[..n]) {
        Some((4, seq, _, _, b"kmsg-rec-c")) if seq == first + 2 => {}
        _ => return TestResult::Fail("EINVAL must skip exactly the record that did not fit"),
    }
    TestResult::Pass
}
kernel_test_in!("filesystem/devfs", smoke_dev_kmsg_one_record_per_read);

/// Overrun: a reader whose record was overwritten sees POLLERR, gets EPIPE
/// once, and resumes at the oldest surviving record.
fn smoke_dev_kmsg_overrun_epipe_resync() -> TestResult {
    let k = kmsg_at_end();
    // More records than the descriptor ring holds (log_buf_len >> 5).
    let flood = (narf_console::klog::log_buf_len() >> 5) + 8;
    for _ in 0..flood {
        narf_console::klog::emit(narf_console::klog::LOG_USER, 7, b"kmsg-flood");
    }
    let want = crate::POLL_IN | crate::POLL_ERR | crate::POLL_PRI;
    if k.poll_readiness() & want != want {
        return TestResult::Fail("overrun reader must poll POLLIN|POLLERR|POLLPRI");
    }
    let mut buf = [0u8; 256];
    if poll_once_devfs(k.read(0, &mut buf)) != Some(Err(FsError::BrokenPipe)) {
        return TestResult::Fail("overrun read must be EPIPE");
    }
    let oldest = narf_console::klog::first_seq();
    match poll_once_devfs(k.read(0, &mut buf)) {
        Some(Ok(n)) => match kmsg_fields(&buf[..n]) {
            Some((_, seq, _, _, _)) if seq >= oldest => {}
            _ => return TestResult::Fail("read after EPIPE is not a surviving record"),
        },
        _ => return TestResult::Fail("read after EPIPE must succeed"),
    }
    if k.poll_readiness() & crate::POLL_ERR != 0 {
        return TestResult::Fail("POLLERR must clear once resynced");
    }
    TestResult::Pass
}
kernel_test_in!("filesystem/devfs", smoke_dev_kmsg_overrun_epipe_resync);

/// `devkmsg_llseek`: SEEK_SET = oldest, SEEK_END = after newest, SEEK_DATA =
/// after the last SYSLOG_ACTION_CLEAR; non-zero offset ESPIPE, other whence
/// EINVAL.
fn smoke_dev_kmsg_llseek() -> TestResult {
    let k = DevKmsg::new();
    let probe = narf_console::klog::next_seq();
    narf_console::klog::record("kmsg-seek-probe\n");
    if k.llseek(0, 2) != Some(Ok(0)) {
        return TestResult::Fail("SEEK_END must succeed with 0");
    }
    let mut buf = [0u8; 512];
    if poll_once_devfs(k.read(0, &mut buf)) != Some(Err(FsError::WouldBlock)) {
        return TestResult::Fail("read after SEEK_END must be EAGAIN");
    }
    if k.llseek(0, 0) != Some(Ok(0)) {
        return TestResult::Fail("SEEK_SET must succeed with 0");
    }
    let oldest = narf_console::klog::first_seq();
    match poll_once_devfs(k.read(0, &mut buf)) {
        Some(Ok(n)) => match kmsg_fields(&buf[..n]) {
            Some((_, seq, _, _, _)) if seq >= oldest && seq <= probe => {}
            _ => return TestResult::Fail("SEEK_SET did not rewind to the oldest record"),
        },
        _ => return TestResult::Fail("read after SEEK_SET must return a record"),
    }
    narf_console::klog::syslog_clear();
    narf_console::klog::record("kmsg-after-clear-probe\n");
    if k.llseek(0, 3) != Some(Ok(0)) {
        return TestResult::Fail("SEEK_DATA must succeed with 0");
    }
    match poll_once_devfs(k.read(0, &mut buf)) {
        Some(Ok(n)) => match kmsg_fields(&buf[..n]) {
            Some((_, _, _, _, b"kmsg-after-clear-probe")) => {}
            _ => return TestResult::Fail("SEEK_DATA must land on the first post-CLEAR record"),
        },
        _ => return TestResult::Fail("read after SEEK_DATA must return a record"),
    }
    narf_console::klog::__reset_syslog_cursors();
    if k.llseek(1, 0) != Some(Err(narf_lib::errno::ESPIPE)) {
        return TestResult::Fail("non-zero offset must be ESPIPE");
    }
    if k.llseek(0, 1) != Some(Err(narf_lib::errno::EINVAL)) {
        return TestResult::Fail("SEEK_CUR must be EINVAL");
    }
    if k.llseek(0, 4) != Some(Err(narf_lib::errno::EINVAL)) {
        return TestResult::Fail("SEEK_HOLE must be EINVAL");
    }
    TestResult::Pass
}
kernel_test_in!("filesystem/devfs", smoke_dev_kmsg_llseek);

/// `devkmsg_poll` answers a readable record with `EPOLLIN | EPOLLRDNORM`,
/// and an overrun with `EPOLLIN | EPOLLRDNORM | EPOLLERR | EPOLLPRI`. A
/// `poll(2)` or epoll interest of `POLLRDNORM` alone otherwise never sees
/// /dev/kmsg readable.
fn smoke_dev_kmsg_poll_reports_rdnorm() -> TestResult {
    /// `POLLRDNORM` (`include/uapi/asm-generic/poll.h`).
    const RDNORM: u32 = 0x0040;
    let readable = crate::POLL_IN | RDNORM;
    let k = kmsg_at_end();
    narf_console::klog::record("kmsg-rdnorm-probe\n");
    if k.poll_readiness() & readable != readable {
        return TestResult::Fail("a readable /dev/kmsg must poll EPOLLIN|EPOLLRDNORM");
    }
    if k.poll_readiness_at(0) & readable != readable {
        return TestResult::Fail("epoll's /dev/kmsg readiness must carry EPOLLRDNORM");
    }
    let flood = (narf_console::klog::log_buf_len() >> 5) + 8;
    for _ in 0..flood {
        narf_console::klog::emit(narf_console::klog::LOG_USER, 7, b"kmsg-rdnorm-flood");
    }
    let overrun = readable | crate::POLL_ERR | crate::POLL_PRI;
    if k.poll_readiness() & overrun != overrun {
        return TestResult::Fail("an overrun /dev/kmsg must poll EPOLLIN|EPOLLRDNORM|ERR|PRI");
    }
    TestResult::Pass
}
kernel_test_in!(
    "filesystem/devfs-kmsg-poll",
    smoke_dev_kmsg_poll_reports_rdnorm
);

/// devtmpfs is writable for runtime aliases such as journald's `/dev/log`.
fn smoke_dev_runtime_symlink_create_lookup_unlink() -> TestResult {
    let dir = DevDir;
    let name = "log-test";
    let target = "/run/systemd/journal/dev-log";
    let created = poll_once_devfs(dir.symlink(name, target));
    match created {
        Some(Ok(file)) if file.stat().mode.file_type == FileType::Symlink => {}
        _ => return TestResult::Fail("devfs runtime symlink create failed"),
    }
    match dir.lookup(name) {
        Some(file) if file.stat().size == target.len() as u64 => {}
        _ => return TestResult::Fail("devfs runtime symlink lookup failed"),
    }
    if !matches!(poll_once_devfs(dir.unlink(name)), Some(Ok(()))) {
        return TestResult::Fail("devfs runtime symlink unlink failed");
    }
    if dir.lookup(name).is_some() {
        return TestResult::Fail("devfs runtime symlink survived unlink");
    }
    TestResult::Pass
}
kernel_test_in!(
    "filesystem/devfs",
    smoke_dev_runtime_symlink_create_lookup_unlink
);

/// sysklogd binds its datagram socket and chmods the resulting /dev/log.
fn smoke_dev_pathname_socket() -> TestResult {
    let dir = DevDir;
    let name = "syslog-test.sock";
    let socket = match poll_once_devfs(dir.create_socket_with_attrs(name, 0o700, 8, 9)) {
        Some(Ok(file)) => file,
        _ => return TestResult::Fail("could not create devtmpfs socket"),
    };
    let inode = socket.ino();
    if inode == 0 || socket.owners() != (8, 9) || socket.stat().mode.perms != 0o700 {
        return TestResult::Fail("devtmpfs socket lost its creation attributes");
    }
    if !matches!(poll_once_devfs(socket.set_perms(0o666)), Some(Ok(()))) {
        return TestResult::Fail("chmod of devtmpfs socket failed");
    }
    let Some(node) = dir.lookup(name) else {
        return TestResult::Fail("bound devtmpfs socket has no pathname");
    };
    if node.ino() != inode
        || node.stat().mode.file_type != FileType::Socket
        || node.stat().mode.perms != 0o666
        || node.rdev() != 0
    {
        return TestResult::Fail("devtmpfs socket stat is inconsistent across lookup");
    }
    if !matches!(
        poll_once_devfs(dir.create_socket(name, 0o600)),
        Some(Err(FsError::Busy))
    ) || !matches!(
        poll_once_devfs(dir.create_socket("null", 0o600)),
        Some(Err(FsError::Busy))
    ) {
        return TestResult::Fail("socket creation replaced an existing devtmpfs entry");
    }
    if !matches!(poll_once_devfs(dir.unlink(name)), Some(Ok(()))) || dir.lookup(name).is_some() {
        return TestResult::Fail("could not remove devtmpfs socket");
    }
    TestResult::Pass
}
kernel_test_in!("filesystem/devfs", smoke_dev_pathname_socket);

/// Smoke: /dev/{shm,mqueue,hugepages} exist as (empty) mountpoint-stub
/// directories that an init O_PATH-opens to mount tmpfs / mqueue /
/// hugetlbfs over.
fn smoke_dev_mountpoint_stub_dirs() -> TestResult {
    let dir = DevDir;
    for name in ["shm", "mqueue", "hugepages"] {
        match dir.lookup_dir(name) {
            Some(d) => {
                if !d.enumerate(0, 8).is_empty() {
                    return TestResult::Fail("mountpoint stub dir should be empty");
                }
            }
            None => return TestResult::Fail("/dev mountpoint stub dir missing"),
        }
    }
    // And they must appear in the /dev enumeration so `ls /dev` shows them.
    let listed = DevDir.enumerate(0, 256);
    for name in ["shm", "mqueue", "hugepages"] {
        if !listed.iter().any(|(n, t)| n == name && *t == FileType::Dir) {
            return TestResult::Fail("mountpoint stub dir not enumerated");
        }
    }
    TestResult::Pass
}
kernel_test_in!("filesystem/devfs", smoke_dev_mountpoint_stub_dirs);

/// Smoke: `mknod` of a char node on devfs succeeds and the node then stats
/// as a char device (`FileType::Special`) with the requested `st_rdev`, and is
/// enumerated. This is the udev-coldplug `/dev/<name>` creation path. It is a
/// metadata node until a provider binds its dev_t, so an ordinary open returns
/// ENXIO instead of providing fabricated I/O.
fn smoke_dev_mknod_char_node() -> TestResult {
    __reset_mknod_for_test();
    let dir = DevDir;
    // dev_t for a char device, e.g. major 10 / minor 200 → (10<<8)|200.
    let rdev: u64 = (10u64 << 8) | 200;
    let node = match poll_once_devfs(dir.mknod("coldplug-char0", FileType::Special, rdev)) {
        Some(Ok(n)) => n,
        Some(Err(_)) => return TestResult::Fail("mknod char node returned an error"),
        None => return TestResult::Fail("mknod char node future did not resolve"),
    };
    // The returned node stats as a char device with the right rdev.
    if node.stat().mode.file_type != FileType::Special {
        return TestResult::Fail("mknod char node does not stat as Special (S_IFCHR)");
    }
    if node.rdev() != rdev {
        return TestResult::Fail("mknod char node st_rdev != requested dev_t");
    }
    if !matches!(
        node.open_instance_checked(false),
        Err(FsError::NoDeviceAddress)
    ) {
        return TestResult::Fail("unclaimed mknod node did not reject ordinary open with ENXIO");
    }
    // It is now discoverable via lookup and enumerate.
    match dir.lookup("coldplug-char0") {
        Some(n) if n.stat().mode.file_type == FileType::Special => {}
        Some(_) => return TestResult::Fail("looked-up mknod node not a char device"),
        None => return TestResult::Fail("mknod node not found via lookup"),
    }
    let listed = dir.enumerate(0, 512);
    if !listed
        .iter()
        .any(|(n, t)| n == "coldplug-char0" && *t == FileType::Special)
    {
        return TestResult::Fail("mknod node not enumerated");
    }
    __reset_mknod_for_test();
    TestResult::Pass
}
kernel_test_in!("filesystem/devfs", smoke_dev_mknod_char_node);

/// logind's session VT restore fchmods the VT fd back to root:tty 0620
/// (`session_restore_vt` -> `vt_restore`). DevConsole must ACCEPT the chmod
/// (advisory — one logical console, compositor-driven) rather than fall to the
/// FileOps default `set_perms` (-EOPNOTSUPP), which made logind log
/// "Failed to restore VT, ignoring: Operation not supported" on the seat0
/// greeter teardown. Owner changes (the earlier VT-chown fix) still round-trip.
fn smoke_dev_console_vt_fchmod_accepted() -> TestResult {
    let vt = DevConsole::node(ConsoleNodeKind::Virtual(1));
    if !matches!(poll_once_devfs(vt.set_perms(0o620)), Some(Ok(()))) {
        return TestResult::Fail("fchmod(/dev/tty1) must be accepted, not -EOPNOTSUPP");
    }
    if !matches!(poll_once_devfs(vt.set_owners(0, 5)), Some(Ok(()))) {
        return TestResult::Fail("chown(/dev/tty1) must still succeed");
    }
    TestResult::Pass
}
kernel_test_in!("filesystem/devfs", smoke_dev_console_vt_fchmod_accepted);

/// `^D` on an empty canonical line ends a read of a console tty node with
/// EOF (0), then the next read blocks again (`n_tty_read` returning 0 on
/// the EOF mark). The node used to consume the EOF latch and then report
/// "would block", so `cat` on the console never ended on `^D`.
fn smoke_dev_ttys0_ctrl_d_reads_eof() -> TestResult {
    let dir = DevDir;
    let Some(node) = dir.lookup("ttyS0") else {
        return TestResult::Fail("/dev/ttyS0 missing");
    };
    narf_input::init_global_ring(256);
    narf_input::__reset_global_ring_for_test();
    crate::console_tty::__test_reset_cooked();
    let _ = narf_input::push_global(narf_input::InputEvent::AsciiByte(0x04));
    let mut buf = [0u8; 16];
    let first = poll_once_devfs(node.read(0, &mut buf));
    let second = poll_once_devfs(node.read(0, &mut buf));
    crate::console_tty::__test_reset_cooked();
    if !matches!(first, Some(Ok(0))) {
        return TestResult::Fail("^D on an empty line did not read as EOF");
    }
    if !matches!(second, Some(Err(FsError::WouldBlock))) {
        return TestResult::Fail("the read after EOF did not block");
    }
    TestResult::Pass
}
kernel_test_in!("filesystem/devfs", smoke_dev_ttys0_ctrl_d_reads_eof);

/// `/dev/ttyS0` is the UART's own tty (`systemd.debug_shell=/dev/ttyS0`,
/// `agetty ttyS0`): a tty identity distinct from the VTs', and the VT/KD
/// ioctls answer -ENOTTY as on a Linux UART.
fn smoke_dev_ttys0_is_the_uart_tty() -> TestResult {
    let dir = DevDir;
    let Some(node) = dir.lookup("ttyS0") else {
        return TestResult::Fail("/dev/ttyS0 missing");
    };
    if node.tty_id() != Some(crate::TTY_ID_SERIAL0) {
        return TestResult::Fail("/dev/ttyS0 must be the UART's tty");
    }
    if dir.lookup("tty1").and_then(|n| n.tty_id()) != Some(crate::TTY_ID_CONSOLE) {
        return TestResult::Fail("/dev/tty1 must be VT 1's tty");
    }
    let mut termios = [0u8; 60];
    if node.ioctl(crate::devfs_pty::TCGETS, termios.as_mut_ptr() as usize) != Ok(0) {
        return TestResult::Fail("TCGETS on /dev/ttyS0 must succeed");
    }
    let mut mode = 0i32;
    if node.ioctl(crate::devfs_pty::KDGETMODE, &mut mode as *mut i32 as usize)
        != Err(crate::FsError::Unsupported)
    {
        return TestResult::Fail("KDGETMODE on /dev/ttyS0 must be -ENOTTY");
    }
    if !dir
        .enumerate(0, usize::MAX)
        .iter()
        .any(|(name, _)| name.as_str() == "ttyS0")
    {
        return TestResult::Fail("/dev/ttyS0 missing from the /dev listing");
    }
    TestResult::Pass
}
kernel_test_in!("filesystem/devfs", smoke_dev_ttys0_is_the_uart_tty);

/// `__tty_hangup` of a VT: the files that are open on it are hung up, but not
/// `/dev/console`; the termios is the default one and nothing typed is left. A
/// file that is opened afterwards works, and another VT's never notice.
fn smoke_console_hangup_ends_the_open_files() -> TestResult {
    use crate::console_tty::{
        __test_reset_cooked, __test_reset_raw, __test_swap_config, parse_console_config, vt_port,
    };
    use crate::devfs_pty::{HUNG_UP_MASK, TCGETS, TIOCSPGRP};
    use narf_input::{InputEvent, KeyCode, KeyEvent, Modifiers};
    narf_input::init_global_ring(64);
    narf_input::__reset_global_ring_for_test();
    crate::vt::__reset_for_test();
    __test_reset_raw();
    let saved = __test_swap_config(Some(parse_console_config("console=tty2")));
    let open = |name: &str| DevDir.lookup(name).and_then(|node| node.open_instance());
    let files = ["tty2", "console", "tty3"].map(open);
    let _ = crate::vt::activate(2);
    let _ = narf_input::push_global(InputEvent::Key(KeyEvent {
        code: KeyCode::A,
        pressed: true,
        modifiers: Modifiers::EMPTY,
    }));
    let raw = vt_port(2).termios();
    vt_port(2).hang_up();
    let new = open("tty2");
    let _ = __test_swap_config(saved);
    let result = (|| {
        let [Some(old), Some(console), Some(other)] = files else {
            return Err("/dev/tty2, /dev/console or /dev/tty3 did not open");
        };
        let new = new.ok_or("/dev/tty2 did not open after the hangup")?;
        let mut byte = [0u8; 1];
        let mut termios = [0u8; 64];
        let tcgets =
            |file: &dyn FileOps, buf: &mut [u8; 64]| file.ioctl(TCGETS, buf.as_mut_ptr() as usize);
        let eio = FsError::Io(narf_block::BlockError::IOError);
        if narf_scheduler::block_on_spin(old.read(0, &mut byte)) != Ok(0)
            || narf_scheduler::block_on_spin(old.write(0, b"x")) != Err(eio)
            || tcgets(&*old, &mut termios) != Err(eio)
            || old.ioctl(TIOCSPGRP, 0) != Err(FsError::Unsupported)
            || old.poll_readiness() != HUNG_UP_MASK
            || old.tty_id().is_some()
            || old.block_on_input()
        {
            return Err("a file of the VT was still in use after the hangup");
        }
        for file in [&new, &console, &other] {
            if tcgets(&**file, &mut termios) != Ok(0) || file.tty_id().is_none() {
                return Err("the hangup reached a file that it is not for");
            }
        }
        if new.poll_readiness() != crate::POLL_OUT || vt_port(2).termios() == raw {
            return Err("the hangup left input or the termios behind");
        }
        Ok(())
    })();
    crate::vt::__reset_for_test();
    __test_reset_cooked();
    match result {
        Ok(()) => TestResult::Pass,
        Err(msg) => TestResult::Fail(msg),
    }
}
kernel_test_in!("filesystem/devfs", smoke_console_hangup_ends_the_open_files);

/// `/dev/tty0`, and `/dev/console` under `console=tty0`, open the VT in the
/// foreground, and the open file stays on that VT when another comes to the
/// foreground (`tty_lookup_driver`). `/dev/tty<n>` is VT n's throughout.
fn smoke_dev_tty0_opens_the_foreground_vt() -> TestResult {
    use crate::console_tty::{__test_swap_config, parse_console_config};
    use crate::devfs_pty::{KDGETMODE, KDSETMODE};
    let dir = DevDir;
    let (Some(tty0), Some(console)) = (dir.lookup("tty0"), dir.lookup("console")) else {
        return TestResult::Fail("/dev/tty0 or /dev/console missing");
    };
    let Some(tty3) = dir.lookup("tty3") else {
        return TestResult::Fail("/dev/tty3 missing");
    };
    crate::vt::__reset_for_test();
    let saved = __test_swap_config(Some(parse_console_config("console=ttyS0 console=tty0")));
    let on_one = [tty0.open_instance(), console.open_instance()];
    let switched = crate::vt::activate(3).is_ok();
    let on_three = [tty0.open_instance(), console.open_instance()];
    let ids = |files: &[Option<Arc<dyn FileOps>>; 2]| {
        [0, 1].map(|i| files[i].as_ref().and_then(|file| file.tty_id()))
    };
    let (old, new) = (ids(&on_one), ids(&on_three));
    let boot = crate::console_tty::boot_console().tty_id();
    // A per-terminal ioctl acts on the VT of the open file, in the background too.
    let mut modes = [-1i32; 2];
    let ioctls = on_one[0].as_ref().map(|file| {
        (
            file.ioctl(KDSETMODE, 1),
            file.ioctl(KDGETMODE, &mut modes[0] as *mut i32 as usize),
            tty3.ioctl(KDGETMODE, &mut modes[1] as *mut i32 as usize),
            file.ioctl(KDSETMODE, 9),
        )
    });
    let rdevs = on_one.map(|file| file.map(|file| file.rdev()));
    let _ = __test_swap_config(saved);
    crate::vt::__reset_for_test();

    let (one, three) = (Some(crate::tty_id_vt(1)), Some(crate::tty_id_vt(3)));
    if !switched || old != [one; 2] {
        return TestResult::Fail("an open file left the VT it was opened on");
    }
    if new != [three; 2] || tty3.tty_id() != three {
        return TestResult::Fail("tty0 or console did not open the foreground VT");
    }
    if Some(boot) != one {
        return TestResult::Fail("init's own console moved with the foreground VT");
    }
    if rdevs != [Some(linux_makedev(4, 0)), Some(linux_makedev(5, 1))] {
        return TestResult::Fail("the open file lost its node's device number");
    }
    if ioctls != Some((Ok(0), Ok(0), Ok(0), Err(FsError::InvalidData))) || modes != [1, 0] {
        return TestResult::Fail("KDSETMODE did not set the mode of its own VT alone");
    }
    TestResult::Pass
}
kernel_test_in!("filesystem/devfs", smoke_dev_tty0_opens_the_foreground_vt);

/// The console and random nodes refuse a pointer outside the user half with
/// `EFAULT` and leave the memory behind it alone, whichever way the ioctl
/// copies.
#[cfg(feature = "kernel-test")]
fn smoke_dev_ioctls_refuse_non_user_pointers() -> TestResult {
    use crate::devfs_pty::{TCGETS, TCSETS, TIOCGWINSZ, TIOCSWINSZ, VT_GETMODE, VT_GETSTATE};
    use crate::uaccess::kernel_test_buffers::{is_kernel_address, StrictUserCopies};
    const RNDGETENTCNT: u32 = 0x8004_5200;
    let mut memory = alloc::vec![0xA5u8; 1024];
    let arg = memory.as_mut_ptr() as usize;
    if !is_kernel_address(arg) {
        return TestResult::Skip("the heap is not in the kernel half here");
    }
    let dir = DevDir;
    let cases: &[(&str, &[u32])] = &[
        ("random", &[RNDGETENTCNT]),
        ("urandom", &[RNDGETENTCNT]),
        (
            "tty1",
            &[
                TCGETS,
                TCSETS,
                TIOCGWINSZ,
                TIOCSWINSZ,
                VT_GETSTATE,
                VT_GETMODE,
                crate::devfs_vt::KDGKBTYPE,
                crate::devfs_vt::KDGKBENT,
                crate::devfs_vt::KDGKBSENT,
                crate::devfs_vt::KDGKBDIACR,
                crate::devfs_vt_font::KDFONTOP,
            ],
        ),
    ];
    let _strict = StrictUserCopies::new();
    for (name, cmds) in cases {
        let Some(node) = dir.lookup(name) else {
            return TestResult::Fail("a /dev node is missing");
        };
        for cmd in *cmds {
            if node.ioctl(*cmd, arg) != Err(FsError::BadAddress) {
                return TestResult::Fail("a kernel pointer was not refused with EFAULT");
            }
        }
        if node.ioctl(cmds[0], 0) != Err(FsError::BadAddress) {
            return TestResult::Fail("a null pointer was not refused with EFAULT");
        }
    }
    if memory.iter().any(|b| *b != 0xA5) {
        return TestResult::Fail("a refused ioctl wrote to kernel memory");
    }
    TestResult::Pass
}
#[cfg(feature = "kernel-test")]
kernel_test_in!(
    "filesystem/devfs",
    smoke_dev_ioctls_refuse_non_user_pointers
);

/// Linux devtmpfs keeps char/block identity, `st_rdev`, ownership, mode, and
/// inode identity on dynamically-created device nodes. It also applies the
/// usual single-directory rename/unlink rules atomically.
fn smoke_dev_mknod_linux_metadata_and_mutation() -> TestResult {
    __reset_mknod_for_test();
    let dir = DevDir;
    let rdev = linux_makedev(259, 513);
    let node = match poll_once_devfs(dir.mknod("coldplug-block0", FileType::Block, rdev)) {
        Some(Ok(node)) => node,
        _ => return TestResult::Fail("mknod block node failed"),
    };
    if node.stat().mode.file_type != FileType::Block || node.rdev() != rdev || node.ino() == 0 {
        return TestResult::Fail("block node identity is not Linux-shaped");
    }
    if !matches!(poll_once_devfs(node.set_perms(0o640)), Some(Ok(())))
        || !matches!(poll_once_devfs(node.set_owners(12, 34)), Some(Ok(())))
    {
        return TestResult::Fail("block node metadata update failed");
    }
    let inode = node.ino();
    let looked_up = match dir.lookup("coldplug-block0") {
        Some(node) => node,
        None => return TestResult::Fail("block node disappeared after metadata update"),
    };
    if looked_up.stat().mode.perms != 0o640
        || looked_up.owners() != (12, 34)
        || looked_up.ino() != inode
    {
        return TestResult::Fail("block node metadata did not persist across lookup");
    }
    if !matches!(
        poll_once_devfs(dir.mknod("coldplug-block0", FileType::Block, rdev)),
        Some(Err(FsError::Busy))
    ) {
        return TestResult::Fail("duplicate mknod did not report EEXIST/Busy");
    }
    if !matches!(
        poll_once_devfs(dir.rename("coldplug-block0", "coldplug-block1")),
        Some(Ok(()))
    ) || dir.lookup("coldplug-block0").is_some()
    {
        return TestResult::Fail("dynamic device rename failed");
    }
    match dir.lookup("coldplug-block1") {
        Some(node) if node.ino() == inode && node.stat().mode.file_type == FileType::Block => {}
        _ => return TestResult::Fail("renamed block node lost identity"),
    }
    if !matches!(poll_once_devfs(dir.unlink("coldplug-block1")), Some(Ok(())))
        || dir.lookup("coldplug-block1").is_some()
    {
        return TestResult::Fail("dynamic device unlink failed");
    }
    __reset_mknod_for_test();
    TestResult::Pass
}
kernel_test_in!(
    "filesystem/devfs",
    smoke_dev_mknod_linux_metadata_and_mutation
);

/// udev creates hierarchy such as `/dev/{char,block}/MAJOR:MINOR` at runtime.
/// Pin nested mkdir, symlink, readdir, non-empty-rmdir, and cleanup behavior.
fn smoke_dev_dynamic_directory_tree() -> TestResult {
    __reset_mknod_for_test();
    let root = DevDir;
    let char_dir = match poll_once_devfs(root.mkdir("char-test")) {
        Some(Ok(dir)) => dir,
        _ => return TestResult::Fail("devtmpfs mkdir failed"),
    };
    if char_dir.ino() == 0 || char_dir.dir_mode() != 0o755 {
        return TestResult::Fail("dynamic directory metadata mismatch");
    }
    match poll_once_devfs(char_dir.symlink("1:3", "../null")) {
        Some(Ok(link)) if link.stat().mode.file_type == FileType::Symlink => {}
        _ => return TestResult::Fail("nested devtmpfs symlink failed"),
    }
    if !char_dir
        .enumerate(0, 16)
        .iter()
        .any(|(name, ty)| name == "1:3" && *ty == FileType::Symlink)
    {
        return TestResult::Fail("nested devtmpfs entry not enumerated");
    }
    if !matches!(
        poll_once_devfs(root.rmdir("char-test")),
        Some(Err(FsError::Busy))
    ) {
        return TestResult::Fail("non-empty dynamic directory was removed");
    }
    if !matches!(poll_once_devfs(char_dir.unlink("1:3")), Some(Ok(())))
        || !matches!(poll_once_devfs(root.rmdir("char-test")), Some(Ok(())))
        || root.lookup_dir("char-test").is_some()
    {
        return TestResult::Fail("dynamic directory cleanup failed");
    }
    __reset_mknod_for_test();
    TestResult::Pass
}
kernel_test_in!("filesystem/devfs", smoke_dev_dynamic_directory_tree);

/// `shmem_rename2` on devtmpfs: the flags, within a directory and between two.
fn smoke_dev_rename_flags() -> TestResult {
    __reset_mknod_for_test();
    let result = dev_rename_flags();
    __reset_mknod_for_test();
    match result {
        Ok(()) => TestResult::Pass,
        Err(why) => TestResult::Fail(why),
    }
}
kernel_test_in!("filesystem/devfs", smoke_dev_rename_flags);

fn dev_rename_flags() -> Result<(), &'static str> {
    const RENAME_NOREPLACE: u32 = 1;
    const RENAME_EXCHANGE: u32 = 2;
    let root = DevDir;
    let done = |result: Option<Result<(), FsError>>| result == Some(Ok(()));
    let link_of = |dir: &dyn DirOps, name: &str| {
        let node = dir.lookup(name)?;
        let mut target = [0u8; 16];
        let len = poll_once_devfs(node.read(0, &mut target))?.ok()?;
        Some(String::from_utf8_lossy(&target[..len]).into_owned())
    };
    let holds = |dir: &dyn DirOps, name: &str, want: &str| {
        link_of(dir, name).is_some_and(|target| target == want)
    };
    let (Some(Ok(one)), Some(Ok(two))) = (
        poll_once_devfs(root.mkdir("rename-one")),
        poll_once_devfs(root.mkdir("rename-two")),
    ) else {
        return Err("mkdir failed");
    };
    let Some(Ok(inner)) = poll_once_devfs(one.mkdir("inner")) else {
        return Err("nested mkdir failed");
    };
    for (dir, name) in [(&one, "a"), (&one, "b"), (&two, "c")] {
        if poll_once_devfs(dir.symlink(name, name)).is_none_or(|made| made.is_err()) {
            return Err("symlink failed");
        }
    }
    if poll_once_devfs(one.rename_to("a", &*two, "c", RENAME_NOREPLACE))
        != Some(Err(FsError::AlreadyExists))
        || !holds(&*one, "a", "a")
        || !holds(&*two, "c", "c")
    {
        return Err("RENAME_NOREPLACE replaced a name");
    }
    if !done(poll_once_devfs(one.rename_to(
        "a",
        &*one,
        "b",
        RENAME_EXCHANGE,
    ))) || !holds(&*one, "a", "b")
        || !holds(&*one, "b", "a")
    {
        return Err("an exchange within a directory failed");
    }
    if !done(poll_once_devfs(one.rename_to(
        "a",
        &*two,
        "c",
        RENAME_EXCHANGE,
    ))) || !holds(&*one, "a", "c")
        || !holds(&*two, "c", "b")
    {
        return Err("an exchange between two directories failed");
    }
    if poll_once_devfs(one.rename_to("a", &*two, "absent", RENAME_EXCHANGE))
        != Some(Err(FsError::NotFound))
    {
        return Err("an exchange with a name that is not there was not NotFound");
    }
    // A directory does not go below itself, in either direction.
    if poll_once_devfs(root.rename_to("rename-one", &*inner, "loop", 0))
        != Some(Err(FsError::InvalidPath))
    {
        return Err("a directory moved below itself");
    }
    if !done(poll_once_devfs(two.rename_to("c", &*inner, "c", 0)))
        || poll_once_devfs(inner.rename_to("c", &root, "rename-one", RENAME_EXCHANGE))
            != Some(Err(FsError::InvalidPath))
    {
        return Err("an exchange put a directory below itself");
    }
    // It goes elsewhere, and what is in it goes along.
    if !done(poll_once_devfs(one.rename_to("inner", &*two, "inner", 0)))
        || one.lookup_dir("inner").is_some()
        || !(two.lookup_dir("inner")).is_some_and(|dir| holds(&*dir, "c", "b"))
        || poll_once_devfs(root.rename_to("rename-two", &*inner, "loop", 0))
            != Some(Err(FsError::InvalidPath))
    {
        return Err("a directory did not move between two directories");
    }
    // The whiteout is a character device 0/0 with no mode.
    if !done(poll_once_devfs(one.rename_whiteout(
        "a",
        &*two,
        "a",
        true,
        (7, 8),
    ))) || !holds(&*two, "a", "c")
    {
        return Err("RENAME_WHITEOUT did not move the name");
    }
    let whiteout = one.lookup("a").is_some_and(|node| {
        let mode = node.stat().mode;
        mode.file_type == FileType::Special
            && mode.perms == 0
            && node.rdev() == 0
            && node.owners() == (7, 8)
    });
    if !whiteout {
        return Err("RENAME_WHITEOUT left no whiteout");
    }
    // A node of the kernel stays, and nothing takes its name.
    if poll_once_devfs(root.rename_to("null", &*one, "null", 0))
        != Some(Err(FsError::OperationNotPermitted))
        || poll_once_devfs(one.rename_to("b", &root, "null", RENAME_EXCHANGE))
            != Some(Err(FsError::OperationNotPermitted))
        || poll_once_devfs(one.rename_to("b", &root, "null", RENAME_NOREPLACE))
            != Some(Err(FsError::AlreadyExists))
    {
        return Err("a node of the kernel lost its name");
    }
    // A removed directory takes no name.
    if !done(poll_once_devfs(inner.unlink("c")))
        || !done(poll_once_devfs(two.rmdir("inner")))
        || poll_once_devfs(one.rename_to("b", &*inner, "b", 0)) != Some(Err(FsError::NotFound))
    {
        return Err("a name moved into a removed directory");
    }
    Ok(())
}

/// Pin the Linux device identities and stable path inodes used by libc,
/// udev, and init-system probes.
fn smoke_dev_static_linux_metadata() -> TestResult {
    let dir = DevDir;
    let expected = [
        ("null", linux_makedev(1, 3), 0o666),
        ("zero", linux_makedev(1, 5), 0o666),
        ("full", linux_makedev(1, 7), 0o666),
        ("random", linux_makedev(1, 8), 0o666),
        ("urandom", linux_makedev(1, 9), 0o666),
        ("kmsg", linux_makedev(1, 11), 0o600),
        ("console", linux_makedev(5, 1), 0o600),
        ("tty", linux_makedev(5, 0), 0o666),
        ("ttyS0", linux_makedev(4, 64), 0o660),
        ("hwrng", linux_makedev(10, 183), 0o600),
        ("uinput", linux_makedev(10, 223), 0o660),
        ("uhid", linux_makedev(10, 239), 0o600),
        ("fuse", linux_makedev(10, 229), 0o666),
    ];
    for (name, rdev, perms) in expected {
        let node = match dir.lookup(name) {
            Some(node) => node,
            None => return TestResult::Fail("required static /dev node missing"),
        };
        let stat = node.stat();
        if stat.mode.file_type != FileType::Special
            || stat.mode.perms != perms
            || node.rdev() != rdev
            || node.ino() == 0
        {
            return TestResult::Fail("static /dev node metadata mismatch");
        }
    }
    if dir.lookup("random").unwrap().rdev() == dir.lookup("urandom").unwrap().rdev() {
        return TestResult::Fail("random and urandom share st_rdev");
    }
    TestResult::Pass
}
kernel_test_in!("filesystem/devfs", smoke_dev_static_linux_metadata);

fn smoke_static_alias_udev_rename_preserves_protection() -> TestResult {
    let dir = DevDir;
    let staged = ".#narf-static-alias-stage";
    let Some(original) = dir.lookup("rtc") else {
        return TestResult::Fail("static RTC alias missing");
    };
    let result = (|| {
        for target in ["rtc0", "/dev/rtc0"] {
            if !matches!(poll_once_devfs(dir.symlink(staged, target)), Some(Ok(_)))
                || !matches!(poll_once_devfs(dir.rename(staged, "rtc")), Some(Ok(())))
                || dir.lookup(staged).is_some()
            {
                return TestResult::Fail("equivalent RTC alias could not be published by udev");
            }
        }
        let Some(current) = dir.lookup("rtc") else {
            return TestResult::Fail("idempotent rename removed the static RTC alias");
        };
        let mut target = [0; 32];
        if current.ino() != original.ino()
            || !matches!(poll_once_devfs(current.read(0, &mut target)), Some(Ok(n))
                if &target[..n] == b"/dev/rtc0")
        {
            return TestResult::Fail("idempotent rename replaced the static RTC inode or target");
        }
        for (target, name) in [
            ("zero", "rtc"),
            ("zero", "null"),
            ("/dev//proc/self/fd", "fd"),
            ("/dev/proc/self/fd", "fd"),
            ("/dev//rtc0", "rtc"),
        ] {
            if !matches!(poll_once_devfs(dir.symlink(staged, target)), Some(Ok(_)))
                || !matches!(
                    poll_once_devfs(dir.rename(staged, name)),
                    Some(Err(FsError::Busy))
                )
                || dir.lookup(staged).is_none()
            {
                return TestResult::Fail("unrelated static target consumed the staged symlink");
            }
            let _ = poll_once_devfs(dir.unlink(staged));
        }
        TestResult::Pass
    })();
    let _ = poll_once_devfs(dir.unlink(staged));
    result
}
kernel_test_in!(
    "filesystem/devfs_alias",
    smoke_static_alias_udev_rename_preserves_protection
);

/// Readdir must agree with lookup and must not advertise optional hardware
/// nodes until their driver has actually registered a backing object.
fn smoke_dev_enumeration_has_no_phantom_nodes() -> TestResult {
    let dir = DevDir;
    let entries = dir.enumerate(0, 512);
    for required in ["kmsg", "pts", "shm", "mqueue", "hugepages"] {
        if !entries.iter().any(|(name, _)| name == required) {
            return TestResult::Fail("required devtmpfs entry absent from readdir");
        }
    }
    for optional in ["fb0", "fp0", "tpm0", "tpmrm0", "snd", "dri"] {
        let advertised = entries.iter().any(|(name, _)| name == optional);
        let present = dir.lookup(optional).is_some() || dir.lookup_dir(optional).is_some();
        if advertised != present {
            return TestResult::Fail("optional devtmpfs entry disagrees with lookup");
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "filesystem/devfs",
    smoke_dev_enumeration_has_no_phantom_nodes
);

fn smoke_devfs_reports_devtmpfs_name() -> TestResult {
    if DevFs::new().name() == "devtmpfs" {
        TestResult::Pass
    } else {
        TestResult::Fail("DevFs does not identify as Linux devtmpfs")
    }
}
kernel_test_in!("filesystem/devfs", smoke_devfs_reports_devtmpfs_name);

/// Stub TPM delegate for the proxy per-open fixture (#940): carries
/// no state; its `open_instance` hands out a pre-made distinct
/// instance so the test can tell forwarding apart from fallback.
struct TpmProxyStub {
    opened: Option<Arc<dyn FileOps>>,
}

impl FileOps for TpmProxyStub {
    fn read<'a>(&'a self, _offset: u64, _buf: &'a mut [u8]) -> FsFuture<'a, usize> {
        Box::pin(async move { Ok(0) })
    }
    fn write<'a>(&'a self, _offset: u64, _buf: &'a [u8]) -> FsFuture<'a, usize> {
        Box::pin(async move { Ok(0) })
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
    fn open_instance(&self) -> Option<Arc<dyn FileOps>> {
        self.opened.clone()
    }
}

/// Smoke (#940): the /dev/tpm0 + /dev/tpmrm0 proxies forward
/// `open_instance` to the installed delegate, so `sys_open`'s
/// per-open clone reaches the bridge's per-fd state instead of
/// sharing the registered prototype. A delegate whose
/// `open_instance` returns None falls back to the delegate itself
/// (the pre-#940 behaviour for stateless delegates).
fn smoke_dev_tpm_proxy_forwards_open_instance() -> TestResult {
    // tpm0 delegate WITH per-open state; tpmrm0 delegate WITHOUT
    // (the fallback case).
    let opened0: Arc<dyn FileOps> = Arc::new(TpmProxyStub { opened: None });
    let proto0: Arc<dyn FileOps> = Arc::new(TpmProxyStub {
        opened: Some(opened0.clone()),
    });
    let proto_rm: Arc<dyn FileOps> = Arc::new(TpmProxyStub { opened: None });
    register_tpm(proto0, proto_rm.clone());

    let dir = DevDir;
    let result = (|| -> Result<(), &'static str> {
        let node = dir.lookup("tpm0").ok_or("tpm0 lookup failed")?;
        let fd = node
            .open_instance_checked(false)
            .map_err(|_| "tpm0 open_instance_checked errored")?
            .ok_or("tpm0 proxy did not forward open_instance")?;
        if !Arc::ptr_eq(&fd, &opened0) {
            return Err("tpm0 fd is not the delegate's per-open instance");
        }
        let rm = dir.lookup("tpmrm0").ok_or("tpmrm0 lookup failed")?;
        // Mirror sys_open: Ok(None) installs the looked-up node.
        let fd_rm = match rm.open_instance_checked(false) {
            Ok(Some(i)) => i,
            Ok(None) => rm.clone(),
            Err(_) => return Err("tpmrm0 open_instance_checked errored"),
        };
        if !Arc::ptr_eq(&fd_rm, &proto_rm) {
            return Err("tpmrm0 fd did not fall back to the delegate");
        }
        Ok(())
    })();
    unregister_tpm();
    match result {
        Ok(()) => TestResult::Pass,
        Err(msg) => TestResult::Fail(msg),
    }
}
kernel_test_in!(
    "filesystem/devfs",
    smoke_dev_tpm_proxy_forwards_open_instance
);

/// Smoke: /dev/stdin resolves to /proc/self/fd/0.
fn smoke_dev_stdin_target() -> TestResult {
    let dir = DevDir;
    let node = match dir.lookup("stdin") {
        Some(n) => n,
        None => return TestResult::Fail("/dev/stdin lookup returned None"),
    };
    if node.stat().mode.file_type != FileType::Symlink {
        return TestResult::Fail("/dev/stdin not a symlink");
    }
    let mut buf = [0u8; 64];
    match poll_once_devfs(node.read(0, &mut buf)) {
        Some(Ok(n)) if n > 0 => {
            let s = core::str::from_utf8(&buf[..n]).unwrap_or("");
            if s == "/proc/self/fd/0" {
                TestResult::Pass
            } else {
                TestResult::Fail("/dev/stdin target is not /proc/self/fd/0")
            }
        }
        _ => TestResult::Fail("/dev/stdin read failed"),
    }
}
kernel_test_in!("filesystem/devfs", smoke_dev_stdin_target);

/// Smoke: /dev/stdout resolves to /proc/self/fd/1.
fn smoke_dev_stdout_target() -> TestResult {
    let dir = DevDir;
    let node = match dir.lookup("stdout") {
        Some(n) => n,
        None => return TestResult::Fail("/dev/stdout lookup returned None"),
    };
    let mut buf = [0u8; 64];
    match poll_once_devfs(node.read(0, &mut buf)) {
        Some(Ok(n)) if n > 0 => {
            let s = core::str::from_utf8(&buf[..n]).unwrap_or("");
            if s == "/proc/self/fd/1" {
                TestResult::Pass
            } else {
                TestResult::Fail("/dev/stdout target is not /proc/self/fd/1")
            }
        }
        _ => TestResult::Fail("/dev/stdout read failed"),
    }
}
kernel_test_in!("filesystem/devfs", smoke_dev_stdout_target);

/// Smoke: /dev/stderr resolves to /proc/self/fd/2.
fn smoke_dev_stderr_target() -> TestResult {
    let dir = DevDir;
    let node = match dir.lookup("stderr") {
        Some(n) => n,
        None => return TestResult::Fail("/dev/stderr lookup returned None"),
    };
    let mut buf = [0u8; 64];
    match poll_once_devfs(node.read(0, &mut buf)) {
        Some(Ok(n)) if n > 0 => {
            let s = core::str::from_utf8(&buf[..n]).unwrap_or("");
            if s == "/proc/self/fd/2" {
                TestResult::Pass
            } else {
                TestResult::Fail("/dev/stderr target is not /proc/self/fd/2")
            }
        }
        _ => TestResult::Fail("/dev/stderr read failed"),
    }
}
kernel_test_in!("filesystem/devfs", smoke_dev_stderr_target);

/// Smoke: /dev/fd stat().size == len("/proc/self/fd") = 13.
fn smoke_dev_fd_stat_size() -> TestResult {
    let dir = DevDir;
    let node = match dir.lookup("fd") {
        Some(n) => n,
        None => return TestResult::Fail("/dev/fd lookup returned None"),
    };
    let expected = "/proc/self/fd".len() as u64;
    let actual = node.stat().size;
    if actual == expected {
        TestResult::Pass
    } else {
        TestResult::Fail("/dev/fd stat().size does not match target length")
    }
}
kernel_test_in!("filesystem/devfs", smoke_dev_fd_stat_size);

/// Smoke: iter() lists fd/stdin/stdout/stderr as Symlink entries.
fn smoke_dev_dir_iter_contains_symlinks() -> TestResult {
    let dir = DevDir;
    let mut found_fd = false;
    let mut found_stdin = false;
    let mut found_stdout = false;
    let mut found_stderr = false;
    for entry in dir.iter() {
        if entry.file_type != FileType::Symlink {
            continue;
        }
        match &*entry.name {
            "fd" => found_fd = true,
            "stdin" => found_stdin = true,
            "stdout" => found_stdout = true,
            "stderr" => found_stderr = true,
            _ => {}
        }
    }
    if found_fd && found_stdin && found_stdout && found_stderr {
        TestResult::Pass
    } else {
        TestResult::Fail("iter() missing one or more of fd/stdin/stdout/stderr symlinks")
    }
}
kernel_test_in!("filesystem/devfs", smoke_dev_dir_iter_contains_symlinks);

/// The ioctls that change the pool are for CAP_SYS_ADMIN, take their arguments
/// from the caller, and answer EINVAL to every other number (`random_ioctl`).
fn smoke_dev_random_ioctls_follow_random_ioctl() -> TestResult {
    const RNDADDTOENTCNT: u32 = 0x4004_5201;
    const RNDADDENTROPY: u32 = 0x4008_5203;
    const RNDZAPENTCNT: u32 = 0x5204;
    const RNDCLEARPOOL: u32 = 0x5206;
    const RNDRESEEDCRNG: u32 = 0x5207;
    let dev = DevRandom;
    let hook = crate::__test_swap_caller_capable_hook(Some(|_| false));
    let refused = [
        RNDADDTOENTCNT,
        RNDADDENTROPY,
        RNDZAPENTCNT,
        RNDCLEARPOOL,
        RNDRESEEDCRNG,
    ]
    .iter()
    .all(|&cmd| dev.ioctl(cmd, 0) == Err(FsError::OperationNotPermitted));
    crate::__test_swap_caller_capable_hook(Some(|cap| cap == 21));
    let bare = [
        dev.ioctl(RNDZAPENTCNT, 0),
        dev.ioctl(RNDCLEARPOOL, 0),
        dev.ioctl(RNDRESEEDCRNG, 0),
        dev.ioctl(RNDADDENTROPY, 0),
        dev.ioctl(RNDADDTOENTCNT, 0),
    ];
    crate::__test_swap_caller_capable_hook(hook);
    if !refused {
        return TestResult::Fail("a pool ioctl did not ask for CAP_SYS_ADMIN");
    }
    let reseeded = if crate::csprng::is_seeded() {
        Ok(0)
    } else {
        Err(FsError::NoData)
    };
    let fault = Err(FsError::BadAddress);
    if bare != [Ok(0), Ok(0), reseeded, fault, fault] {
        return TestResult::Fail("the pool ioctls do not answer as random_ioctl does");
    }
    if dev.ioctl(0x5401, 0) != Err(FsError::InvalidData)
        || dev.ioctl(0x5299, 0) != Err(FsError::InvalidData)
    {
        return TestResult::Fail("an unknown ioctl number is not EINVAL");
    }
    TestResult::Pass
}
kernel_test_in!(
    "filesystem/devfs",
    smoke_dev_random_ioctls_follow_random_ioctl
);

/// A non-empty read at the current end of `/dev/kmsg` is temporary
/// emptiness, not EOF. `sys_read` turns this result into `EAGAIN` for an
/// `O_NONBLOCK` open. stress-ng's OOM detector drains `/dev/kmsg` until that
/// error; returning `Ok(0)` instead makes it retry forever after a worker is
/// terminated by a signal.
fn smoke_dev_kmsg_empty_read_would_block() -> TestResult {
    let dev = kmsg_at_end();
    let mut buf = [0u8; 16];
    match poll_once_devfs(dev.read(u64::MAX, &mut buf)) {
        Some(Err(FsError::WouldBlock)) => {}
        _ => return TestResult::Fail("empty /dev/kmsg read should return WouldBlock"),
    }

    let mut empty = [];
    match poll_once_devfs(dev.read(u64::MAX, &mut empty)) {
        Some(Ok(0)) => TestResult::Pass,
        _ => TestResult::Fail("zero-length /dev/kmsg read should return 0"),
    }
}
kernel_test_in!("filesystem/devfs", smoke_dev_kmsg_empty_read_would_block);

/// udev's device-symlink sequence must work: mkdir a subdirectory under /dev,
/// then create a symlink INSIDE it.
///
/// This is what every `/dev/char/<major>:<minor>`, `/dev/disk/by-id/*` and
/// `/dev/input/by-path/*` entry needs. Measured failure on the Fedora KDE boot
/// (task #12):
///
/// ```text
/// Failed to create symlink '/dev/char/226:0' to '/dev/dri/card0': No such file
///     or directory
/// card0: Failed to create device symlink '/dev/char/226:0': No such file or
///     directory
/// ```
///
/// The two steps exercise DIFFERENT DirOps impls — `DevDir::mkdir` for the
/// directory, then `DynamicDirectory::symlink` for the entry inside it — which
/// is exactly the seam where "the root supports it" stops implying "the child
/// does". Asserting only the mkdir, or only a symlink at the /dev root, would
/// miss the case udev actually performs.
fn smoke_dev_mkdir_then_symlink_inside_like_udev() -> TestResult {
    let dir = DevDir;
    // Unique name so repeated runs in one kernel image don't collide.
    let sub = "narf-test-char";
    let _ = poll_once_devfs(dir.rmdir(sub));

    let made = match poll_once_devfs(dir.mkdir(sub)) {
        Some(Ok(d)) => d,
        Some(Err(_)) => {
            return TestResult::Fail("mkdir under /dev failed — udev cannot make /dev/char")
        }
        None => return TestResult::Fail("mkdir under /dev returned Pending"),
    };

    // The entry udev writes: a symlink named "<major>:<minor>" inside it.
    let link = match poll_once_devfs(made.symlink("226:0", "/dev/dri/card0")) {
        Some(Ok(l)) => l,
        Some(Err(_)) => {
            let _ = poll_once_devfs(dir.rmdir(sub));
            return TestResult::Fail(
                "symlink INSIDE a /dev subdirectory failed — this is the /dev/char/226:0 failure",
            );
        }
        None => {
            let _ = poll_once_devfs(dir.rmdir(sub));
            return TestResult::Fail("symlink inside a /dev subdirectory returned Pending");
        }
    };
    if link.stat().mode.file_type != FileType::Symlink {
        let _ = poll_once_devfs(dir.rmdir(sub));
        return TestResult::Fail("created entry is not a symlink");
    }

    // The subdirectory must be findable again through the DIRECTORY lookup —
    // that is the call a path resolver makes for a non-final segment of
    // /dev/char/226:0. `lookup_async` is the FileOps lookup and legitimately
    // NotFounds a directory, so asserting through it tests nothing about
    // resolvability (see the lookup_dir_async fallback that /dev/pts needed).
    let found_dir = dir.lookup_dir(sub).is_some();
    // ...and the symlink must be findable INSIDE it, which is the final
    // segment of that same path.
    let found_link = made.lookup("226:0").is_some();
    let _ = poll_once_devfs(dir.rmdir(sub));
    if !found_dir {
        return TestResult::Fail("the created /dev subdirectory is not resolvable via lookup_dir");
    }
    if !found_link {
        return TestResult::Fail("the symlink inside the /dev subdirectory is not resolvable");
    }
    TestResult::Pass
}
kernel_test_in!(
    "filesystem/devfs",
    smoke_dev_mkdir_then_symlink_inside_like_udev
);

/// The proxy must retain the delegate's memory type rather than rebuilding
/// a default-WB backing from its frame list (which can be device memory).
fn smoke_dev_fb0_preserves_mapping_attributes() -> TestResult {
    struct TypedFramebuffer;
    impl FileOps for TypedFramebuffer {
        fn read<'a>(&'a self, _: u64, _: &'a mut [u8]) -> FsFuture<'a, usize> {
            Box::pin(async { Ok(0) })
        }
        fn write<'a>(&'a self, _: u64, _: &'a [u8]) -> FsFuture<'a, usize> {
            Box::pin(async { Ok(0) })
        }
        fn stat(&self) -> Stat {
            DevNull.stat()
        }
        fn mmap_backing(&self, offset: u64, len: usize) -> Result<crate::MmapBacking, FsError> {
            if offset != 4096 || len != 4096 {
                return Err(FsError::InvalidData);
            }
            Ok(crate::MmapBacking {
                frames: alloc::vec![0x8000_1000],
                lifetime: None,
                memory_type: narf_memory::MemoryType::WriteCombining,
            })
        }
    }
    let prior = FB0_NODE.lock().replace(Arc::new(TypedFramebuffer));
    let backing = DevFb0Proxy.mmap_backing(4096, 4096);
    let rejected = DevFb0Proxy.mmap_backing(0, 4096);
    *FB0_NODE.lock() = prior;
    match backing {
        Ok(b)
            if b.frames == [0x8000_1000]
                && b.memory_type == narf_memory::MemoryType::WriteCombining
                && matches!(rejected, Err(FsError::InvalidData)) =>
        {
            TestResult::Pass
        }
        _ => TestResult::Fail("fb0 proxy discarded typed backing"),
    }
}
kernel_test_in!(
    "filesystem/devfs",
    smoke_dev_fb0_preserves_mapping_attributes
);
