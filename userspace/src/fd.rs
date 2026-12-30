// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Retained mount-root metadata reference: Linux b90c984d615e8ce2af96f5b1411a962d83fed2ad,
//! include/linux/fs.h::file::f_path and fs/stat.c::vfs_statx_fd. NARF pins
//! operations and open-description metadata together; this repair copies no C.
//!
//! Per-task file-descriptor table.
//!
//! Stage-4 needed by real `Read` / `Write` / `Close` syscall
//! handlers: a handler reads `arg0` as an `fd` (a small u32), looks
//! it up in the calling task's table, and routes the operation to
//! the backing `FileOps` impl. fd 0..=2 are reserved for stdin /
//! stdout / stderr; subsequent slots are first-free.
//!
//! The table is per-task and stored in a global `BTreeMap<TaskId,
//! FdTable>`. Tests + the scheduler call `attach_to(task_id, ops)`
//! to install a backing FileOps; the `Open` handler (when wired)
//! calls `attach_to(current_task, ops)` after VFS resolves a path.
//! `detach(task_id)` removes the whole table on task exit.

use alloc::boxed::Box;
use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::mem::MaybeUninit;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicU8, Ordering};
use narf_lib::tcb_arena::TcbWeak;

use narf_filesystem::write_count::WriteCount;
use narf_filesystem::{FileOps, FsError, FsFuture, Mode, Stat, SuperActive};
use narf_lib::sync::{shared_arc, with_shared_alloc, IrqSafeSpinLock};
use narf_lib::tcb_map::TcbSet;
use narf_memory::{SharedAlloc, SharedVec};

pub mod locks;
pub(crate) mod names;
mod read_index;
pub(crate) mod readahead;
use narf_lib::tcb_arena::TcbArc;
pub(crate) use read_index::ResolvedFd;
use read_index::{ReadIndex, SharedTable};

/// Per-task fd table entry.
#[derive(Clone)]
pub struct FdEntry {
    pub ops: TcbArc<dyn FileOps>,
    /// Initial/debug mirror of the shared description position. Runtime users
    /// must call `FdTable::offset`; dup/fork aliases intentionally do not keep
    /// every slot mirror synchronized.
    pub offset: u64,
    /// Per-fd-slot flags. `FD_CLOEXEC = bit 0`. Mirrors the kernel
    /// fd-table "fd flags" word that `fcntl(F_GETFD/F_SETFD)`
    /// manipulates — not the open-file-description status flags
    /// (those live in `status_flags`).
    pub flags: u32,
    /// Open-file-description status flags (`F_GETFL`/`F_SETFL`).
    /// This value seeds the shared description when a fresh fd is installed;
    /// runtime users must call `FdTable::status_flags`, because aliases may
    /// change the shared value without updating every slot's debug mirror.
    pub status_flags: u32,
}

/// Mutable descriptor borrow that publishes changed slot metadata on release.
/// The owning table guard keeps the entry and description stable throughout.
pub struct FdEntryMut<'a> {
    fd: u32,
    entry: &'a mut FdEntry,
    description: &'a Description,
    view: Option<&'a ReadIndex>,
}

impl core::fmt::Debug for FdEntryMut<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("FdEntryMut")
            .field("fd", &self.fd)
            .finish_non_exhaustive()
    }
}

impl core::ops::Deref for FdEntryMut<'_> {
    type Target = FdEntry;
    fn deref(&self) -> &FdEntry {
        self.entry
    }
}

impl core::ops::DerefMut for FdEntryMut<'_> {
    fn deref_mut(&mut self) -> &mut FdEntry {
        self.entry
    }
}

impl Drop for FdEntryMut<'_> {
    fn drop(&mut self) {
        if let Some(view) = self.view {
            view.publish_slot(self.fd, Some(self.entry), Some(self.description));
        }
    }
}

/// State owned by a Linux open-file description (`struct file`), rather than
/// by one descriptor-table slot.  `dup*` and `fork` install another reference
/// to this object, so file position and mutable status flags remain shared;
/// `FD_CLOEXEC` deliberately stays in [`FdEntry::flags`] because it is per-fd.
#[derive(Debug)]
struct OpenFileState {
    offset: u64,
    /// `struct file::f_ra` (#743).
    readahead: readahead::FileRaState,
}

/// Shared `struct file` analogue. The async mutex serializes sequential I/O
/// across dup/fork aliases without disabling IRQs while FileOps may park.
pub(crate) struct OpenFileDescription {
    state: IrqSafeSpinLock<OpenFileState>,
    /// Linux's `file::f_flags` analogue. Reads dominate writes, and flag
    /// snapshots need not serialize with the unrelated file-position cursor.
    /// F_SETFL writers are already serialized by their fd tables; aliases in
    /// different tables race with last-writer-wins semantics just as they do
    /// on Linux.
    status_flags: AtomicU32,
    pub(crate) position_lock: narf_lib::mutex::Mutex<()>,
    /// Linux `FMODE_ATOMIC_POS`, cached on first use: 0 unknown, 1 set, 2 clear.
    /// See [`OpenFileDescription::locks_position`].
    atomic_pos: AtomicU8,
    /// Index into the bounded inode/FileOps append-lock shard table.
    append_lock_index: usize,
    /// What [`file_caps_given`] was when the file was seen to have no
    /// capabilities; 0 before. See [`OpenFileDescription::without_file_caps`].
    no_file_caps: AtomicU64,
    /// Linux `file::f_owner` analogue. Ownership, configured signal and the
    /// fd reported in `siginfo_t` are properties of the open description, so
    /// dup/fork/SCM_RIGHTS aliases observe one shared value.
    fasync: IrqSafeSpinLock<FasyncConfig>,
    /// Persistent-readiness subscription key reserved for this description.
    fasync_waiter_id: u64,
    /// Used only when the last alias closes: to remove the persistent readiness
    /// callback, and to tell of the close of a pipe or a socket. Weak avoids a
    /// description -> file -> waker -> description cycle; the callback itself also
    /// retains only a Weak description.
    fasync_ops: TcbWeak<dyn FileOps>,
    /// What the file names — Linux `file::f_path`, kept as [`names`]
    /// describes. Set when the file is opened by path and read by everything
    /// that asks what a descriptor refers to: the `/proc/<pid>/fd` link, a
    /// `*at` syscall's directory, the inotify/fanotify close event `__fput`
    /// sends (`fsnotify_close`).
    name: IrqSafeSpinLock<Option<names::FileName>>,
    /// [`Self::is_unnotified`].
    unnotified: AtomicBool,
    /// [`Self::is_asked_about`].
    asked_about: AtomicBool,
    /// The file is open for writing (`FMODE_WRITER`), or it is the one that a
    /// program runs from: until the last use of the description is gone. Held for
    /// its drop, before the superblock, as it holds the inode.
    _write_count: Option<TcbArc<WriteCount>>,
    /// The active reference on the superblock of the mount the file was
    /// opened through — Linux's `file::f_path.mnt`, whose reference keeps a
    /// lazily detached mount, and so its superblock, alive until `__fput`
    /// drops it last. Dropped with the description, after its `Drop` ran.
    mount: IrqSafeSpinLock<Option<TcbArc<narf_filesystem::SuperActive>>>,
    /// The rights among Landlock's `TRUNCATE` and `IOCTL_DEV` that the opener
    /// did not have (`landlock_file(file)->allowed_access`, inverted). Decided
    /// by the open and kept, whoever uses the file later.
    landlock_denied: u32,
    /// The domain that the owner of [`Self::fasync`] is signalled from
    /// (`landlock_file(file)->fown_subject`), if it keeps signals to itself.
    signal_domain: IrqSafeSpinLock<Option<Arc<crate::landlock::Domain>>>,
    /// Linux's `file::f_cred`: who opened the file. Recorded when the file is
    /// opened by path; a pipe or a memfd has none.
    cred: IrqSafeSpinLock<Option<crate::cred::FileCred>>,
    /// The file that an OFD lock or a `flock` was asked for on. Most
    /// descriptions never ask, and then their last close has no locks to drop.
    locked_file: IrqSafeSpinLock<Option<locks::FileKey>>,
    /// A directory's per-open readdir state — Linux's `file->private_data`
    /// for a directory (overlayfs's merged listing). `getdents64` passes it
    /// to `DirOps::readdir_stream_async` under `position_lock`.
    pub(crate) dir_stream: narf_filesystem::DirStream,
    /// `filp_cachep`: the memory cgroup of the task that opened the file.
    _memory: narf_memory::KernelCharge,
}

impl core::fmt::Debug for OpenFileDescription {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("OpenFileDescription")
            .field("state", &self.state)
            .field("status_flags", &self.status_flags.load(Ordering::Relaxed))
            .field("append_lock_index", &self.append_lock_index)
            .field("fasync", &self.fasync)
            .field("fasync_waiter_id", &self.fasync_waiter_id)
            .finish_non_exhaustive()
    }
}

/// Stable internal target held by `file::f_owner`. Task ids are never reused,
/// unlike Linux-visible pid numbers, so an owner that exits cannot retarget a
/// later process which happens to receive the same pid.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub(crate) enum FasyncOwner {
    None,
    Tid(u64),
    Process(u64),
    ProcessGroup(u64),
}

#[derive(Copy, Clone, Debug)]
struct FasyncConfig {
    owner: FasyncOwner,
    owner_type: i32,
    signal: u32,
    fd: i32,
    owner_uid: u32,
    owner_euid: u32,
    enabled: bool,
}

#[derive(Copy, Clone, Debug)]
pub(crate) struct FasyncSnapshot {
    pub owner: FasyncOwner,
    pub owner_type: i32,
    pub signal: u32,
    pub fd: i32,
    pub owner_uid: u32,
    pub owner_euid: u32,
    pub enabled: bool,
}

static FASYNC_WAITER_SEQ: AtomicU64 = AtomicU64::new(0);

fn next_fasync_waiter_id() -> u64 {
    // Task waiters use small ids; epoll reserves bit 63. Reserve bit 62 for
    // SIGIO subscriptions so the three users of one Readiness waiter map can
    // never replace one another.
    (FASYNC_WAITER_SEQ.fetch_add(1, Ordering::Relaxed) & ((1u64 << 62) - 1)) | (1u64 << 62)
}

pub(crate) use narf_filesystem::is_fasync_waiter_id;

impl Drop for OpenFileDescription {
    /// `__fput`. `fcntl(2)`: an OFD lock "is released when the last file
    /// descriptor referring to the open file description is closed", and so is
    /// a `flock`.
    ///
    /// Hanging it off `Drop` rather than off the close path is deliberate.
    /// The description is reached through `dup`, `dup2`, `fork` and
    /// `SCM_RIGHTS` aliases, and a release wired into any one of those
    /// paths would leak a lock whenever the last reference went away
    /// through a different one — pinning that range for the rest of the
    /// boot with no owner left to unlock it.
    fn drop(&mut self) {
        if self.fasync.lock().enabled {
            if let Some(ops) = self.fasync_ops.upgrade() {
                let _ = ops.disarm_readiness(self.fasync_waiter_id);
            }
        }
        let file = *self.locked_file.lock();
        if let Some(file) = file {
            locks::remove_description(file, self.lock_owner());
        }
        // `__fput` → `fsnotify_close`: IN_CLOSE_WRITE when the description
        // was opened for writing (FMODE_WRITE, which `OPEN_FMODE` gives
        // O_WRONLY and O_RDWR but not access mode 3), IN_CLOSE_NOWRITE
        // otherwise, and nothing for O_PATH (FMODE_NONOTIFY).
        let flags = self.status_flags.load(Ordering::Acquire);
        let accmode = flags & O_ACCMODE;
        let writable = accmode == O_WRONLY || accmode == O_RDWR;
        if let Some(name) = names::unbind(self) {
            crate::fsnotify::hooks::closed(&name, writable, self.is_unnotified());
        } else if !self.is_unnotified() {
            // The descriptor lets go of the file after this.
            crate::fsnotify::hooks::closed_unnamed(&self.fasync_ops, writable);
        }
    }
}

pub(crate) type Description = Arc<OpenFileDescription>;

/// What a memory cgroup is charged for an open file. A call that opens one has as much ready
/// before it does anything ([`narf_memory::kmem::charge_first`]), and is `ENOMEM` without.
pub(crate) const OPEN_FILE_BYTES: u64 = size_of::<OpenFileDescription>() as u64;

/// An open file that no descriptor leads to: the one a program runs from
/// (`mm->exe_file`), opened with `O_RDONLY`, or a place alone (`struct path`), with
/// `O_PATH`. It has no name until it is bound to one. `run` is what
/// [`deny_write_access`] said of it.
pub(crate) fn open_without_descriptor(
    ops: &TcbArc<dyn FileOps>,
    run: Option<TcbArc<WriteCount>>,
    status_flags: u32,
) -> Description {
    let entry = FdEntry {
        ops: TcbArc::clone(ops),
        offset: 0,
        flags: 0,
        status_flags,
    };
    FdTable::description_with(&entry, 0, run)
}

/// `get_write_access` of the file `ops` on the superblock `active`: `ETXTBSY` (a
/// positive errno) while it runs. The file counts as open for writing until what
/// this returns is dropped.
#[inline(never)]
pub(crate) fn get_write_access(
    ops: &TcbArc<dyn FileOps>,
    active: Option<&SuperActive>,
) -> Result<Option<TcbArc<WriteCount>>, i64> {
    let count = WriteCount::writer(ops, active).map_err(|_| crate::errno::ETXTBSY)?;
    Ok(count.map(TcbArc::new))
}

/// `deny_write_access`, as [`get_write_access`] for a file that is to run:
/// `ETXTBSY` while it is open for writing, as an active swap file is.
#[inline(never)]
pub(crate) fn deny_write_access(
    ops: &TcbArc<dyn FileOps>,
    active: Option<&SuperActive>,
) -> Result<Option<TcbArc<WriteCount>>, i64> {
    crate::handlers::swapfile_check(&**ops)?;
    let count = WriteCount::runner(ops, active).map_err(|_| crate::errno::ETXTBSY)?;
    Ok(count.map(TcbArc::new))
}

const APPEND_LOCK_SHARDS: usize = 64;
static APPEND_LOCKS: [narf_lib::mutex::Mutex<()>; APPEND_LOCK_SHARDS] =
    [const { narf_lib::mutex::Mutex::new(()) }; APPEND_LOCK_SHARDS];

fn append_lock_index(ops: &TcbArc<dyn FileOps>) -> usize {
    // Stable inode numbers also cover filesystems that return a fresh FileOps
    // wrapper per lookup. Synthetic zero-inode objects fall back to Arc
    // identity. Collisions only serialize unrelated appenders; they cannot
    // weaken atomicity, and the fixed table avoids an unbounded global map.
    let mut key = ops.ino() as usize;
    if key == 0 {
        key = TcbArc::as_ptr(ops) as *const () as usize;
    }
    key ^= key >> 17;
    key ^= key >> 9;
    key % APPEND_LOCK_SHARDS
}

const FILE_CAPS_SHARDS: usize = 64;
/// How often a file was given `security.capability`, by inode number, so that
/// giving it to one file has few others looked at again.
static FILE_CAPS_GIVEN: [AtomicU64; FILE_CAPS_SHARDS] =
    [const { AtomicU64::new(1) }; FILE_CAPS_SHARDS];

fn file_caps_shard(ino: u64) -> usize {
    ((ino ^ (ino >> 17) ^ (ino >> 9)) % FILE_CAPS_SHARDS as u64) as usize
}

/// The file with this inode number, or one that is not known, has just been
/// given `security.capability`.
pub(crate) fn note_file_caps_given(ino: Option<u64>) {
    let given = match ino {
        Some(ino) => core::slice::from_ref(&FILE_CAPS_GIVEN[file_caps_shard(ino)]),
        None => &FILE_CAPS_GIVEN[..],
    };
    for count in given {
        count.fetch_add(1, Ordering::AcqRel);
    }
}

/// Changes whenever `file` is given `security.capability`; never 0. It has the
/// shard in it, as a file of an overlay gets another inode when it is copied up.
/// `None` for a file without an inode number.
fn file_caps_given(file: &dyn FileOps) -> Option<u64> {
    let ino = Some(file.ino()).filter(|&ino| ino != 0)?;
    let shard = file_caps_shard(ino);
    let given = FILE_CAPS_GIVEN[shard].load(Ordering::Acquire);
    Some(given.wrapping_mul(FILE_CAPS_SHARDS as u64) | shard as u64)
}

impl OpenFileDescription {
    /// What a lock on `ops`, the file that this description has open, is on.
    pub(crate) fn lock_key(&self, ops: &TcbArc<dyn FileOps>) -> locks::FileKey {
        locks::FileKey::of(ops, self.mount_reference().as_ref())
    }

    /// Call `drop_caps`, which takes the capabilities from `file`, the one that
    /// is open here, and says whether it surely has none now, unless that is
    /// known already: what Linux keeps as `S_NOSEC` in the inode, so that a write
    /// need not look for an attribute that hardly any file has.
    ///
    /// LINUX-GAP: a FUSE server may give a file capabilities by itself, so
    /// Linux has no `S_NOSEC` there and asks it at every write.
    pub(crate) fn without_file_caps<E>(
        &self,
        file: &dyn FileOps,
        drop_caps: impl FnOnce() -> Result<bool, E>,
    ) -> Result<(), E> {
        // Read ahead of the look, which may miss what is given after it.
        let given = file_caps_given(file);
        if given.is_some_and(|given| self.no_file_caps.load(Ordering::Relaxed) == given) {
            return Ok(());
        }
        if drop_caps()? {
            self.no_file_caps
                .store(given.unwrap_or(0), Ordering::Relaxed);
        }
        Ok(())
    }

    /// This description is about to ask for a lock of its own on `file`, the
    /// file it has open, so its last close has to look for one.
    ///
    /// A description has one file, so the key is the one from last time.
    pub(crate) fn note_lock(&self, file: locks::FileKey) {
        let previous = self.locked_file.lock().replace(file);
        if let Some(previous) = previous.filter(|previous| *previous != file) {
            locks::remove_description(previous, self.lock_owner());
        }
    }

    /// Whether it was opened by path.
    pub(crate) fn has_name(&self) -> bool {
        self.name.lock().is_some()
    }

    /// [`names::FileName::is_watched_for`] of the name this file has.
    pub(crate) fn is_watched_for(&self, mask: u32) -> bool {
        (self.name.lock().as_ref()).is_some_and(|name| name.is_watched_for(mask))
    }

    /// `FMODE_NONOTIFY`: what is done by this file is told to nobody. So it is for
    /// an `O_PATH` file, and for one that a fanotify event handed out.
    pub(crate) fn is_unnotified(&self) -> bool {
        self.unnotified.load(Ordering::Relaxed) || self.status_flags() & O_PATH != 0
    }

    /// Whether it is to be one ([`Self::is_unnotified`]): for good, before anybody
    /// else has it, or for as long as its open is not done.
    pub(crate) fn set_unnotified(&self, unnotified: bool) {
        self.unnotified.store(unnotified, Ordering::Relaxed);
    }

    /// Whether somebody wants to be asked before this file is read or written. That
    /// is settled when it is opened, and it is false (`FMODE_NONOTIFY_PERM`) for a
    /// file that was open before anybody wanted to.
    pub(crate) fn is_asked_about(&self) -> bool {
        self.asked_about.load(Ordering::Relaxed)
    }

    /// `file_set_fsnotify_mode_from_watchers`, once the file has its name.
    fn settle_asking(&self) {
        use crate::fsnotify::{bits, mark};
        const ASKED: u32 = bits::ACCESS_PERM | bits::PRE_ACCESS;
        let is_asked = mark::interested(ASKED) && self.is_watched_for(ASKED);
        self.asked_about.store(is_asked, Ordering::Relaxed);
    }

    /// Hold `active`, the superblock of the mount this file was opened
    /// through, for as long as the description lives. A file opened on one
    /// path has one mount; naming it again replaces the reference.
    pub(crate) fn hold_mount(&self, active: Option<TcbArc<narf_filesystem::SuperActive>>) {
        let previous = core::mem::replace(&mut *self.mount.lock(), active);
        // Released outside the lock: it may be the superblock's last.
        drop(previous);
    }

    /// `task` opened this file.
    pub(crate) fn opened_by(&self, task: u64) {
        let cred = crate::cred::FileCred::of(task);
        let previous = self.cred.lock().replace(cred);
        // Released outside the lock: it may be the last reference to a user
        // namespace.
        drop(previous);
    }

    /// The credential this file was opened with, if that was by path.
    pub(crate) fn opener(&self) -> Option<crate::cred::FileCred> {
        self.cred.lock().clone()
    }

    /// Another reference on the superblock this description holds — what
    /// `path_get(&file->f_path)` takes for a cwd set by `fchdir`, a mapping
    /// (`vma->vm_file`) or an executable (`mm->exe_file`).
    pub(crate) fn mount_reference(&self) -> Option<TcbArc<narf_filesystem::SuperActive>> {
        self.mount.lock().clone()
    }

    /// The `s_flags` of the superblock this file was opened through
    /// (`file->f_path.mnt->mnt_sb->s_flags`), 0 for a file with no mount
    /// behind it. Read at write time, not cached at open: a remount to
    /// `sync`/`async` changes what `IS_SYNC(inode)` answers for a file
    /// already open, exactly as on Linux. The `any_sync` gate keeps the
    /// ordinary write path off the mount/table locks entirely.
    pub(crate) fn sb_flags(&self) -> u64 {
        if !narf_filesystem::sb_flags::any_sync() {
            return 0;
        }
        self.mount_reference().map_or(0, |active| active.sb_flags())
    }

    /// `file_accessed`: the file `ops`, which this has open, was read.
    pub(crate) fn accessed(&self, ops: &dyn FileOps) {
        if self.status_flags() & O_NOATIME == 0 {
            narf_filesystem::atime::touch_atime(ops, self.atime_policy(), || self.sb_is_writable());
        }
    }

    /// [`Self::accessed`] for the directory `dir`, which is what `ops` is.
    pub(crate) fn dir_accessed(&self, ops: &dyn FileOps, dir: &dyn narf_filesystem::DirOps) {
        if self.status_flags() & O_NOATIME != 0 {
            return;
        }
        if let Some(mount) = ops.mount_object_id() {
            crate::mount_api::detached_root_accessed(mount, dir);
        } else {
            narf_filesystem::atime::touch_dir_atime(dir, self.atime_policy(), || {
                self.sb_is_writable()
            });
        }
    }

    /// The flags of the mount that it was opened on. A file on the kernel's own
    /// mount of a filesystem (`kern_mount`), as a memfd is, has none. Where it is not
    /// known which mount it is, reads move no time.
    fn atime_policy(&self) -> u64 {
        let named = (self.name.lock().as_ref()).map(names::FileName::own_mount_flags);
        named.unwrap_or_else(|| match self.mount_reference() {
            Some(_) => narf_filesystem::mnt_flags::NOATIME,
            None => 0,
        })
    }

    fn sb_is_writable(&self) -> bool {
        self.mount_reference()
            .is_none_or(|active| active.sb_flags() & narf_filesystem::sb_flags::RDONLY == 0)
    }

    /// Whether read/write/lseek serialize on this description's position —
    /// Linux `fdget_pos()`, which takes `f_pos_lock` only for files with
    /// `FMODE_ATOMIC_POS`. `do_dentry_open` sets that for regular files and
    /// directories alone: anon-inode files (eventfd, signalfd, timerfd,
    /// inotify, pidfd, ...), ttys, sockets and pipes never lock their
    /// position. Taking the lock anyway deadlocks a blocking reader against
    /// a writer sharing its description: the reader parks holding it (its
    /// syscall frame stays alive on its own stack) while a fork child's
    /// `write()` to the same eventfd waits on it forever.
    ///
    /// Decided from the file type on first use and cached — the type of an
    /// open file never changes — and first use is outside any fd-table lock,
    /// so a `stat()` that has to consult its backend cannot stall the table.
    pub(crate) fn locks_position(&self, ops: &dyn FileOps) -> bool {
        match self.atomic_pos.load(Ordering::Relaxed) {
            1 => true,
            2 => false,
            _ => {
                let atomic = matches!(
                    ops.stat().mode.file_type,
                    narf_filesystem::FileType::File | narf_filesystem::FileType::Dir
                );
                self.atomic_pos
                    .store(if atomic { 1 } else { 2 }, Ordering::Relaxed);
                atomic
            }
        }
    }
    /// This description's identity as the owner of its OFD and `flock` locks.
    /// Never reused, and never a descriptor table's ([`FdTable::owner_id`]).
    pub(crate) fn lock_owner(&self) -> u64 {
        self.fasync_waiter_id
    }

    pub(crate) fn offset(&self) -> u64 {
        self.state.lock().offset
    }

    pub(crate) fn set_offset(&self, offset: u64) {
        self.state.lock().offset = offset;
    }

    /// `file_ra_state_init` has not run yet: the caller looks up the
    /// device's read-ahead limits (outside the state lock) and passes them
    /// to [`Self::init_readahead`].
    pub(crate) fn readahead_needs_device(&self) -> bool {
        self.state.lock().readahead.needs_bdi()
    }

    /// `file_ra_state_init`: start the read-ahead state from the backing
    /// device's `read_ahead_kb` (`bdi->ra_pages`) and `io_pages`.
    pub(crate) fn init_readahead(&self, bdi: readahead::Bdi) {
        self.state.lock().readahead.init(bdi);
    }

    /// `posix_fadvise` NORMAL / RANDOM / SEQUENTIAL.
    pub(crate) fn advise_readahead(&self, advice: readahead::Advice) {
        self.state.lock().readahead.advise(advice);
    }

    /// The most a `POSIX_FADV_WILLNEED` or `readahead(2)` populates at
    /// once, in bytes (`force_page_cache_ra`).
    pub(crate) fn readahead_force_limit(&self) -> u64 {
        self.state.lock().readahead.force_limit() << 12
    }

    /// Record one buffered read of `len` bytes at `start` and return the
    /// byte ranges `(offset, len)` the caller should populate ahead of it —
    /// Linux's on-demand read-ahead ([`readahead`]). The caller populates
    /// after this returns: this only takes the description's IRQ-safe
    /// state lock briefly and never does I/O under it.
    pub(crate) fn note_readahead_read(&self, start: u64, len: u64) -> Vec<(u64, u64)> {
        let pages = self.state.lock().readahead.on_read(start, len);
        pages
            .into_iter()
            .map(|(first, end)| (first << 12, (end - first) << 12))
            .collect()
    }

    pub(crate) fn status_flags(&self) -> u32 {
        self.status_flags.load(Ordering::Acquire)
    }

    pub(crate) fn set_status_flags(&self, status_flags: u32) {
        self.status_flags.store(status_flags, Ordering::Release);
    }

    pub(crate) fn fasync_waiter_id(&self) -> u64 {
        self.fasync_waiter_id
    }

    pub(crate) fn fasync_snapshot(&self) -> FasyncSnapshot {
        self.fasync_delivery().0
    }

    /// [`Self::fasync_snapshot`] and the Landlock domain that goes with that
    /// owner, whom only that one may signal for this file
    /// (`hook_file_send_sigiotask`).
    pub(crate) fn fasync_delivery(&self) -> (FasyncSnapshot, Option<Arc<crate::landlock::Domain>>) {
        let state = self.fasync.lock();
        let domain = self.signal_domain.lock().clone();
        let snapshot = FasyncSnapshot {
            owner: state.owner,
            owner_type: state.owner_type,
            signal: state.signal,
            fd: state.fd,
            owner_uid: state.owner_uid,
            owner_euid: state.owner_euid,
            enabled: state.enabled,
        };
        (snapshot, domain)
    }

    pub(crate) fn set_fasync_owner(
        &self,
        owner: FasyncOwner,
        owner_type: i32,
        uid: u32,
        euid: u32,
        signal_domain: Option<Arc<crate::landlock::Domain>>,
    ) {
        let previous = {
            let mut state = self.fasync.lock();
            state.owner = owner;
            state.owner_type = owner_type;
            state.owner_uid = uid;
            state.owner_euid = euid;
            let mut domain = self.signal_domain.lock();
            core::mem::replace(&mut *domain, signal_domain)
        };
        // Outside the locks: a domain holds files.
        drop(previous);
    }

    /// Whether the opener of this file lacked the Landlock right `right`.
    pub(crate) fn landlock_denies(&self, right: u32) -> bool {
        self.landlock_denied & right != 0
    }

    pub(crate) fn set_fasync_signal(&self, signal: u32) {
        self.fasync.lock().signal = signal;
    }

    pub(crate) fn set_fasync_enabled(&self, enabled: bool, fd: i32) {
        let mut state = self.fasync.lock();
        state.enabled = enabled;
        if enabled {
            state.fd = fd;
        }
    }

    pub(crate) fn fasync_ops(&self) -> Option<TcbArc<dyn FileOps>> {
        self.fasync_ops.upgrade()
    }

    pub(crate) fn append_lock(&self) -> &'static narf_lib::mutex::Mutex<()> {
        &APPEND_LOCKS[self.append_lock_index]
    }
}

/// `FD_CLOEXEC` — bit 0 of `FdEntry::flags`. Mirrors POSIX. Kept
/// here so callers don't have to import a libc-style header to
/// poke the bit.
pub const FD_CLOEXEC: u32 = 1;

// ── Open-file status flag bits (Linux x86_64 numbering) ────────────
//
// These live in `FdEntry::status_flags` and are toggled by
// `fcntl(F_SETFL)`. Access-mode bits (`O_RDONLY`/`O_WRONLY`/`O_RDWR`)
// are reported by `F_GETFL` but ignored by `F_SETFL` (POSIX: only the
// mutable subset is settable).
pub const O_RDONLY: u32 = 0o0;
pub const O_WRONLY: u32 = 0o1;
pub const O_RDWR: u32 = 0o2;
pub const O_ACCMODE: u32 = 0o3;
pub const O_NONBLOCK: u32 = 0o4000;
/// Linux `FASYNC` / `O_ASYNC` status bit. Unlike the ordinary `SETFL_MASK`
/// bits, this is retained only when the file supplies an async wake path.
pub const O_ASYNC: u32 = 0o20000;
pub const O_APPEND: u32 = 0o2000;
pub const O_DIRECT: u32 = 0o40000;
/// Reads through this file do not move its access time.
pub const O_NOATIME: u32 = 0o1000000;
pub const O_CLOEXEC: u32 = 0o2000000;
/// Path-only open description. Unlike the access-mode value 0 (`O_RDONLY`),
/// an `O_PATH` file has neither Linux `FMODE_READ` nor `FMODE_WRITE`.
pub const O_PATH: u32 = 0o10000000;

/// `FMODE_READ`, which `OPEN_FMODE` gives `O_RDONLY` and `O_RDWR`. Access
/// mode 3 opens a file for ioctls: it needs read and write permission and
/// gives neither. An `O_PATH` file has none either.
pub(crate) fn opened_for_reading(status_flags: u32) -> bool {
    status_flags & O_PATH == 0 && matches!(status_flags & O_ACCMODE, O_RDONLY | O_RDWR)
}

/// `FMODE_WRITE`: see [`opened_for_reading`].
pub(crate) fn opened_for_writing(status_flags: u32) -> bool {
    status_flags & O_PATH == 0 && matches!(status_flags & O_ACCMODE, O_WRONLY | O_RDWR)
}

/// Settable subset of file status flags per `F_SETFL`. Linux honours
/// these and silently masks the rest.
pub const O_SETFL_MASK: u32 = O_NONBLOCK | O_APPEND | O_DIRECT | O_NOATIME;

impl core::fmt::Debug for FdEntry {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("FdEntry")
            .field("offset", &self.offset)
            .field("flags", &self.flags)
            .field("status_flags", &self.status_flags)
            .finish_non_exhaustive()
    }
}

/// Per-task fd table. Slot 0/1/2 are stdin/stdout/stderr; the
/// kernel populates them at task creation (today's helper:
/// `attach_console_stdio`).
#[derive(Debug)]
pub struct FdTable {
    // A driver ioctl can grow the table. Its storage must still be accessible
    // to syscall, fork and close paths after the driver scope ends.
    slots: SharedVec<Option<FdEntry>>,
    /// Parallel to `slots`. An occupied fd always has exactly one description.
    descriptions: SharedVec<Option<Description>>,
    /// Exact lowest descriptor that is neither open nor reserved. Keeping the
    /// same cursor as Linux's `files_struct::next_fd` makes the common
    /// monotonically-growing allocation path O(1), while close/release lowers
    /// it so POSIX lowest-free reuse remains exact.
    next_fd: usize,
    /// In-flight fd-number reservations (fanotify delivery). Reserved slots
    /// are not visible through get()/procfs/fork and contain no published file,
    /// but concurrent opens skip them until commit or rollback.
    reserved: TcbSet<u32>,
    // Linux exposes the allocated fdtable extent to select(2): positive
    // `nfds` is clamped to this value, not to libc's FD_SETSIZE. Keep the
    // semantic extent explicit instead of depending on Vec's allocator-
    // chosen capacity.
    max_fds: usize,
    /// The owning task's RLIMIT_NOFILE soft limit — the `end` argument of
    /// `fs/file.c::alloc_fd`, which reports -EMFILE once the lowest free
    /// descriptor reaches it. Refreshed from the task's rlimits by
    /// [`with_table`] on every access, so a `setrlimit` takes effect on the
    /// next fd-creating call without the table having to be notified.
    nofile_limit: u64,
    /// Shared owners install a lazy RCU lookup view. Standalone tables retain
    /// their allocation-free const constructor and need no read-side index.
    read_view: Option<Arc<ReadIndex>>,
    /// The shared owner's identity, Linux's `files_struct *` as an `fl_owner_t`:
    /// the owner of POSIX record locks and the one a filesystem's flush hook is
    /// told. Never reused. 0 for a standalone table.
    owner_id: u64,
    /// This table has taken a POSIX record lock, so a close has to look for
    /// locks to drop. Never cleared.
    record_locks: bool,
    /// `files_struct` and `alloc_fdtable`: a memory cgroup is charged for a shared table
    /// of the size [`Self::max_fds`], that of the task that made it as large.
    _memory: narf_memory::KernelCharge,
}

/// A file taken out of a descriptor table, with the reference on its open file
/// description that the descriptor held. It is dropped outside the table lock:
/// if it was the last, that is `__fput`, which wakes lock waiters and runs the
/// file's release.
#[allow(missing_debug_implementations)] // `FileOps` has none.
pub struct ClosedFile {
    description: Option<Description>,
    pub ops: TcbArc<dyn FileOps>,
    /// [`FdTable::owner_id`] of the table it was in.
    owner: u64,
    /// The table may hold POSIX record locks on the file.
    record_locks: bool,
    /// Opened with `O_PATH`: closing it flushes nothing and leaves the locks
    /// alone (`filp_flush`).
    path_only: bool,
}

/// Why a descriptor could not be allocated.
///
/// `fs/file.c` keeps these apart deliberately, and the two errnos are not
/// interchangeable: a caller retries or sheds load on -EMFILE, and treats
/// -EBADF as a bug in its own bookkeeping.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum FdAllocError {
    /// The source descriptor is not open. Linux: -EBADF.
    BadFd,
    /// No free descriptor below the task's RLIMIT_NOFILE. Linux: -EMFILE.
    TooManyFiles,
}

impl FdTable {
    const INITIAL_MAX_FDS: usize = 64;

    pub const fn new() -> Self {
        Self {
            slots: Vec::new_in(SharedAlloc),
            descriptions: Vec::new_in(SharedAlloc),
            next_fd: 0,
            reserved: TcbSet::new(),
            max_fds: Self::INITIAL_MAX_FDS,
            // Until a task's rlimits are consulted, impose no limit: the
            // boot path seeds stdio into tables that have no task behind
            // them yet, and a limit of zero there would fail every one.
            nofile_limit: u64::MAX,
            read_view: None,
            owner_id: 0,
            record_locks: false,
            _memory: narf_memory::KernelCharge::NONE,
        }
    }

    /// Charge the memory cgroup of the task for the table as it is now, and give back what
    /// was charged for it before.
    fn charge_extent(&mut self) {
        let slot = size_of::<Option<FdEntry>>() + size_of::<Option<Description>>();
        let bytes = size_of::<SharedTable>() + self.max_fds * slot;
        self._memory = narf_memory::KernelCharge::current_anyway(bytes as u64);
    }

    /// Who owns the POSIX record locks taken through this table. `taking` says
    /// that one is about to be: from then on a close drops them.
    pub(crate) fn record_lock_owner(&mut self, taking: bool) -> u64 {
        self.record_locks |= taking;
        self.owner_id
    }

    fn closed(&self, entry: FdEntry, description: Option<Description>) -> ClosedFile {
        let path_only = entry.status_flags & O_PATH != 0;
        ClosedFile {
            description,
            owner: self.owner_id,
            record_locks: self.record_locks && !path_only,
            path_only,
            ops: entry.ops,
        }
    }

    /// Take every open file out, in descriptor order, as `close_files` goes
    /// through a table that nobody uses any more.
    fn take_all(&mut self) -> Vec<ClosedFile> {
        self.reserved.clear();
        self.next_fd = 0;
        let descriptions = core::mem::replace(&mut self.descriptions, Vec::new_in(SharedAlloc));
        let closed = core::mem::replace(&mut self.slots, Vec::new_in(SharedAlloc))
            .into_iter()
            .zip(descriptions)
            .filter_map(|(entry, description)| Some(self.closed(entry?, description)))
            .collect();
        // Each of these drops the locks on its file.
        self.record_locks = false;
        closed
    }

    /// Publish the owning task's RLIMIT_NOFILE soft limit. Called by
    /// [`with_table`] before handing the table to a caller.
    pub fn set_nofile_limit(&mut self, limit: u64) {
        self.nofile_limit = limit;
    }

    /// The limit descriptor allocation is measured against.
    pub fn nofile_limit(&self) -> u64 {
        self.nofile_limit
    }

    /// Whether a descriptor could be allocated right now — i.e. whether some
    /// free number exists below the task's RLIMIT_NOFILE. A read-only probe
    /// for callers that must decide BEFORE they reach the allocation, and
    /// cannot report an error once they have.
    pub fn can_allocate(&self) -> bool {
        self.next_free_from(0).is_some()
    }

    fn grow_max_fds_for(&mut self, fd: usize) {
        if fd < self.max_fds {
            return;
        }
        self.max_fds = fd
            .saturating_add(1)
            .next_power_of_two()
            .max(Self::INITIAL_MAX_FDS);
        if self.owner_id != 0 {
            self.charge_extent();
        }
    }

    /// Current semantic fdtable extent used by Linux select(2) clamping.
    pub fn max_fds(&self) -> usize {
        self.max_fds
    }

    /// The fd numbers currently open in this table, ascending. Backs
    /// `/proc/<pid>/fd` enumeration (an exact snapshot of the open set,
    /// not a probe of a fixed range).
    pub fn open_fd_numbers(&self) -> Vec<u32> {
        self.slots
            .iter()
            .enumerate()
            .filter_map(|(i, s)| s.as_ref().map(|_| i as u32))
            .collect()
    }

    /// Insert `entry` at the lowest free fd. POSIX `open(2)` returns the
    /// lowest-numbered descriptor not currently open — so when stdio
    /// occupies 0..=2 this lands at 3+, but a program that closes a low
    /// fd gets that slot back. busybox ash relies on this: to redirect an
    /// async job's stdin it does `close(0); if (open("/dev/null") != 0)
    /// error`, asserting the reopened fd is exactly 0. Skipping 0..=2
    /// unconditionally made every `cmd &` in the distro fail with
    /// "can't open '/dev/null'".
    /// `None` is -EMFILE: no free descriptor below the task's RLIMIT_NOFILE.
    pub fn open(&mut self, entry: FdEntry) -> Option<u32> {
        let description = Self::new_description(&entry);
        let fd = self.next_free_from(0)? as u32;
        self.set_with_description(fd, entry, description);
        Some(fd)
    }

    /// Insert `entry` at the lowest free slot ≥ `min`. Used by
    /// `fcntl(F_DUPFD)` / `F_DUPFD_CLOEXEC`, which POSIX defines as the
    /// lowest free fd at or above `min` — honour `min` verbatim (a free
    /// slot below 3, e.g. a closed stdio fd, is a valid target).
    /// `None` is -EMFILE, as in [`Self::open`].
    pub fn open_at_least(&mut self, entry: FdEntry, min: u32) -> Option<u32> {
        let description = Self::new_description(&entry);
        let fd = self.next_free_from(min as usize)? as u32;
        self.set_with_description(fd, entry, description);
        Some(fd)
    }

    /// Lowest free descriptor at or above `candidate`, or `None` once that
    /// would reach the task's RLIMIT_NOFILE.
    ///
    /// This is `fs/file.c::alloc_fd`'s core:
    ///
    /// ```text
    ///   fd = find_next_fd(fdt, fd);
    ///   error = -EMFILE;
    ///   if (unlikely(fd >= end)) goto out;
    /// ```
    ///
    /// where `end` is `rlimit(RLIMIT_NOFILE)` for every ordinary fd-creating
    /// call. Without the bound the search ran forever upward and NARF could
    /// never report -EMFILE — so a descriptor leak grew without limit instead
    /// of failing at the point the program could still notice.
    fn unavailable(&self, candidate: usize) -> bool {
        self.slots.get(candidate).is_some_and(Option::is_some)
            || self.reserved.contains(&(candidate as u32))
    }

    fn advance_next_fd(&mut self) {
        while self.unavailable(self.next_fd) {
            self.next_fd = self.next_fd.saturating_add(1);
        }
    }

    fn next_free_from(&self, candidate: usize) -> Option<usize> {
        let mut candidate = candidate.max(self.next_fd);
        loop {
            if candidate as u64 >= self.nofile_limit {
                return None;
            }
            if !self.unavailable(candidate) {
                return Some(candidate);
            }
            candidate = candidate.saturating_add(1);
        }
    }

    /// Place `entry` at a specific slot (typically used for stdio).
    pub fn set(&mut self, fd: u32, entry: FdEntry) {
        let description = Self::new_description(&entry);
        self.set_with_description(fd, entry, description);
    }

    fn set_with_description(&mut self, fd: u32, entry: FdEntry, description: Description) {
        let i = fd as usize;
        self.grow_max_fds_for(i);
        while self.slots.len() <= i {
            self.slots.push(None);
            self.descriptions.push(None);
        }
        let old_entry = self.slots[i].replace(entry);
        let old_description = self.descriptions[i].replace(description);
        self.reserved.remove(&fd);
        if i == self.next_fd {
            self.next_fd = self.next_fd.saturating_add(1);
            self.advance_next_fd();
        }
        self.publish_fd(fd);
        // Replacing an open fd is atomic to a lookup. Withdraw the old view
        // before releasing its last description, so a reader can revalidate.
        drop(old_entry);
        drop(old_description);
    }

    fn publish_fd(&self, fd: u32) {
        if let Some(view) = self.read_view.as_ref() {
            view.publish(self, fd);
        }
    }

    /// Reserve lowest-free fd numbers without publishing FileOps. Used by
    /// fanotify, whose metadata must contain the eventual fd number even though
    /// Linux does not install that fd until the user copy has succeeded.
    /// `None` is -EMFILE: fanotify needs `count` descriptor numbers and the
    /// task's RLIMIT_NOFILE does not have that many free. Reservations made
    /// before the shortfall are rolled back, so a failed batch leaves the
    /// table exactly as it was.
    pub(crate) fn reserve_fds(&mut self, count: usize) -> Option<Vec<u32>> {
        let mut out = Vec::with_capacity(count);
        while out.len() < count {
            let Some(candidate) = self.next_free_from(0) else {
                for fd in &out {
                    self.reserved.remove(fd);
                }
                if let Some(fd) = out.iter().min() {
                    self.next_fd = self.next_fd.min(*fd as usize);
                }
                return None;
            };
            let candidate = candidate as u32;
            self.reserved.insert(candidate);
            self.grow_max_fds_for(candidate as usize);
            out.push(candidate);
            self.next_fd = self.next_fd.saturating_add(1);
            self.advance_next_fd();
        }
        Some(out)
    }

    /// Reserve one lowest-free descriptor without publishing a file.
    ///
    /// This is Linux's `get_unused_fd_flags()` half of `FD_ADD`: path lookup
    /// and `O_CREAT` run only after the descriptor number is secured, so an
    /// `EMFILE` failure cannot leave a newly-created inode behind.
    fn reserve_fd(&mut self) -> Result<u32, FsError> {
        let candidate = self.next_free_from(0).ok_or(FsError::TooManyOpenFiles)?;
        // Secure both arrays before reporting the fd. Keep the lengths unchanged
        // until installation so a failed reservation never publishes a slot.
        let needed = (candidate + 1).saturating_sub(self.slots.len());
        if needed != 0 {
            self.slots
                .try_reserve(needed)
                .map_err(|_| FsError::OutOfMemory)?;
            self.descriptions
                .try_reserve(needed)
                .map_err(|_| FsError::OutOfMemory)?;
        }
        self.reserved.insert(candidate as u32);
        self.grow_max_fds_for(candidate);
        self.next_fd = self.next_fd.saturating_add(1);
        self.advance_next_fd();
        Ok(candidate as u32)
    }

    fn install_reserved(
        &mut self,
        fd: u32,
        entry: FdEntry,
        description: Description,
        unnotified: bool,
    ) -> Result<(), (FdEntry, Description)> {
        if !self.reserved.contains(&fd) || self.slots.get(fd as usize).is_some_and(Option::is_some)
        {
            return Err((entry, description));
        }
        description.set_unnotified(unnotified);
        self.set_with_description(fd, entry, description);
        Ok(())
    }

    /// Each entry with the Landlock rights that its opener lacked.
    pub(crate) fn install_reserved_batch(&mut self, entries: Vec<(u32, FdEntry, u32)>) -> bool {
        if entries.iter().any(|(fd, ..)| {
            !self.reserved.contains(fd) || self.slots.get(*fd as usize).is_some_and(Option::is_some)
        }) {
            return false;
        }
        for (fd, entry, landlock_denied) in entries {
            let removed = self.reserved.remove(&fd);
            debug_assert!(removed);
            let description = Self::description_with(&entry, landlock_denied, None);
            self.set_with_description(fd, entry, description);
        }
        true
    }

    pub(crate) fn release_reserved(&mut self, fds: &[u32]) {
        for fd in fds {
            if self.reserved.remove(fd) {
                self.next_fd = self.next_fd.min(*fd as usize);
            }
        }
    }

    fn new_description(entry: &FdEntry) -> Description {
        Self::description_with(entry, 0, None)
    }

    /// The description of a file whose opener lacked the Landlock rights
    /// `landlock_denied`, and which counts as `write_count` says.
    fn description_with(
        entry: &FdEntry,
        landlock_denied: u32,
        write_count: Option<TcbArc<WriteCount>>,
    ) -> Description {
        shared_arc(Self::description_state(
            entry,
            landlock_denied,
            write_count,
            false,
        ))
    }

    fn description_state(
        entry: &FdEntry,
        landlock_denied: u32,
        write_count: Option<TcbArc<WriteCount>>,
        unnotified: bool,
    ) -> OpenFileDescription {
        OpenFileDescription {
            state: IrqSafeSpinLock::new(OpenFileState {
                offset: entry.offset,
                readahead: readahead::FileRaState::default(),
            }),
            status_flags: AtomicU32::new(entry.status_flags),
            position_lock: narf_lib::mutex::Mutex::new(()),
            atomic_pos: AtomicU8::new(0),
            append_lock_index: append_lock_index(&entry.ops),
            no_file_caps: AtomicU64::new(0),
            fasync: IrqSafeSpinLock::new(FasyncConfig {
                owner: FasyncOwner::None,
                owner_type: 0,
                signal: 0,
                fd: -1,
                owner_uid: 0,
                owner_euid: 0,
                enabled: false,
            }),
            fasync_waiter_id: next_fasync_waiter_id(),
            fasync_ops: TcbArc::downgrade(&entry.ops),
            name: IrqSafeSpinLock::new(None),
            unnotified: AtomicBool::new(unnotified),
            asked_about: AtomicBool::new(false),
            mount: IrqSafeSpinLock::new(None),
            landlock_denied,
            signal_domain: IrqSafeSpinLock::new(None),
            cred: IrqSafeSpinLock::new(None),
            locked_file: IrqSafeSpinLock::new(None),
            _write_count: write_count,
            dir_stream: narf_filesystem::DirStream::new(),
            _memory: narf_memory::KernelCharge::current_anyway(OPEN_FILE_BYTES),
        }
    }

    /// Duplicate `oldfd` into the lowest free slot, sharing its open-file
    /// description while resetting the new slot's descriptor flags.
    pub fn duplicate(&mut self, oldfd: u32, min: u32, flags: u32) -> Result<u32, FdAllocError> {
        let old = oldfd as usize;
        let entry = self
            .slots
            .get(old)
            .and_then(Option::as_ref)
            .ok_or(FdAllocError::BadFd)?;
        let description = self
            .descriptions
            .get(old)
            .and_then(Option::as_ref)
            .ok_or(FdAllocError::BadFd)?
            .clone();
        let offset = description.state.lock().offset;
        let clone = FdEntry {
            ops: entry.ops.clone(),
            offset,
            flags,
            status_flags: description.status_flags(),
        };

        let min = min as usize;
        // Probe for a free slot BEFORE growing, so a request that cannot be
        // satisfied does not extend the table on its way to -EMFILE.
        let target = self.next_free_from(min).ok_or(FdAllocError::TooManyFiles)?;
        self.grow_max_fds_for(min);
        while self.slots.len() <= min {
            self.slots.push(None);
            self.descriptions.push(None);
        }
        self.set_with_description(target as u32, clone, description);
        Ok(target as u32)
    }

    /// Duplicate `oldfd` onto one exact slot, atomically replacing that slot.
    /// `None` when `oldfd` is not open (or `newfd` is reserved); otherwise the
    /// file the replaced slot held, which the caller passes to
    /// [`close_files`] once the table lock is dropped (`do_dup2` closes it).
    pub fn duplicate_to(
        &mut self,
        oldfd: u32,
        newfd: u32,
        flags: u32,
    ) -> Option<Option<ClosedFile>> {
        // An in-flight fanotify event owns this number until its metadata copy
        // commits or rolls back; do not publish another object into it.
        if self.reserved.contains(&newfd) {
            return None;
        }
        let old = oldfd as usize;
        let entry = self.slots.get(old)?.as_ref()?;
        let description = self.descriptions.get(old)?.as_ref()?.clone();
        let offset = description.state.lock().offset;
        let clone = FdEntry {
            ops: entry.ops.clone(),
            offset,
            flags,
            status_flags: description.status_flags(),
        };
        let new = newfd as usize;
        let replaced = self.slots.get_mut(new).and_then(Option::take);
        let replaced = replaced.map(|entry| {
            let description = self.descriptions[new].take();
            self.closed(entry, description)
        });
        self.set_with_description(newfd, clone, description);
        Some(replaced)
    }

    /// Export one open file for SCM_RIGHTS. The returned description is the
    /// same object used by dup/fork, not a snapshot.
    pub(crate) fn export_description(
        &self,
        fd: u32,
    ) -> Option<(TcbArc<dyn FileOps>, Description, u32)> {
        let i = fd as usize;
        let entry = self.slots.get(i)?.as_ref()?;
        let description = self.descriptions.get(i)?.as_ref()?.clone();
        let status_flags = description.status_flags();
        Some((entry.ops.clone(), description, status_flags))
    }

    /// Install an SCM_RIGHTS file as a fresh fd slot while retaining the
    /// sender's open-file description identity.
    /// `None` is -EMFILE. A descriptor arriving over SCM_RIGHTS is allocated
    /// with `get_unused_fd_flags` like any other (`net/core/scm.c::
    /// scm_detach_fds`), so a receiver at its RLIMIT_NOFILE must be told the
    /// message could not be delivered rather than handed a slot past the
    /// limit it set.
    pub(crate) fn open_transferred(
        &mut self,
        ops: TcbArc<dyn FileOps>,
        description: Option<Description>,
        status_flags: u32,
        flags: u32,
    ) -> Option<u32> {
        let entry = FdEntry {
            ops,
            offset: description
                .as_ref()
                .map(|description| description.state.lock().offset)
                .unwrap_or(0),
            flags,
            status_flags,
        };
        let Some(description) = description else {
            return self.open(entry);
        };
        let target = self.next_free_from(0)?;
        self.grow_max_fds_for(target);
        while self.slots.len() <= target {
            self.slots.push(None);
            self.descriptions.push(None);
        }
        self.set_with_description(target as u32, entry, description);
        Some(target as u32)
    }

    /// Install a transferred file at one exact slot, atomically replacing
    /// that slot — `SECCOMP_ADDFD_FLAG_SETFD`, whose man page is explicit
    /// that an already-open target descriptor "will be replaced". The
    /// outer `None` refuses the install (the slot is reserved for an
    /// in-flight fanotify event, or at/above RLIMIT_NOFILE, which Linux
    /// answers `-EBADF` for a named descriptor); otherwise the file the
    /// replaced slot held, for [`close_files`] once the table lock is
    /// dropped, exactly as [`FdTable::duplicate_to`] returns it.
    pub(crate) fn open_transferred_at(
        &mut self,
        newfd: u32,
        ops: TcbArc<dyn FileOps>,
        description: Description,
        status_flags: u32,
        flags: u32,
    ) -> Option<Option<ClosedFile>> {
        if self.reserved.contains(&newfd) || u64::from(newfd) >= self.nofile_limit {
            return None;
        }
        let entry = FdEntry {
            ops,
            offset: description.state.lock().offset,
            flags,
            status_flags,
        };
        let new = newfd as usize;
        let replaced = self.slots.get_mut(new).and_then(Option::take);
        let replaced = replaced.map(|entry| {
            let description = self.descriptions[new].take();
            self.closed(entry, description)
        });
        self.set_with_description(newfd, entry, description);
        Some(replaced)
    }

    /// Remove the entry at `fd`, for a system call that fails after it made the
    /// descriptor. A file that was in use goes through [`FdTable::take`] and
    /// [`close_files`]. Returns `true` if it existed.
    pub fn close(&mut self, fd: u32) -> bool {
        self.take(fd).is_some()
    }

    /// Remove and return the entry at `fd` for [`close_files`], outside the
    /// table lock. Returns `None` when the descriptor was not open.
    pub(crate) fn take(&mut self, fd: u32) -> Option<ClosedFile> {
        let i = fd as usize;
        match self.slots.get_mut(i) {
            Some(slot @ Some(_)) => {
                let entry = slot.take();
                let description = self.descriptions[i].take();
                self.next_fd = self.next_fd.min(i);
                self.publish_fd(fd);
                entry.map(|entry| self.closed(entry, description))
            }
            _ => None,
        }
    }

    /// Whether a descriptor in this table refers to `ops`.
    pub(crate) fn contains_ops(&self, ops: &TcbArc<dyn narf_filesystem::FileOps>) -> bool {
        self.slots.iter().any(|slot| {
            slot.as_ref()
                .map(|entry| narf_lib::tcb_arena::TcbArc::ptr_eq(&entry.ops, ops))
                .unwrap_or(false)
        })
    }

    /// `close_range(first, last, flags)` — close every open fd in the
    /// inclusive range `[first, last]`. With `cloexec` set
    /// (CLOSE_RANGE_CLOEXEC) the fds are marked FD_CLOEXEC instead of
    /// being closed. Out-of-range bounds are clamped to the table. Returns
    /// the closed files for [`close_files`].
    pub fn close_range(&mut self, first: u32, last: u32, cloexec: bool) -> Vec<ClosedFile> {
        let mut closed = Vec::new();
        let lo = first as usize;
        if lo >= self.slots.len() {
            return closed;
        }
        let hi = (last as usize).min(self.slots.len() - 1);
        if hi < lo {
            return closed;
        }
        for i in lo..=hi {
            if self.slots[i].is_some() {
                if cloexec {
                    self.slots[i].as_mut().unwrap().flags |= FD_CLOEXEC;
                    self.publish_fd(i as u32);
                } else if let Some(file) = self.take(i as u32) {
                    closed.push(file);
                }
            }
        }
        closed
    }

    /// Take out every fd marked `FD_CLOEXEC` (the exec path). Returns the
    /// closed files for [`close_files`].
    pub fn close_cloexec_slots(&mut self) -> Vec<ClosedFile> {
        let mut closed = Vec::new();
        for i in 0..self.slots.len() {
            if self.slots[i]
                .as_ref()
                .is_some_and(|entry| entry.flags & FD_CLOEXEC != 0)
            {
                if let Some(file) = self.take(i as u32) {
                    closed.push(file);
                }
            }
        }
        closed
    }

    /// Borrow the entry at `fd` without removing it.
    pub fn get(&self, fd: u32) -> Option<&FdEntry> {
        self.slots.get(fd as usize).and_then(Option::as_ref)
    }

    /// Mutable borrow — used by Read/Write to advance the offset.
    pub fn get_mut(&mut self, fd: u32) -> Option<FdEntryMut<'_>> {
        let i = fd as usize;
        Some(FdEntryMut {
            fd,
            entry: self.slots.get_mut(i)?.as_mut()?,
            description: self.descriptions.get(i)?.as_ref()?,
            view: self.read_view.as_deref(),
        })
    }

    /// The OFD-lock owner identity behind `fd` — the description, not the
    /// descriptor. Two fds produced by `dup` share it, which is exactly why
    /// an OFD lock survives closing one of them.
    pub fn description_lock_owner(&self, fd: u32) -> Option<u64> {
        Some(self.descriptions.get(fd as usize)?.as_ref()?.lock_owner())
    }

    /// Slots this table has allocated — Linux's `fdtable::max_fds`, which
    /// `/proc/<pid>/status` reports as `FDSize`.
    ///
    /// This is a CAPACITY, not a count of open descriptors: a consumer
    /// that scans `0..FDSize` looking for open fds must not be told a
    /// number below the highest one in use, or it walks past live
    /// descriptors and concludes they are closed.
    pub fn fd_table_size(&self) -> u64 {
        self.slots.len() as u64
    }

    /// Snapshot the shared open-file-description position.
    pub fn offset(&self, fd: u32) -> Option<u64> {
        Some(
            self.descriptions
                .get(fd as usize)?
                .as_ref()?
                .state
                .lock()
                .offset,
        )
    }

    /// Set the shared open-file-description position.
    pub fn set_offset(&mut self, fd: u32, offset: u64) -> Option<()> {
        let i = fd as usize;
        let description = self.descriptions.get(i)?.as_ref()?;
        description.set_offset(offset);
        if let Some(entry) = self.slots.get_mut(i)?.as_mut() {
            entry.offset = offset;
        }
        Some(())
    }

    /// Snapshot the shared open-file-description status flags.
    pub fn status_flags(&self, fd: u32) -> Option<u32> {
        Some(self.descriptions.get(fd as usize)?.as_ref()?.status_flags())
    }

    /// Replace the shared open-file-description status flags.
    pub fn set_status_flags(&mut self, fd: u32, status_flags: u32) -> Option<()> {
        let i = fd as usize;
        let description = self.descriptions.get(i)?.as_ref()?;
        description.set_status_flags(status_flags);
        if let Some(entry) = self.slots.get_mut(i)?.as_mut() {
            entry.status_flags = status_flags;
        }
        Some(())
    }

    pub(crate) fn description(&self, fd: u32) -> Option<Description> {
        self.descriptions.get(fd as usize)?.as_ref().cloned()
    }
}

impl Default for FdTable {
    fn default() -> Self {
        Self::new()
    }
}

// ── Sharded per-task table ─────────────────────────────────────────

/// Each task owns a distinct binding, even when CLONE_FILES shares its inner
/// table. Syscall lookups clone the binding instead of writing the shared
/// table's reference count on every CPU. Isolate the binding's Arc counter
/// from other tasks' counters as well.
#[derive(Debug)]
#[repr(align(64))]
struct TableBinding {
    table: Arc<SharedTable>,
}

impl TableBinding {
    fn new(table: FdTable, task_id: u64) -> Self {
        Self {
            table: Arc::new(SharedTable::new(table, task_id)),
        }
    }
}

/// `TaskId.raw()` → the task's binding. Shard locks guard only the map;
/// operations retain a binding owner before releasing the shard lock, then
/// use the shared table's lock or RCU view. Fork installs an independent table.
type Tables = BTreeMap<u64, Arc<TableBinding>>;

/// A fresh fd table pre-populated with the three stdio slots routed to the
/// kernel console (stdin reads EOF until a real backing lands).
fn fresh_table() -> FdTable {
    let mut t = FdTable::new();
    let console: TcbArc<dyn FileOps> = TcbArc::new(ConsoleFile::new());
    for fd in 0..3u32 {
        t.set(
            fd,
            FdEntry {
                ops: console.clone(),
                offset: 0,
                flags: 0,
                status_flags: if fd == 0 { O_RDONLY } else { O_WRONLY },
            },
        );
        // `console_on_rootfs`: init's stdio is an open of `/dev/console`.
        if let Some(description) = t.description(fd) {
            names::bind(
                &description,
                &console,
                String::from("/dev/console"),
                names::OpenedOn::default(),
                false,
            );
        }
    }
    t
}

/// Number of fd-table shards (power of two). The fd table is consulted on
/// EVERY fd syscall (read/write/epoll resolve fd→FileOps via `with_table`),
/// keyed by task id. A single global lock there serialized all tasks — under
/// an 8-worker server every read/write/poll contended one lock (a hot
/// contributor to the 8-thread mt-echo lock-spin wedge). Sharding by task id
/// means distinct tasks almost never share a shard lock. Same idea as the
/// TCP `TCB_TABLE` / `CONN_INDEX` shards.
const TABLE_SHARDS: usize = 32;

/// Cache-line-isolated fd-map shard. `with_table` takes this lock on every fd
/// syscall, so packing adjacent shard lock words together would make unrelated
/// processes bounce one coherence line despite hashing to different maps.
#[repr(align(64))]
struct TableShard {
    tables: IrqSafeSpinLock<Tables>,
}

impl TableShard {
    const fn new() -> Self {
        Self {
            tables: IrqSafeSpinLock::new(BTreeMap::new()),
        }
    }
}

// Array stride must keep two independent shard locks off the same cache line.
const _: () = assert!(core::mem::size_of::<TableShard>() == 64);

#[inline]
fn table_shard(task_id: u64) -> usize {
    (task_id as usize) & (TABLE_SHARDS - 1)
}

/// The shard array is const-initialised to empty maps: there is NO
/// "store not yet initialised" state.
///
/// It used to be `Option<Tables>` seeded by an explicit `init()`, and every
/// accessor mapped the `None` to a silent failure — `with_table` returned
/// `None`, which `open_impl`'s directory branch reported as the generic `-1`
/// open failure rather than an errno. Because `init()` ran from
/// `boot_userspace_init` (x86_64 + `boot-init` only, and never in a
/// `kernel-test` boot), the whole fd layer was live only if some earlier
/// smoke happened to call `init()`/`__test_reset()` first. That made every
/// fd-using kernel test silently depend on link-section registration order:
/// `smoke_sandbox_root_swap_deep_path_resolves` failed on aarch64 with
/// `openat(/mrfs, O_PATH) failed` purely because a reordering moved the last
/// initialiser after it. `BTreeMap::new()` is `const`, so the uninitialised
/// state buys nothing — deleting it makes the failure unrepresentable.
static TABLES: [TableShard; TABLE_SHARDS] = [const { TableShard::new() }; TABLE_SHARDS];

/// Look up + run `op` against the table for `task_id`. Creates a
/// fresh table — pre-populated with stdio at fds 0/1/2 — on first
/// reference. Returns the closure's value.
///
/// Always `Some`. The `Option` is retained because ~240 call sites read it,
/// not because the lookup can fail.
pub fn with_table<R>(task_id: u64, op: impl FnOnce(&mut FdTable) -> R) -> Option<R> {
    // Get-or-create this task's binding under the shard lock, clone its Arc,
    // then DROP the shard lock before running `op` under the per-table lock.
    // This keeps the hot shard lock held only for the brief map lookup, and lets
    // CLONE_FILES siblings serialise on the table itself.
    let arc = {
        let mut map = TABLES[table_shard(task_id)].tables.lock();
        map.entry(task_id)
            .or_insert_with(|| Arc::new(TableBinding::new(fresh_table(), task_id)))
            .clone()
    };
    let mut table = arc.table.lock();
    Some(op(&mut table))
}

/// Resolve one descriptor through the shared table's RCU view. The returned
/// file and description are owned references; no read guard escapes this call.
pub(crate) fn lookup(task_id: u64, fd: u32) -> Option<ResolvedFd> {
    let table = {
        let mut map = TABLES[table_shard(task_id)].tables.lock();
        Arc::clone(
            map.entry(task_id)
                .or_insert_with(|| Arc::new(TableBinding::new(fresh_table(), task_id))),
        )
    };
    read_index::lookup(&table.table, fd)
}

/// [`with_table`] for an operation that may ALLOCATE a descriptor.
///
/// The task's RLIMIT_NOFILE is read and published to the table first, so the
/// allocation is bounded by the limit in force at this instant — a
/// `setrlimit` therefore applies to the very next fd-creating call, with no
/// table state to invalidate, and a table seeded before its task had rlimits
/// (the boot path installs stdio that way) picks the real limit up on first
/// use.
///
/// Kept separate from `with_table` deliberately. `with_table` is on the hot
/// path — every read, write, epoll and poll resolves fd → FileOps through it —
/// and refreshing the bound there would have put two global lock acquisitions
/// into every one of those syscalls to serve the handful that can allocate.
pub fn with_table_alloc<R>(task_id: u64, op: impl FnOnce(&mut FdTable) -> R) -> Option<R> {
    // Read the limit BEFORE taking the table lock: the lookup reaches into
    // the rlimit store, and nesting that under the table lock would fix a
    // lock order this module has no reason to impose.
    let limit = nofile_limit_for(task_id);
    with_table(task_id, |t| {
        t.set_nofile_limit(limit);
        op(t)
    })
}

/// `alloc_empty_file` for `count` files that a call is about to make, before it makes
/// anything: whether the memory cgroup of the task has room for them, and `-ENOMEM` if not.
/// Without a free descriptor this says yes, as [`install`] then has the errno for that,
/// which goes first.
#[must_use]
pub(crate) fn room_to_open(task_id: u64, count: u64) -> bool {
    narf_memory::kmem::charge_first(count * OPEN_FILE_BYTES) || !has_free_descriptor(task_id)
}

/// Have what `count` open files are charged for ready, before the lock of a table is taken.
/// The files are there by now, so that they are charged past a limit if there is no room.
/// Who can still fail asks [`room_to_open`] before.
fn room_for_files(count: u64) {
    let _ = narf_memory::kmem::charge_first(count * OPEN_FILE_BYTES);
}

/// Install `entry` in `task`'s table at the lowest free descriptor, honouring
/// the task's RLIMIT_NOFILE.
///
/// `None` is -EMFILE. This is the shape every fd-creating syscall wants —
/// `get_unused_fd_flags` + `fd_install` in one step — so handlers do not each
/// have to reach through [`with_table`] and flatten two layers of `Option`.
pub fn install(task_id: u64, entry: FdEntry) -> Option<u32> {
    room_for_files(1);
    with_table_alloc(task_id, |t| t.open(entry)).flatten()
}

/// An unpublished descriptor number reserved for one in-flight open.
///
/// Dropping the guard rolls the reservation back. Committing publishes the
/// supplied file at that exact number, preserving Linux's lowest-free rule
/// even when `CLONE_FILES` siblings allocate concurrently during path I/O.
#[must_use = "dropping an fd reservation releases it without publishing a file"]
pub(crate) struct FdReservation {
    task_id: u64,
    fd: u32,
    active: bool,
    landlock_denied: u32,
    writer: Option<TcbArc<WriteCount>>,
    unnotified: bool,
    // Like the file allocated before fd_install in Linux, this is private to
    // the reservation until the FileOps and open-time metadata are known.
    storage: Option<Arc<MaybeUninit<OpenFileDescription>>>,
    kept: Option<Arc<KeptFile>>,
}

/// Where the file goes that a kernel-internal open opened ([`reserve_kept`]).
pub(crate) type KeptFile = IrqSafeSpinLock<Option<FdEntry>>;

impl FdReservation {
    /// `do_dentry_open`: the file `ops` on the superblock `active` is being opened
    /// for writing ([`get_write_access`]).
    pub(crate) fn get_write_access(
        &mut self,
        ops: &TcbArc<dyn FileOps>,
        active: Option<TcbArc<SuperActive>>,
    ) -> Result<(), i64> {
        self.writer = get_write_access(ops, active.as_deref())?;
        Ok(())
    }

    /// The file to be installed is one that Landlock does not allow these
    /// rights on ([`OpenFileDescription::landlock_denies`]).
    pub(crate) fn deny_landlock(&mut self, rights: u32) {
        self.landlock_denied = rights;
    }

    /// The file to be installed is one that nobody is told of
    /// ([`OpenFileDescription::is_unnotified`]).
    pub(crate) fn set_unnotified(&mut self) {
        self.unnotified = true;
    }

    /// The reserved descriptor number, for ioctls that copy it out to the
    /// caller before `fd_install` (Linux `sync_file_ioctl_merge`,
    /// `dma_buf_export_sync_file`).
    pub(crate) fn fd(&self) -> u32 {
        self.fd
    }

    /// `None`: the file did not get the number. So it is for one that is kept
    /// ([`reserve_kept`]).
    pub(crate) fn install(mut self, entry: FdEntry) -> Option<u32> {
        if let Some(kept) = &self.kept {
            *kept.lock() = Some(entry);
            return None;
        }
        // No driver callback under the table lock. An unpublished description
        // cannot send a close event if the reservation has been withdrawn.
        let mut storage = self.storage.take()?;
        Arc::get_mut(&mut storage)?.write(FdTable::description_state(
            &entry,
            self.landlock_denied,
            self.writer.take(),
            true,
        ));
        // SAFETY: the unique Arc was fully initialized immediately above. No
        // reference to the uninitialized allocation has ever been published.
        let description = unsafe { storage.assume_init() };
        // Return a rejected pair through the guard so its last references and
        // write count are released outside the table lock.
        with_table(self.task_id, |table| {
            table.install_reserved(self.fd, entry, description, self.unnotified)
        })?
        .ok()?;
        self.active = false;
        Some(self.fd)
    }
}

impl Drop for FdReservation {
    fn drop(&mut self) {
        if self.active {
            let _ = with_table(self.task_id, |table| table.release_reserved(&[self.fd]));
        }
    }
}

/// Reserve the number and the backing storage before an open can have side effects.
/// Callers with a single descriptor-exhaustion error use this form.
pub(crate) fn reserve(task_id: u64) -> Option<FdReservation> {
    reserve_checked(task_id).ok()
}

/// Driver ioctls distinguish descriptor exhaustion from allocation failure.
pub(crate) fn reserve_checked(task_id: u64) -> Result<FdReservation, FsError> {
    let mut reservation = reserve_number(task_id)?;
    // SYNC_IOC_MERGE can run inside a driver domain. Only the allocation goes
    // in shared memory, after the table lock and before any user copyout.
    // On failure the guard releases its number.
    reservation.storage = Some(
        with_shared_alloc(Arc::<OpenFileDescription>::try_new_uninit)
            .map_err(|_| FsError::OutOfMemory)?,
    );
    Ok(reservation)
}

fn reserve_number(task_id: u64) -> Result<FdReservation, FsError> {
    let fd = with_table_alloc(task_id, FdTable::reserve_fd).ok_or(FsError::TooManyOpenFiles)??;
    Ok(FdReservation {
        task_id,
        fd,
        active: true,
        landlock_denied: 0,
        writer: None,
        unnotified: false,
        storage: None,
        kept: None,
    })
}

/// [`reserve`] for an open whose file is for the kernel alone (`filp_open`): it
/// goes to the second of the two and never has a descriptor, so that no thread
/// can put another one in its place.
pub(crate) fn reserve_kept(task_id: u64) -> Option<(FdReservation, Arc<KeptFile>)> {
    let kept = Arc::new(KeptFile::new(None));
    let mut reservation = reserve_number(task_id).ok()?;
    reservation.kept = Some(Arc::clone(&kept));
    Some((reservation, kept))
}

/// Install two descriptors that must both exist, or neither.
///
/// `fs/pipe.c::__do_pipe_flags` allocates the read end, then the write end,
/// and if the second allocation fails it does `put_unused_fd(fdr)` before
/// returning the error. That rollback is the whole contract: a `pipe(2)` that
/// reports -EMFILE must not have consumed a descriptor on its way out, or a
/// caller that frees a slot and retries loses one more slot every attempt and
/// never recovers.
///
/// `None` is -EMFILE, with the table exactly as it was.
pub fn install_pair(task_id: u64, first: FdEntry, second: FdEntry) -> Option<(u32, u32)> {
    room_for_files(2);
    with_table_alloc(task_id, |t| {
        let a = t.open(first)?;
        match t.open(second) {
            Some(b) => Some((a, b)),
            None => {
                t.close(a);
                None
            }
        }
    })
    .flatten()
}

/// Whether `task` could allocate a descriptor right now. See
/// [`FdTable::can_allocate`]; the limit is refreshed as for any allocation.
pub fn has_free_descriptor(task_id: u64) -> bool {
    with_table_alloc(task_id, |t| t.can_allocate()).unwrap_or(false)
}

/// As [`install`], but at the lowest free descriptor at or above `min`.
/// Backs `fcntl(F_DUPFD)`-shaped allocation.
pub fn install_at_least(task_id: u64, entry: FdEntry, min: u32) -> Option<u32> {
    room_for_files(1);
    with_table_alloc(task_id, |t| t.open_at_least(entry, min)).flatten()
}

/// Hook supplying a task's RLIMIT_NOFILE soft limit. The rlimit store lives
/// in the syscall layer, above this module, so it is injected rather than
/// reached for — the same shape as the task-id lookup.
type NofileLimitFn = fn(u64) -> u64;
static NOFILE_LIMIT_LOOKUP: core::sync::atomic::AtomicUsize =
    core::sync::atomic::AtomicUsize::new(0);

/// Install the RLIMIT_NOFILE lookup. Until this is called every table is
/// unbounded, which is what the early-boot seeding path needs.
pub fn install_nofile_limit_lookup(f: NofileLimitFn) {
    NOFILE_LIMIT_LOOKUP.store(f as usize, Ordering::Release);
}

/// Drop the lookup again. Test-only: the kernel-test harness rebuilds global
/// state between cases and must not inherit another case's limit.
pub fn __test_clear_nofile_limit_lookup() {
    NOFILE_LIMIT_LOOKUP.store(0, Ordering::Release);
}

fn nofile_limit_for(task_id: u64) -> u64 {
    let raw = NOFILE_LIMIT_LOOKUP.load(Ordering::Acquire);
    if raw == 0 {
        u64::MAX
    } else {
        // SAFETY: the only non-zero value published above is a `NofileLimitFn`
        // and function pointers remain valid for the kernel image's lifetime.
        let lookup: NofileLimitFn = unsafe { core::mem::transmute(raw) };
        lookup(task_id)
    }
}

/// Non-blocking [`with_table`]: takes the shard + table locks with `try_lock`
/// and returns `None` the instant either is contended, instead of spinning.
///
/// Two callers need this rather than [`with_table`]:
///   1. Code running in the timer trap, which can interrupt a CPU already
///      holding either lock — blocking there deadlocks the machine under
///      observation.
///   2. `/proc` introspection of a task's own fd table. `proc_task_info`
///      (via `/proc/<pid>/{stat,status,…}` `owners()`/`task_info`) reads the
///      table's size, but a stat-family syscall may already hold that exact
///      per-task lock (threads share one table `Arc`); a blocking re-acquire
///      self-deadlocks with IF=0. A `try_lock` that falls back on contention
///      mirrors Linux reading `fdtable::max_fds` locklessly under RCU.
///
/// Also, unlike [`with_table`], this NEVER creates a table: a reader that
/// materialises the thing it is inspecting is not a reader.
pub fn try_with_table<R>(task_id: u64, op: impl FnOnce(&mut FdTable) -> R) -> Option<R> {
    let arc = {
        let map = TABLES[table_shard(task_id)].tables.try_lock()?;
        map.get(&task_id)?.clone()
    };
    let mut table = arc.table.try_lock()?;
    Some(op(&mut table))
}

/// The fd numbers currently open for `task_id`, ascending. Returns an
/// empty vec if the task has no table yet. Backs `/proc/<pid>/fd`.
pub fn open_fds(task_id: u64) -> Vec<u32> {
    with_table(task_id, |t| t.open_fd_numbers()).unwrap_or_default()
}

/// Per-tty backing. Reads drain the input ring; writes go to the
/// kernel console via `narf_console::Writer`. Each `ConsoleFile`
/// instance owns its own foreground process group, so once `/dev/pts`
/// lands a per-PTY TIOCSPGRP write only affects that one tty.
///
/// The stdio fast-path (fd 0/1/2 sharing one `TcbArc<ConsoleFile>`) still
/// shares fg_pgrp across the three slots — that matches POSIX: stdio
/// inherits from the controlling tty, so tcsetpgrp on fd 0 is visible
/// on fd 1/2 of the same shell.
/// The kernel-ABI `struct termios` is 36 bytes (`NCCS = 19`): four 32-bit
/// flags (16) + `c_line` (1) + `c_cc[19]` (19). This is what the TCGETS/
/// TCSETS ioctls read/write — NOT libc's userspace `struct termios` (60
/// bytes, `NCCS = 32` + `c_ispeed`/`c_ospeed`). glibc's tcgetattr/tcsetattr
/// pass a 36-byte `__kernel_termios` and convert; writing 60 bytes to that
/// buffer overruns the caller's stack by 24 bytes (clobbering its stack
/// canary → SIGABRT in systemd's isatty() during log setup). musl happens
/// to pass a 60-byte buffer so it tolerated the old behaviour. NARF's
/// internal termios is a 60-byte buffer in the libc layout; its first 36
/// bytes are exactly the kernel struct (the speeds live at offset 52+).
const KERNEL_TERMIOS_LEN: usize = 36;

/// Read a kernel `struct termios` (36 bytes) from a user pointer,
/// zero-extended into NARF's 60-byte internal buffer. A bad pointer is
/// `EFAULT`.
unsafe fn read_user_termios(uptr: u64) -> Result<[u8; 60], FsError> {
    let mut out = [0u8; 60];
    // SAFETY: ioctl syscall context; `copy_from_user` checks the range and
    // survives a fault.
    unsafe { crate::handlers::copy_from_user(&mut out[..KERNEL_TERMIOS_LEN], uptr) }
        .map_err(|_| FsError::BadAddress)?;
    Ok(out)
}

/// Write a kernel `struct termios` (the first 36 bytes of NARF's 60-byte
/// internal buffer) to a user pointer.
unsafe fn write_user_termios(uptr: u64, src: [u8; 60]) -> Result<(), FsError> {
    // SAFETY: as in `read_user_termios`.
    unsafe { crate::handlers::copy_to_user(uptr, &src[..KERNEL_TERMIOS_LEN]) }
        .map_err(|_| FsError::BadAddress)
}

/// Kernel `struct termios2` length: the 36-byte `termios` + `c_ispeed`/
/// `c_ospeed`. glibc's `tcgetattr`/`tcsetattr` use TCGETS2/TCSETS2 on Linux.
const KERNEL_TERMIOS2_LEN: usize = 44;
/// Fixed baud reported in TCGETS2's `c_ispeed`/`c_ospeed` for the virtual
/// console (no real line rate); tcgetattr only needs a consistent value.
const TERMIOS2_BAUD: u32 = 38400;

/// Read a kernel `struct termios2` (44 bytes); keep the 36-byte `termios`
/// part in NARF's 60-byte internal buffer (speeds are meaningless for a
/// virtual console).
unsafe fn read_user_termios2(uptr: u64) -> Result<[u8; 60], FsError> {
    let mut k = [0u8; KERNEL_TERMIOS2_LEN];
    // SAFETY: as in `read_user_termios`.
    unsafe { crate::handlers::copy_from_user(&mut k, uptr) }.map_err(|_| FsError::BadAddress)?;
    let mut out = [0u8; 60];
    out[..KERNEL_TERMIOS_LEN].copy_from_slice(&k[..KERNEL_TERMIOS_LEN]);
    Ok(out)
}

/// Write a kernel `struct termios2` (44 bytes): the 36-byte `termios` (first
/// 36 bytes of the internal buffer) + `c_ispeed`/`c_ospeed`.
unsafe fn write_user_termios2(uptr: u64, src: [u8; 60]) -> Result<(), FsError> {
    let mut k = [0u8; KERNEL_TERMIOS2_LEN];
    k[..KERNEL_TERMIOS_LEN].copy_from_slice(&src[..KERNEL_TERMIOS_LEN]);
    k[36..40].copy_from_slice(&TERMIOS2_BAUD.to_ne_bytes());
    k[40..44].copy_from_slice(&TERMIOS2_BAUD.to_ne_bytes());
    // SAFETY: as in `read_user_termios`.
    unsafe { crate::handlers::copy_to_user(uptr, &k) }.map_err(|_| FsError::BadAddress)
}

/// The boot console behind fd 0/1/2: `/dev/console` as it was at boot, i.e. the
/// tty the kernel command line's last `console=` names (`ttyS0` or a VT; VT 1
/// for `tty0`), whatever VT is in the foreground later. Stateless:
/// that tty's terminal attributes (termios, winsize) and job-control
/// foreground pgrp live in its `narf_filesystem::console_tty` port, shared
/// with `/dev/console` (`DevConsole`) and the port's own node. A `tcsetpgrp`
/// on fd 0 is therefore visible to the shell reading `/dev/console` and vice
/// versa.
pub struct ConsoleFile;

/// Whether a console read parked on tty `tty_id` should wake and re-run:
/// that tty has input a read would consume (completed line-discipline input
/// or bytes still queued by its device), or was hung up since it had been
/// `hangups` times. An unknown id falls back to any console input.
pub fn console_input_ready(tty_id: u32, hangups: u32) -> bool {
    match narf_filesystem::console_tty::port_by_id(tty_id) {
        Some(port) => port.hangups() != hangups || port.readable_bytes() > 0,
        None => narf_input::pending_input() > 0,
    }
}

/// The tty behind fd 0/1/2.
fn console_port() -> &'static narf_filesystem::console_tty::TtyPort {
    narf_filesystem::console_tty::boot_console()
}

/// `/dev/console`'s device number, `MKDEV(TTYAUX_MAJOR, 1)` in Linux's
/// `new_encode_dev` form.
const CONSOLE_RDEV: u64 = (5 << 8) | 1;

impl ConsoleFile {
    pub const fn new() -> Self {
        Self
    }
}

impl Default for ConsoleFile {
    fn default() -> Self {
        Self::new()
    }
}

impl core::fmt::Debug for ConsoleFile {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ConsoleFile").finish()
    }
}

// ── Terminal ioctl numbers (Linux ABI) ─────────────────────────────
//
// The console serves as the system tty. Real userspace (ls, bash,
// vi, less) probes these to decide whether stdout is a terminal,
// what dimensions to draw to, and how many bytes are waiting to be
// read. Returning a sensible default for each is enough to unblock
// every "is this a tty" code path; the actual values can stay
// 80x24/0/etc. until a real tty driver lands.

/// `ioctl(fd, TCGETS, &termios)` — read termios state. musl's
/// `isatty(fd)` calls `tcgetattr(fd, ...)` → `ioctl(fd, TCGETS, ...)`
/// and treats success as "this fd is a tty". Without it, libc
/// thinks stdio isn't a tty → switches to block-buffered mode →
/// `puts` / `printf` output never flushes on \n and a short-lived
/// program (busybox pwd, uname, etc.) exits before fflush runs.
pub const TCGETS: u32 = 0x5401;
/// `ioctl(fd, TCSETS, &termios)` — set terminal attributes (immediate).
pub const TCSETS: u32 = 0x5402;
/// `ioctl(fd, TCSETSW, &termios)` — set terminal attributes (drain output).
pub const TCSETSW: u32 = 0x5403;
/// `ioctl(fd, TCSETSF, &termios)` — set terminal attributes (drain + flush).
pub const TCSETSF: u32 = 0x5404;
/// `ioctl(fd, TCGETS2, &termios2)` — modern glibc `tcgetattr` uses this,
/// NOT TCGETS. Without it `isatty`/`tcgetattr` on fd 0/1/2 fails and systemd
/// disables console logging (see the DevConsole note).
pub const TCGETS2: u32 = 0x802c542a;
/// `ioctl(fd, TCSETS2/TCSETSW2/TCSETSF2, &termios2)` — glibc `tcsetattr`.
pub const TCSETS2: u32 = 0x402c542b;
pub const TCSETSW2: u32 = 0x402c542c;
pub const TCSETSF2: u32 = 0x402c542d;
/// `ioctl(fd, TIOCSCTTY, 0)` — make this the caller's controlling tty.
pub const TIOCSCTTY: u32 = 0x540E;
/// `ioctl(fd, TIOCNOTTY, 0)` — give up this controlling tty. `login`
/// drops a leftover session's ctty before claiming the console itself.
pub const TIOCNOTTY: u32 = 0x5422;
/// `ioctl(fd, TIOCGSID, &pid_t)` — session id of the tty's session leader
/// (`tcgetsid(3)`). getty/login read it back to confirm the ctty is theirs.
pub const TIOCGSID: u32 = 0x5429;
/// `ioctl(fd, TCSBRK, int)` — drain output, optionally send a BREAK.
/// The console has no hardware BREAK; drain is a no-op, so this succeeds.
pub const TCSBRK: u32 = 0x5409;
/// `ioctl(fd, TCXONC, int)` — suspend/resume output (tcflow).
pub const TCXONC: u32 = 0x540A;
/// `ioctl(fd, TCFLSH, int)` — flush pending input/output (tcflush).
/// Output is unbuffered, so only the input has anything to flush.
pub const TCFLSH: u32 = 0x540B;
/// `ioctl(fd, TIOCGWINSZ, &winsize)` — query window dimensions.
pub const TIOCGWINSZ: u32 = 0x5413;
/// `ioctl(fd, TIOCSWINSZ, &winsize)` — set window dimensions.
pub const TIOCSWINSZ: u32 = 0x5414;
/// `ioctl(fd, FIONREAD, &i32)` — bytes immediately readable.
pub const FIONREAD: u32 = 0x541B;
/// `ioctl(fd, TIOCGPGRP, &pid_t)` — foreground process group.
pub const TIOCGPGRP: u32 = 0x540F;
/// `ioctl(fd, TIOCSPGRP, &pid_t)` — set foreground process group.
pub const TIOCSPGRP: u32 = 0x5410;
/// `ioctl(fd, KDGKBMODE, &int)` — query the keyboard translation mode.
pub const KDGKBMODE: u32 = 0x4B44;
/// `ioctl(fd, KDSKBMODE, int)` — set the keyboard translation mode.
/// Validated and stored per VT (`narf_filesystem::vt`).
pub const KDSKBMODE: u32 = 0x4B45;
/// `ioctl(fd, KDSIGACCEPT, int)` — nominate the signal delivered on the
/// magic "keyboard request" (kbrequest), the `KeyboardSignal` of a key map.
/// systemd-PID-1 arms this on `/dev/console` during early init.
pub const KDSIGACCEPT: u32 = 0x4B4E;
/// `ioctl(fd, KDGETMODE, &int)` — query the VT graphics/text mode. agetty
/// on a Linux VT probes this.
pub const KDGETMODE: u32 = 0x4B3B;
/// `ioctl(fd, VT_OPENQRY, &int)` — first free VT index, forwarded to the
/// VT layer like the other VT ioctls on this fd (see `ConsoleFile::ioctl`).
pub const VT_OPENQRY: u32 = 0x5600;
/// `ioctl(fd, VT_GETMODE, &vt_mode)` — current VT switching mode.
pub const VT_GETMODE: u32 = 0x5601;
/// `ioctl(fd, VT_SETMODE, &vt_mode)` — install the VT switching mode.
pub const VT_SETMODE: u32 = 0x5602;
/// `ioctl(fd, VT_GETSTATE, &vt_stat)` — active-VT state.
pub const VT_GETSTATE: u32 = 0x5603;
/// `ioctl(fd, VT_RELDISP, arg)` — acknowledge a VT switch release/acquire.
pub const VT_RELDISP: u32 = 0x5605;
/// `ioctl(fd, VT_ACTIVATE, vtnum)` — switch to VT `vtnum`.
pub const VT_ACTIVATE: u32 = 0x5606;
/// `ioctl(fd, VT_WAITACTIVE, vtnum)` — block until VT `vtnum` is active.
pub const VT_WAITACTIVE: u32 = 0x5607;

/// POSIX `struct winsize` — row/col + pixel hints. Pixel fields
/// stay zero (we don't model a pixel-aware terminal).
#[repr(C)]
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct Winsize {
    pub ws_row: u16,
    pub ws_col: u16,
    pub ws_xpixel: u16,
    pub ws_ypixel: u16,
}

/// Query the console window size: that of its `console_tty` port, which
/// `/dev/console` shares, so a TIOCSWINSZ through either is visible to both. A
/// VT's follows the framebuffer console's text grid.
pub fn console_winsize() -> Winsize {
    let ws = console_port().winsize();
    Winsize {
        ws_row: ws.rows,
        ws_col: ws.cols,
        ws_xpixel: ws.xpixel,
        ws_ypixel: ws.ypixel,
    }
}

/// Set the console window size (TIOCSWINSZ); SIGWINCH to the foreground
/// process group when it changed.
pub fn set_console_winsize(ws: Winsize) -> Result<(), FsError> {
    let size = narf_filesystem::devfs_pty::WinSize {
        rows: ws.ws_row,
        cols: ws.ws_col,
        xpixel: ws.ws_xpixel,
        ypixel: ws.ws_ypixel,
    };
    narf_filesystem::console_tty::set_winsize(console_port(), size)
}

/// Reset terminal state — test hook. The console's foreground pgrp +
/// termios + line discipline are singleton state in `console_tty` now, so
/// clear them too (a leaked fg_pgrp would perturb later job-control tests).
#[doc(hidden)]
pub fn __test_reset_tty() {
    narf_filesystem::console_tty::__test_reset_cooked();
}

impl FileOps for ConsoleFile {
    fn as_any(&self) -> Option<&dyn core::any::Any> {
        Some(self)
    }

    /// init's fds 0/1/2 are, on Linux, `console_on_rootfs`'s open of
    /// `/dev/console` (TTYAUX_MAJOR 5, minor 1): report that node's
    /// `st_rdev` and devfs inode so `ttyname`, which matches `/proc/self/fd/N`
    /// against a `stat` of the named node, finds `/dev/console`.
    fn rdev(&self) -> u64 {
        CONSOLE_RDEV
    }

    fn ino(&self) -> u64 {
        narf_filesystem::devfs::char_device_inode(CONSOLE_RDEV)
    }

    fn read<'a>(&'a self, _offset: u64, buf: &'a mut [u8]) -> FsFuture<'a, usize> {
        // Route through the single shared console line discipline
        // (`narf_filesystem::console_tty`), the same path /dev/console
        // uses. It owns the termios + cooked/raw mode and drains both
        // input rings (serial bytes + translated keys), so fd 0 and
        // /dev/console see one console with one termios. Cooked mode
        // (the default) returns whole lines with echo + backspace;
        // a program that TCSETSes raw gets byte-at-a-time.
        let got = console_port().read(buf);
        Box::pin(async move { got.ok_or(narf_filesystem::FsError::WouldBlock) })
    }
    /// Block an empty console read on the input waker (woken by the
    /// serial/keyboard IRQ) instead of returning a spurious 0. This is what
    /// lets an interactive shell `read(stdin)` truly sleep until a keystroke
    /// rather than busy-poll. sys_read parks via the `console_read_pending`
    /// path when this is true and the fd is blocking. Delegates to the
    /// shared discipline: park while no completed line/byte is buffered.
    fn block_on_input(&self) -> bool {
        console_port().block_on_input()
    }
    fn write<'a>(&'a self, _offset: u64, buf: &'a [u8]) -> FsFuture<'a, usize> {
        // fd 0/1/2 of the boot console are `/dev/console`, so a TIOCCONS
        // redirect applies to them too (`redirected_tty_write`).
        if let Some(target) = narf_filesystem::console_tty::redirect() {
            return Box::pin(async move { target.write(0, buf).await });
        }
        if console_port().output_stopped() && !buf.is_empty() {
            return Box::pin(async { Err(FsError::WouldBlock) });
        }
        // The tty write path of the console's port: OPOST, then that tty's
        // device (the UART for `ttyS0`, the framebuffer console for the VT).
        // Eagerly write: the future just reports the count.
        let n = console_port().write_user(buf);
        Box::pin(async move { Ok(n) })
    }
    /// fds 0/1/2 are the boot console — a TTY, so they must `fstat` as
    /// `S_IFCHR`, exactly as `/dev/console` does. Reporting `S_IFREG`
    /// here is not cosmetic: GNU coreutils switches `cat` from a
    /// read/write loop to `copy_file_range(2)` when *both* ends stat as
    /// regular files, so a "regular file" stdout sent every `cat` in a
    /// glibc distro down the in-kernel copy path with a char device on
    /// the other end. Anything else that branches on `S_ISREG(stdout)`
    /// (shells deciding on buffering, `less`, `tee`) was mislead too.
    fn stat(&self) -> Stat {
        Stat {
            size: 0,
            blocks: 0,
            mode: Mode {
                file_type: narf_filesystem::FileType::Special,
                perms: 0o620,
            },
            mtime_cycles: 0,
        }
    }
    /// `poll(2)` readiness — POLLIN only when at least one ASCII
    /// byte is queued in the input ring, POLLOUT unless the output is
    /// stopped (`^S`, `TCOOFF`). Returning POLLIN
    /// unconditionally — the default — breaks interactive shells:
    /// busybox sh's read-loop does `poll(stdin, POLLIN, -1)`,
    /// reads zero bytes when the ring is empty, interprets that
    /// as EOF and exits the moment the user gets to a prompt.
    fn poll_readiness(&self) -> u32 {
        console_port().poll_mask()
    }
    /// `n_tty_poll`: queue on the console's input wait queue, then recompute.
    fn arm_readiness(
        &self,
        id: u64,
        interest: u32,
        waker: &core::task::Waker,
    ) -> Option<core::task::Poll<u32>> {
        console_port().arm_input(id, interest, waker, || self.poll_readiness())
    }
    fn arm_readiness_persistent(
        &self,
        id: u64,
        interest: u32,
        waker: &core::task::Waker,
    ) -> Option<u32> {
        console_port().arm_input_persistent(id, interest, waker, || self.poll_readiness())
    }
    fn disarm_readiness(&self, id: u64) -> bool {
        console_port().disarm_input(id)
    }
    /// See `DevConsole::poll_requires_rescan`.
    fn poll_requires_rescan(&self) -> bool {
        console_port().input_unnotified()
    }
    /// Job control: the boot console's stable tty id.
    fn tty_id(&self) -> Option<u32> {
        Some(console_port().tty_id())
    }
    /// Job control: the console's (singleton) foreground process group.
    fn tty_fg_pgrp(&self) -> Option<u64> {
        Some(console_port().fg_pgrp())
    }
    fn tty_acquire_controlling(&self, arg: usize, readable: bool) -> Result<bool, FsError> {
        narf_filesystem::console_tty::tiocsctty(console_port(), arg, readable)?;
        Ok(true)
    }
    fn tty_write_lock(&self) -> Option<narf_filesystem::devfs_pty::PtyWriter<'_>> {
        console_port().write_lock()
    }
    fn tty_redirect(&self) -> Option<TcbArc<dyn FileOps>> {
        narf_filesystem::console_tty::redirect()
    }
    /// Job control: TOSTOP from the shared console termios.
    fn tty_tostop(&self) -> bool {
        console_port().tostop()
    }
    /// The waits of `/dev/console` sleep here too.
    /// Explicit FRAME declaration: console/tty state is shared FRAME core. Retained
    /// allocations are shared-heap and FRAME-reachable from
    /// every scope; see `ioctl_domain` module docs.
    fn ioctl_domain(&self) -> narf_lib::id::DomainId {
        narf_lib::id::DomainId::FRAME
    }
    fn ioctl_user<'a>(
        &'a self,
        cmd: u32,
        arg: u64,
        _context: &'a dyn narf_filesystem::IoctlContext,
    ) -> FsFuture<'a, u64> {
        match narf_filesystem::console_tty::wait_ioctl(console_port(), cmd, arg) {
            Some(wait) => wait,
            None => Box::pin(async move { self.ioctl(cmd, arg as usize) }),
        }
    }
    fn ioctl(&self, cmd: u32, arg: usize) -> Result<u64, FsError> {
        // Terminal ioctls. All return Ok(0) on success; any
        // user-pointer fault is FsError::BadAddress (EFAULT).
        match cmd {
            TCGETS => {
                // Return the current termios from the shared console_tty
                // (cooked default until a program TCSETS its own), so
                // isatty(0) succeeds AND an interactive shell sees a real
                // cooked tty (ICANON|ECHO). The discipline now enforces it.
                let raw = console_port().termios();
                // SAFETY: `arg` is the user `struct termios *` from ioctl;
                // write_user_termios range-checks it and survives a fault.
                unsafe { write_user_termios(arg as u64, raw)? };
                Ok(0)
            }
            TCSETS | TCSETSW | TCSETSF => {
                // Round-trip the caller's termios into the shared state so
                // a program can switch raw/cooked; the console_tty line
                // discipline reads these flags on the next read (what
                // vi/less/readline rely on). Visible to TCGETS on fd 1/2
                // and /dev/console alike.
                // SAFETY: `arg` is the validated user `struct termios *`.
                let raw = unsafe { read_user_termios(arg as u64)? };
                if cmd == TCSETSF {
                    console_port().flush_input();
                }
                console_port().set_termios(raw);
                Ok(0)
            }
            TCGETS2 => {
                let raw = console_port().termios();
                // SAFETY: `arg` is the user `struct termios2 *` from ioctl.
                unsafe { write_user_termios2(arg as u64, raw)? };
                Ok(0)
            }
            TCSETS2 | TCSETSW2 | TCSETSF2 => {
                // SAFETY: `arg` is the validated user `struct termios2 *`.
                let raw = unsafe { read_user_termios2(arg as u64)? };
                if cmd == TCSETSF2 {
                    console_port().flush_input();
                }
                console_port().set_termios(raw);
                Ok(0)
            }
            TIOCSCTTY => {
                // Make the boot console the caller's controlling terminal.
                // Needed after setsid() (which detaches): a getty/login that
                // claims the console as its session's ctty records it here so
                // the job-control SIGTTIN/SIGTTOU check recognises it.
                narf_filesystem::console_tty::tiocsctty(console_port(), arg, true)?;
                Ok(0)
            }
            TIOCNOTTY => {
                // Give up the controlling terminal (tcsetsid teardown /
                // login's pre-claim reset). Mark the caller detached so a
                // later open/TIOCSCTTY re-acquires cleanly.
                narf_filesystem::console_tty::tiocnotty(console_port())?;
                Ok(0)
            }
            TIOCGSID => {
                // tcgetsid(3): session id of the tty's session. NARF's
                // console is the session leader's ctty, so report the
                // caller's session id (visible-pid space).
                let sid = crate::handlers::current_task_sid_user() as i32;
                let bytes = sid.to_le_bytes();
                // SAFETY: `copy_to_user` validates `arg` through the SMAP
                // window; the length is the fixed 4-byte `pid_t` encoding.
                if unsafe { crate::handlers::copy_to_user(arg as u64, &bytes) }.is_err() {
                    return Err(FsError::BadAddress);
                }
                Ok(0)
            }
            TCSBRK => {
                // Output is unbuffered and there is no hardware BREAK on
                // the singleton console, so drain has nothing to do —
                // succeed so a program that flushes on mode changes
                // (readline, agetty) proceeds. Linux accepts any TCSBRK
                // argument (0 sends BREAK, nonzero drains).
                Ok(0)
            }
            TCFLSH => {
                // `drivers/tty/tty_ioctl.c::__tty_perform_flush`: the
                // argument is TCIFLUSH(0)/TCOFLUSH(1)/TCIOFLUSH(2);
                // anything else is -EINVAL, as the pty path already
                // reports. Accepting any value told tcflush callers a
                // malformed queue selector had flushed something.
                if arg > 2 {
                    return Err(FsError::InvalidData);
                }
                if arg != 1 {
                    console_port().flush_input();
                }
                Ok(0)
            }
            TCXONC => console_port().flow_control(arg),
            TIOCGWINSZ => {
                let ws = console_winsize();
                // SAFETY: `Winsize` is a `repr(C)` POD of four `u16` (8 bytes)
                // with no padding, so its layout matches `[u8; 8]` exactly.
                // SAFETY: Valid memory or trusted environment
                let bytes: [u8; 8] = unsafe { core::mem::transmute(ws) };
                // SAFETY: `copy_to_user` validates `arg` as a user address
                // through the SMAP window; the length is the fixed 8-byte
                // `bytes` buffer holding the serialized `struct winsize`.
                // SAFETY: Valid memory or trusted environment
                if unsafe { crate::handlers::copy_to_user(arg as u64, &bytes) }.is_err() {
                    return Err(FsError::BadAddress);
                }
                Ok(0)
            }
            TIOCSWINSZ => {
                let mut bytes = [0u8; 8];
                // SAFETY: `copy_from_user` validates `arg` as a user address
                // through the SMAP window; the length is the fixed 8-byte
                // `bytes` buffer that receives the serialized `struct winsize`.
                // SAFETY: Valid memory or trusted environment
                if unsafe { crate::handlers::copy_from_user(&mut bytes, arg as u64) }.is_err() {
                    return Err(FsError::BadAddress);
                }
                // SAFETY: `Winsize` is a `repr(C)` POD of four `u16` (8 bytes)
                // with no padding and every bit pattern valid, so the
                // round-trip from `[u8; 8]` is sound.
                // SAFETY: Valid memory or trusted environment
                let ws: Winsize = unsafe { core::mem::transmute(bytes) };
                set_console_winsize(ws)?;
                Ok(0)
            }
            FIONREAD => {
                // Best-effort: bytes immediately readable through the
                // shared discipline (completed lines + queued raw input).
                let n: i32 = console_port().readable_bytes() as i32;
                let bytes = n.to_le_bytes();
                // SAFETY: `copy_to_user` validates `arg` as a user address
                // through the SMAP window; the length is the fixed 4-byte
                // little-endian encoding of the `i32` pending-byte count.
                // SAFETY: Valid memory or trusted environment
                if unsafe { crate::handlers::copy_to_user(arg as u64, &bytes) }.is_err() {
                    return Err(FsError::BadAddress);
                }
                Ok(0)
            }
            TIOCGPGRP => {
                // pid_t = i32 on Linux x86_64.
                //
                // POSIX `tcgetpgrp(3)` returns the foreground process
                // group ID of the controlling terminal. NARF boots
                // straight into a single console without going through
                // a getty/login that would `setsid` + `TIOCSCTTY` +
                // `tcsetpgrp` — so the first caller to ask for the
                // foreground pgid arrives with `fg_pgrp == 0`. Return
                // a real pgid in that case by auto-installing the
                // caller's pgrp, mirroring how a session leader
                // implicitly acquires the controlling tty.
                //
                // Without this, busybox `sh`'s job-control init loop
                // (`while tcgetpgrp(0) != getpgrp() { raise(SIGTTIN); }`)
                // spins forever because tcgetpgrp returns 0 and
                // getpgrp returns the shell's tid.
                // fg_pgrp is kept in task-id space internally; report it
                // to userspace in the visible-pid space getpid/getpgrp use.
                let pgrp = crate::handlers::pgid_to_user(
                    console_port().fg_pgrp_or_install(crate::handlers::current_task_pgid()),
                );
                let bytes = (pgrp as i32).to_le_bytes();
                // SAFETY: `copy_to_user` validates `arg` as a user address
                // through the SMAP window; the length is the fixed 4-byte
                // little-endian encoding of the `pid_t` foreground pgid.
                // SAFETY: Valid memory or trusted environment
                if unsafe { crate::handlers::copy_to_user(arg as u64, &bytes) }.is_err() {
                    return Err(FsError::BadAddress);
                }
                Ok(0)
            }
            TIOCSPGRP => {
                let mut bytes = [0u8; 4];
                // SAFETY: `copy_from_user` validates `arg` as a user address
                // through the SMAP window; the length is the fixed 4-byte
                // buffer that receives the little-endian `pid_t` pgid.
                // SAFETY: Valid memory or trusted environment
                if unsafe { crate::handlers::copy_from_user(&mut bytes, arg as u64) }.is_err() {
                    return Err(FsError::BadAddress);
                }
                let pgrp = i32::from_le_bytes(bytes);
                if pgrp < 0 {
                    return Err(FsError::InvalidData);
                }
                // Userspace passes a visible pid; the tty stores fg_pgrp in
                // task-id space (consistent with read_pgid / the SIGTTIN
                // check), so translate before storing.
                let pgrp = crate::handlers::pgid_from_user(pgrp as u64);
                console_port().set_fg_pgrp(pgrp);
                Ok(0)
            }
            // systemd arms this in early init.
            KDSIGACCEPT => narf_filesystem::console_tty::kdsigaccept(console_port(), arg),
            KDSKBMODE => {
                // `vt_do_kdskbmode` on the console's VT (the active one),
                // sharing state with `/dev/ttyN`: one of the five modes, else
                // -EINVAL; `perm` required.
                if !narf_filesystem::console_tty::vt_perm(console_port()) {
                    return Err(FsError::OperationNotPermitted);
                }
                narf_filesystem::vt::set_kbd_mode(console_port().ioctl_vt(), arg as u32)
                    .map_err(|()| FsError::InvalidData)?;
                console_port().flush_input();
                Ok(0)
            }
            KDGKBMODE => {
                // `vt_do_kdgkbmode` for the console's VT. This used to report
                // 0 — which is `K_RAW`, not `K_XLATE`. `arg` is an `int *`.
                let mode = narf_filesystem::vt::kbd_mode(console_port().ioctl_vt()) as i32;
                let bytes = mode.to_le_bytes();
                // SAFETY: `copy_to_user` validates `arg` as a user address
                // through the SMAP window; the length is the fixed 4-byte
                // little-endian encoding of the `int` keyboard mode.
                // SAFETY: Valid memory or trusted environment
                if unsafe { crate::handlers::copy_to_user(arg as u64, &bytes) }.is_err() {
                    return Err(FsError::BadAddress);
                }
                Ok(0)
            }
            KDGETMODE => {
                // `vc->vc_mode`; text on a UART. `arg` is an `int *`
                // out-parameter.
                let mode = console_port()
                    .vt()
                    .map_or(narf_filesystem::vt::KD_TEXT, narf_filesystem::vt::kd_mode);
                let bytes = (mode as i32).to_le_bytes();
                // SAFETY: `copy_to_user` validates `arg` through the SMAP
                // window; the length is the fixed 4-byte `int` encoding.
                if unsafe { crate::handlers::copy_to_user(arg as u64, &bytes) }.is_err() {
                    return Err(FsError::BadAddress);
                }
                Ok(0)
            }
            narf_filesystem::devfs_pty::KDSETMODE => {
                let Some(vt) = console_port().vt() else {
                    return Err(FsError::Unsupported);
                };
                if !narf_filesystem::console_tty::vt_perm(console_port()) {
                    return Err(FsError::OperationNotPermitted);
                }
                let mode = u32::try_from(arg).map_err(|_| FsError::InvalidData)?;
                narf_filesystem::vt::set_kd_mode(vt, mode)
                    .map(|()| 0)
                    .map_err(|()| FsError::InvalidData)
            }
            // ── VT layer ─────────────────────────────────────────────
            // fds 0/1/2 ARE /dev/console, so the VT ioctls forward to the
            // VT layer exactly as the devfs console node does (#2137):
            // no UART hardware is involved in a switch, and the per-fd ops
            // apply to the console's own VT, or to the active one when the
            // console is the UART. The old arm answered all of these -ENOTTY
            // on the grounds that NARF had no VT layer; the layer is real
            // now (modes, controllers, sysfs `tty0/active`), so the
            // rejection only stranded VT switching from the serial console.
            VT_OPENQRY => {
                // The lowest VT that nobody has open, or -1.
                let n = narf_filesystem::vt::openqry()
                    .map(|n| n as i32)
                    .unwrap_or(-1);
                let bytes = n.to_le_bytes();
                // SAFETY: `copy_to_user` validates `arg` through the SMAP
                // window; the length is the fixed 4-byte `int` encoding.
                // SAFETY: Valid memory or trusted environment
                if unsafe { crate::handlers::copy_to_user(arg as u64, &bytes) }.is_err() {
                    return Err(FsError::BadAddress);
                }
                Ok(0)
            }
            VT_GETSTATE => {
                let active = narf_filesystem::vt::active_vt() as u16;
                let state = narf_filesystem::vt::in_use_mask();
                let mut bytes = [0u8; 6];
                bytes[0..2].copy_from_slice(&active.to_le_bytes());
                bytes[2..4].copy_from_slice(&0u16.to_le_bytes());
                bytes[4..6].copy_from_slice(&state.to_le_bytes());
                // SAFETY: `copy_to_user` validates `arg` through the SMAP
                // window; the length is the fixed 6-byte `struct vt_stat`
                // encoding.
                // SAFETY: Valid memory or trusted environment
                if unsafe { crate::handlers::copy_to_user(arg as u64, &bytes) }.is_err() {
                    return Err(FsError::BadAddress);
                }
                Ok(0)
            }
            VT_ACTIVATE => {
                if !narf_filesystem::console_tty::vt_perm(console_port()) {
                    return Err(FsError::OperationNotPermitted);
                }
                let target = u32::try_from(arg).map_err(|_| FsError::NoDeviceAddress)?;
                narf_filesystem::vt::activate(target)
                    .map(|()| 0)
                    .map_err(|()| FsError::NoDeviceAddress)
            }
            narf_filesystem::devfs_pty::VT_LOCKSWITCH => {
                narf_filesystem::vt::lock_switch(true).map(|()| 0)
            }
            narf_filesystem::devfs_pty::VT_UNLOCKSWITCH => {
                narf_filesystem::vt::lock_switch(false).map(|()| 0)
            }
            VT_WAITACTIVE => {
                if !narf_filesystem::console_tty::vt_perm(console_port()) {
                    return Err(FsError::OperationNotPermitted);
                }
                // The synchronous ioctl: succeed only when the target is
                // already active; the async wait lives in `ioctl_user`.
                if !(1..=narf_filesystem::vt::MAX_VT as usize).contains(&arg) {
                    Err(FsError::NoDeviceAddress)
                } else if narf_filesystem::vt::active_vt() as usize == arg {
                    Ok(0)
                } else {
                    Err(FsError::WouldBlock)
                }
            }
            narf_filesystem::devfs_pty::VT_DISALLOCATE => {
                narf_filesystem::vt::disallocate(arg).map(|()| 0)
            }
            VT_GETMODE => {
                let m = narf_filesystem::vt::get_mode(console_port().ioctl_vt());
                let mut bytes = [0u8; 8];
                bytes[0] = m.mode;
                bytes[1] = m.waitv;
                bytes[2..4].copy_from_slice(&m.relsig.to_le_bytes());
                bytes[4..6].copy_from_slice(&m.acqsig.to_le_bytes());
                bytes[6..8].copy_from_slice(&m.frsig.to_le_bytes());
                // SAFETY: `copy_to_user` validates `arg` through the SMAP
                // window; the length is the fixed 8-byte `struct vt_mode`
                // encoding.
                // SAFETY: Valid memory or trusted environment
                if unsafe { crate::handlers::copy_to_user(arg as u64, &bytes) }.is_err() {
                    return Err(FsError::BadAddress);
                }
                Ok(0)
            }
            VT_SETMODE => {
                if !narf_filesystem::console_tty::vt_perm(console_port()) {
                    return Err(FsError::OperationNotPermitted);
                }
                let mut bytes = [0u8; 8];
                // SAFETY: `copy_from_user` validates `arg` through the SMAP
                // window; the length is the fixed 8-byte buffer that
                // receives the serialized `struct vt_mode`.
                // SAFETY: Valid memory or trusted environment
                if unsafe { crate::handlers::copy_from_user(&mut bytes, arg as u64) }.is_err() {
                    return Err(FsError::BadAddress);
                }
                let mode = narf_filesystem::vt::VtMode {
                    mode: bytes[0],
                    waitv: bytes[1],
                    relsig: i16::from_le_bytes([bytes[2], bytes[3]]),
                    acqsig: i16::from_le_bytes([bytes[4], bytes[5]]),
                    frsig: i16::from_le_bytes([bytes[6], bytes[7]]),
                };
                narf_filesystem::vt::set_mode(console_port().ioctl_vt(), mode)
                    .map(|()| 0)
                    .map_err(|()| FsError::InvalidData)
            }
            VT_RELDISP => {
                if !narf_filesystem::console_tty::vt_perm(console_port()) {
                    return Err(FsError::OperationNotPermitted);
                }
                narf_filesystem::vt::release_display(console_port().ioctl_vt(), arg as u64)
                    .map(|()| 0)
                    .map_err(|()| FsError::InvalidData)
            }
            _ => narf_filesystem::console_tty::keyboard_ioctl(console_port(), cmd, arg),
        }
    }
}

/// Duplicate every fd entry from `parent` into a fresh table for
/// `child`. POSIX fork(2): the child inherits an independent copy
/// of the descriptor table whose entries reference the same
/// underlying open-file objects (Arc::clone on the inner `FileOps`
/// trait object — refcount up, no extra `Box::new`). Per-fd `flags`
/// remain per-slot. The open-file descriptions themselves are shared, exactly
/// as Linux shares `struct file`: file position and status changes made by
/// either process are immediately visible to the other.
///
/// Idempotent only if the child table doesn't already exist; if it
/// does, the existing table is overwritten with the parent's
/// snapshot — fork is the entry point that should hit this, and a
/// child's table cannot pre-exist its own creation.
///
/// Returns the number of fds copied.
pub fn fork(parent: u64, child: u64) -> usize {
    // Snapshot the parent's slots (under the parent table's own lock), build an
    // INDEPENDENT copy in a fresh Arc, install for the child. Never hold two
    // shard locks at once → no lock-ordering hazard.
    let parent_arc = TABLES[table_shard(parent)]
        .tables
        .lock()
        .get(&parent)
        .cloned();
    // Keep the source owner pinned through child publication. If the parent
    // detaches concurrently, final-close cleanup must see the inherited fds.
    let (parent_slots, parent_descriptions, parent_max_fds) = match parent_arc.as_ref() {
        Some(a) => {
            let table = a.table.lock();
            (
                table.slots.clone(),
                table.descriptions.clone(),
                table.max_fds,
            )
        }
        None => (
            Vec::new_in(SharedAlloc),
            Vec::new_in(SharedAlloc),
            FdTable::INITIAL_MAX_FDS,
        ),
    };
    let copied = parent_slots.iter().filter(|s| s.is_some()).count();
    let mut child_table = FdTable::new();
    child_table.slots = parent_slots;
    child_table.descriptions = parent_descriptions;
    child_table.max_fds = parent_max_fds;
    // Reservations describe unpublished parent-side transactions and are not
    // inherited. Recompute instead of copying the parent's cursor, which may
    // have advanced past slots that are immediately free in the child.
    child_table.advance_next_fd();
    let displaced = TABLES[table_shard(child)]
        .tables
        .lock()
        .insert(child, Arc::new(TableBinding::new(child_table, child)));
    if let Some(displaced) = displaced {
        put_files(child, displaced, close_files);
    }
    copied
}

/// `put_files_struct`: `task` gives up its use of the table behind `binding`.
/// The last user closes every file in it with `close`, as close(2) would. A
/// lookup that still holds the table finds it empty.
fn put_files(task: u64, binding: Arc<TableBinding>, close: fn(u64, Vec<ClosedFile>)) {
    if !binding.table.put_user() {
        return;
    }
    let closed = binding.table.take_all();
    drop(binding);
    close(task, closed);
}

/// `filp_close` for files that were taken out of `task`'s table, one after the
/// other. Call this after the table lock is released: it may block.
pub(crate) fn close_files(task: u64, closed: Vec<ClosedFile>) {
    for file in closed {
        // Closed even if the flush fails; only close(2) reports that.
        let _ = filp_close(task, file);
    }
    crate::socket::collect_if_needed();
}

/// `filp_close`: tell the filesystem (`->flush`), drop the table's POSIX record
/// locks on the file, and drop the description, which releases the file if it
/// was the last reference. The result is the flush's. The caller has to call
/// [`crate::socket::collect_if_needed`] after the last file it closes.
pub(crate) fn filp_close(task: u64, file: ClosedFile) -> Result<(), FsError> {
    let flushed = if file.path_only || !file.ops.has_flush() {
        Ok(())
    } else {
        crate::handlers::poll_blocking(file.ops.flush(file.owner)).unwrap_or(Ok(()))
    };
    release_closed(task, file);
    flushed
}

/// [`close_files`] for a task that ended without a stack to sleep on, dropped
/// by the executor. A file whose filesystem has to be told is closed by a
/// kernel task, as `fput` hands one to `delayed_fput` there.
///
/// It may run on any CPU: it does what [`close_files`] does in a system call or
/// an exit, on whichever CPU that is, and nobody else has the list.
fn close_files_deferred(task: u64, closed: Vec<ClosedFile>) {
    let (flush, plain): (Vec<_>, Vec<_>) = closed
        .into_iter()
        .partition(|file| !file.path_only && file.ops.has_flush());
    for file in plain {
        release_closed(task, file);
    }
    crate::socket::collect_if_needed();
    if flush.is_empty() {
        return;
    }
    narf_scheduler::spawn_with_spec(
        async move {
            for file in flush {
                let _ = file.ops.flush(file.owner).await;
                release_closed(task, file);
            }
            crate::socket::collect_if_needed();
        },
        narf_scheduler::TaskSpec::kernel_any(),
    );
}

/// `filp_flush` after `->flush`, and `fput`.
fn release_closed(task: u64, file: ClosedFile) {
    if let Some(queue) = file.ops.mq_queue_id().filter(|_| !file.path_only) {
        // `mqueue_flush_file`, the one `->flush` that asks who is closing.
        crate::mqueue::flush_file(task, queue);
    }
    if file.record_locks {
        let bare = locks::FileKey::of(&file.ops, None);
        locks::remove_posix(bare, file.owner);
        let key = (file.description.as_ref()).map(|open| open.lock_key(&file.ops));
        // The other is of a lock that was taken between the open of the file and
        // `hold_mount`.
        if let Some(key) = key.filter(|key| *key != bare) {
            locks::remove_posix(key, file.owner);
        }
    }
    release_registration(task, &file.ops);
    crate::socket::note_close(&file.ops);
    crate::perf_event::note_close(&file.ops);
    // `__fput` drops the description's locks before it calls `->release`, and
    // the mount last (`mntput`): the shutdown of its superblock has to find an
    // inode that this was the last file of.
    let mount = file
        .description
        .as_ref()
        .and_then(|file| file.mount_reference());
    drop(file.description);
    drop(file.ops);
    drop(mount);
}

/// Release what a socket holds globally (a bound unix name, a listening or
/// bound port, a TCP connection) if `task` just dropped its last descriptor.
///
/// Linux ties these to the socket's lifetime: `sock_close` → `unix_release` /
/// `inet_release` runs when the last reference to the open file goes,
/// whichever way it went: close(2), dup2 replacing the slot, close_range, the
/// exec close-on-exec sweep or exit (`exit_files`). NARF's name registries
/// hold strong references to bound sockets, so dropping a descriptor never
/// reaches `SocketFile`'s `Drop` on its own. Every path that discards
/// descriptors has to come through here; otherwise the name stays bound to
/// a socket nobody owns, and a later connect(2) to it succeeds and then
/// waits forever for an accept that never comes.
///
/// A file still open in this task's table or any other task's (a fork or
/// SCM_RIGHTS sharer) stays bound, and so does one that a kernel service keeps.
fn release_registration(task: u64, ops: &TcbArc<dyn FileOps>) {
    // Unnamed socketpair endpoints have no global registration, so they
    // avoid all alias scans. A duplicated listener remains bound when
    // either descriptor is closed; Arc strong counts also include epoll
    // and ancillary-data references and therefore cannot answer this.
    let Some(sock) = registered(ops) else {
        return;
    };
    let own = TABLES[table_shard(task)].tables.lock().get(&task).cloned();
    let has_duplicate = own.is_some_and(|binding| binding.table.lock().contains_ops(ops));
    // `contains_ops` only sees THIS process's descriptors. A fork gives
    // every child its own table holding the same file description, so
    // each of them looks like the last owner. Release the binding only
    // when no other table owns this description either.
    if !has_duplicate && !ops_held_by_other_task(task, ops) {
        sock.unregister();
    }
}

/// The socket behind `ops`, if it holds something globally.
fn registered(ops: &TcbArc<dyn FileOps>) -> Option<&crate::socket::SocketFile> {
    let sock = ops.as_any()?.downcast_ref::<crate::socket::SocketFile>()?;
    sock.has_registration().then_some(sock)
}

/// [`release_registration`] for the files `left` in a table whose last reference was
/// that of a lookup. A kernel task does it, as `fput` leaves a file to
/// `delayed_fput` where it cannot be released at once: the end of a socket may send
/// and receive, and end a network namespace, which is too much for the stack under a
/// lookup.
#[cold]
#[inline(never)]
fn release_later(task: u64, left: Vec<TcbArc<dyn FileOps>>) {
    narf_scheduler::spawn_with_spec(
        async move {
            for ops in left {
                release_registration(task, &ops);
            }
        },
        narf_scheduler::TaskSpec::kernel_any(),
    );
}

/// The last kernel service that kept the socket `ops` let go of it: do what the
/// close of its last descriptor would have done, if that is past already.
pub(crate) fn release_unopened(ops: &TcbArc<dyn FileOps>) {
    /// No task has this id, so every table is looked at.
    const NOBODY: u64 = u64::MAX;
    release_registration(NOBODY, ops);
}

/// Whether any fd table OTHER than `closing_task`'s still holds `ops`.
///
/// `FdTable::contains_ops` only sees one process's descriptors, so after a
/// fork every process believes it owns the last copy of an inherited file
/// description. For a bound AF_UNIX socket that is the difference between
/// "the last descriptor closed, release the path" and "a child dropped its
/// inherited copy while the parent is still listening".
///
/// CLONE_FILES siblings share one table `Arc`, so the closing task's table
/// is identified by pointer and skipped wholesale: its own duplicates are
/// already covered by `has_other_ops`.
///
/// Linear in live tasks, so callers must reach it only on the close of a
/// descriptor that actually owns a registration — not on every close.
pub fn ops_held_by_other_task(
    closing_task: u64,
    ops: &TcbArc<dyn narf_filesystem::FileOps>,
) -> bool {
    let own = TABLES[table_shard(closing_task)]
        .tables
        .lock()
        .get(&closing_task)
        .cloned();
    for shard in TABLES.iter() {
        // Clone the shard's table Arcs out from under its lock, so the
        // per-table locks below are never taken while a shard lock is held.
        let tables = narf_lib::sync::snapshot_pre_reserved(
            || shard.tables.lock(),
            |tables| tables.len(),
            |tables, out: &mut Vec<Arc<TableBinding>>| out.extend(tables.values().cloned()),
        );
        for table in tables {
            if let Some(own) = own.as_ref() {
                if Arc::ptr_eq(&table.table, &own.table) {
                    continue;
                }
            }
            let held = table.table.lock().slots.iter().any(|slot| {
                slot.as_ref()
                    .map(|entry| narf_lib::tcb_arena::TcbArc::ptr_eq(&entry.ops, ops))
                    .unwrap_or(false)
            });
            if held {
                return true;
            }
        }
    }
    false
}

/// CLONE_FILES: install a new task binding to the SAME table so the
/// child and parent (and every other thread of the process) share one fd table
/// — an fd opened by any thread is visible to all, and `close` in one closes it
/// for all (Linux thread semantics). Its files are closed when the last sharer
/// `detach`es. Returns the number of fds in the table.
pub fn share(parent: u64, child: u64) -> usize {
    // Retain the parent binding until the child binding owns the shared table.
    // Never share the binding itself: lookup refcounts must remain per-task.
    let arc = {
        let mut map = TABLES[table_shard(parent)].tables.lock();
        map.entry(parent)
            .or_insert_with(|| Arc::new(TableBinding::new(fresh_table(), parent)))
            .clone()
    };
    let n = arc
        .table
        .lock()
        .slots
        .iter()
        .filter(|s| s.is_some())
        .count();
    arc.table.add_user();
    let child_binding = Arc::new(TableBinding {
        table: Arc::clone(&arc.table),
    });
    let displaced = TABLES[table_shard(child)]
        .tables
        .lock()
        .insert(child, child_binding);
    if let Some(displaced) = displaced {
        put_files(child, displaced, close_files);
    }
    n
}

/// Give `task_id` a private copy of its fd table if it currently shares one
/// with a CLONE_FILES sibling — `kernel/fork.c::unshare_fd` /
/// `unshare_files`: `if ((unshare_flags & CLONE_FILES) &&
/// (fd && atomic_read(&fd->count) > 1)) *new_fdp = dup_fd(fd, ...)`. The
/// siblings keep the original table; open file descriptions are shared
/// between the two copies exactly as after a fork. A task that already owns
/// its table (or has none) is left alone. Returns whether a copy was made.
pub fn unshare_table(task_id: u64) -> bool {
    let shared = TABLES[table_shard(task_id)]
        .tables
        .lock()
        .get(&task_id)
        .is_some_and(|binding| binding.table.is_shared());
    if shared {
        // `fork(t, t)` snapshots t's current table into a fresh Arc and
        // installs it under t, replacing the shared one.
        fork(task_id, task_id);
    }
    shared
}

/// Close every `FD_CLOEXEC`-marked fd for `task_id` (the exec path).
/// Returns the count closed; no-op if the task has no table (never
/// opened an fd). The caller must have made the table private first
/// ([`unshare_table`]): Linux `begin_new_exec` runs `unshare_files()` before
/// `do_close_on_exec`, so a CLONE_FILES sibling never loses its descriptors
/// to another task's exec.
pub fn close_cloexec(task_id: u64) -> usize {
    let arc = match TABLES[table_shard(task_id)]
        .tables
        .lock()
        .get(&task_id)
        .cloned()
    {
        Some(a) => a,
        None => return 0,
    };
    let closed = arc.table.lock().close_cloexec_slots();
    drop(arc);
    let n = closed.len();
    close_files(task_id, closed);
    n
}

/// `exit_files`: drop `task_id`'s use of its table, and with the last one close
/// every file in it. This can block in a filesystem, so the exiting task calls
/// it on its own stack, before its parent can see it as a zombie. A wait that
/// the task's death cut short lets go of its files first.
pub fn detach(task_id: u64) {
    crate::poll::release_waits(task_id);
    if let Some(binding) = unbind(task_id) {
        put_files(task_id, binding, close_files);
    }
}

/// [`detach`] for a task that has no stack of its own any more. Nothing is left
/// to do for one that went through its own exit.
pub(crate) fn detach_dropped(task_id: u64) {
    crate::poll::release_waits(task_id);
    if let Some(binding) = unbind(task_id) {
        put_files(task_id, binding, close_files_deferred);
    }
}

fn unbind(task_id: u64) -> Option<Arc<TableBinding>> {
    TABLES[table_shard(task_id)].tables.lock().remove(&task_id)
}

/// Test/reset hook — wipe every per-task table. Lets independent
/// kernel_test cases share state cleanly.
#[doc(hidden)]
pub fn __test_reset() {
    for shard in TABLES.iter() {
        let removed = core::mem::take(&mut *shard.tables.lock());
        for binding in removed.into_values() {
            // The last use of a table releases what is in it, here and now.
            let table = Arc::into_inner(binding).and_then(|own| Arc::into_inner(own.table));
            let Some(mut table) = table else {
                continue;
            };
            let task = table.cleanup_task();
            for ops in table.take_left() {
                release_registration(task, &ops);
            }
        }
    }
}

/// Number of tasks with at least one fd installed. Diagnostic.
pub fn live_task_count() -> usize {
    TABLES.iter().map(|s| s.tables.lock().len()).sum()
}
