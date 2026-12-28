// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! A superblock's active references and the shutdown its last one runs.
//!
//! Linux counts a superblock's users in `super_block::s_active`: every
//! `struct mount` of it holds one, and a `struct file` holds its mount
//! (`f_path.mnt`), so an open file keeps a lazily detached mount — and
//! through it the superblock — alive. When the last mount goes,
//! `cleanup_mnt` → `deactivate_super` → `deactivate_locked_super` →
//! `kill_sb` → `generic_shutdown_super`, which drops the cached names and
//! then calls `sync_filesystem`: everything the filesystem had written only in
//! memory or deferred to its `sync_fs` (FAT's FSInfo, a btrfs transaction)
//! reaches the disk before the device can be detached.
//!
//! NARF's equivalent is [`SuperActive`]: one per superblock
//! (`FsInstance::backing_identity`), shared through an `Arc` by every
//! [`crate::Mount`] of it — a bind, a namespace's copy and `pivot_root`'s
//! reattachment hold the original's —, by a mount that is not attached
//! ([`crate::propagation::TreeMount`]), by an overlay with a layer on it, and
//! by every open file description opened through one. The last reference shuts the superblock down: a
//! `syncfs`, skipped for a read-only superblock as `sync_filesystem` skips
//! one, then the release of the hold on the filesystem's module(s)
//! (`put_filesystem`).
//!
//! Who runs the shutdown follows Linux:
//!
//! * An unmount releases its mount's reference with [`deactivate`], which
//!   waits for the shutdown before returning — `mntput` queues
//!   `cleanup_mnt` as task work that runs before `umount(2)` returns to
//!   userspace.
//! * Any other last reference — the final close of a file on a lazily
//!   detached (`MNT_DETACH`) mount, a mount namespace torn down with its
//!   last task — is dropped by a destructor, which may run where waiting is
//!   not allowed. It queues the shutdown for a kernel task, as Linux queues
//!   `delayed_mntput_work` for a reference a kernel thread drops.
//!   [`flush_deactivations`] waits for every queued shutdown.

use alloc::boxed::Box;
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use core::fmt;
use core::future::{poll_fn, Future};
use core::pin::Pin;
use core::sync::atomic::{AtomicU64, Ordering};
use core::task::{Context, Poll, Waker};
use narf_block::disk_policy::DevId;
use narf_lib::sync::IrqSafeSpinLock;
use narf_lib::tcb_arena::TcbVec;

use crate::tcb_map::TcbMap;

use crate::write_count::WriteCounts;
use crate::{FsError, FsInstance, HeldInode, ModuleMountPins};
use narf_lib::tcb_arena::{TcbArc, TcbWeak};

/// One superblock's active state — Linux's `s_active` count is the
/// `Arc`'s strong count.
pub struct SuperActive {
    identity: usize,
    /// [`FsInstance::inode_identity`].
    inodes: usize,
    /// The registration of the block device it is on (`s_bdev`), when it was
    /// mounted from one.
    device: IrqSafeSpinLock<Option<DevId>>,
    /// The files on it that are written to or run, shared with whoever shows the
    /// same inodes.
    write_counts: Arc<WriteCounts>,
    /// `None` only once the shutdown has taken it.
    inner: Option<Shutdown>,
}

/// What the last reference shuts down.
struct Shutdown {
    fs: TcbArc<dyn FsInstance>,
    /// The hold on the filesystem's (and its device's) module, released
    /// after the sync — `put_filesystem` after `kill_sb`.
    _module_pins: Option<Arc<ModuleMountPins>>,
    /// The inodes of [`SuperActive::hold_inode`], by the id of their hold.
    held: IrqSafeSpinLock<TcbMap<u64, HeldInode>>,
}

/// Keeps an inode of a superblock, and so its number, from being used for
/// another one, until this is dropped or the superblock is shut down.
///
/// Unlike an open file it does not keep the superblock active: an unmount goes
/// ahead and lets the inode go first, as `security_sb_delete` does for the ones
/// Landlock's rules are about. It does keep the address of the [`SuperActive`]
/// from being used for another superblock.
#[derive(Debug)]
pub struct InodeHold {
    superblock: TcbWeak<SuperActive>,
    id: u64,
}

impl Drop for InodeHold {
    fn drop(&mut self) {
        let Some(superblock) = self.superblock.upgrade() else {
            return;
        };
        let held = (superblock.inner.as_ref()).and_then(|inner| inner.held.lock().remove(&self.id));
        // Outside the lock: it may be the inode's last reference.
        drop(held);
    }
}

impl fmt::Debug for SuperActive {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SuperActive")
            .field("fs", &self.inner.as_ref().map(|inner| inner.fs.name()))
            .finish_non_exhaustive()
    }
}

/// The live [`SuperActive`] of each superblock, by backing identity.
/// Arena-backed (#5565): mount/unmount/open touch these from
/// syscall and fs-module domains alike.
static ACTIVE: IrqSafeSpinLock<TcbMap<usize, TcbWeak<SuperActive>>> =
    IrqSafeSpinLock::new(TcbMap::new());

/// The counts of each set of inodes that a live [`SuperActive`] shows, by
/// [`FsInstance::inode_identity`].
static WRITE_COUNTS: IrqSafeSpinLock<TcbMap<usize, Weak<WriteCounts>>> =
    IrqSafeSpinLock::new(TcbMap::new());

fn write_counts_of(inodes: usize) -> Arc<WriteCounts> {
    let mut counts = WRITE_COUNTS.lock();
    if let Some(known) = counts.get(&inodes).and_then(Weak::upgrade) {
        return known;
    }
    counts.retain(|_, counts| counts.strong_count() != 0);
    let new = Arc::new(WriteCounts::new());
    counts.insert(inodes, Arc::downgrade(&new));
    new
}

/// Take an active reference on `fs`'s superblock: the existing one's, or a
/// new one holding `module_pins` (`sget` + `grab_super`, or a fresh
/// superblock).
pub(crate) fn activate(
    fs: &TcbArc<dyn FsInstance>,
    module_pins: Option<Arc<ModuleMountPins>>,
) -> TcbArc<SuperActive> {
    let identity = fs.backing_identity();
    let inodes = fs.inode_identity();
    let mut live = ACTIVE.lock();
    if let Some(active) = live.get(&identity).and_then(TcbWeak::upgrade) {
        return active;
    }
    let active = TcbArc::new(SuperActive {
        identity,
        inodes,
        device: IrqSafeSpinLock::new(None),
        write_counts: write_counts_of(inodes),
        inner: Some(Shutdown {
            fs: TcbArc::clone(fs),
            _module_pins: module_pins,
            held: IrqSafeSpinLock::new(TcbMap::new()),
        }),
    });
    live.insert(identity, TcbArc::downgrade(&active));
    active
}

/// The [`SuperActive`] of `fs`'s superblock, if it is mounted somewhere or a
/// file on it is open.
pub fn active_of(fs: &dyn FsInstance) -> Option<TcbArc<SuperActive>> {
    let live = ACTIVE.lock();
    live.get(&fs.backing_identity()).and_then(TcbWeak::upgrade)
}

/// Whether a live superblock has the cached names of `fs`, as a mount of the
/// same nodes has ([`crate::DirOps::dcache_identity`]).
fn shares_names(fs: &dyn FsInstance) -> bool {
    let inodes = fs.inode_identity();
    let live: Vec<TcbArc<SuperActive>> = ACTIVE
        .lock()
        .values()
        .filter_map(TcbWeak::upgrade)
        .collect();
    let mut others = live.iter().filter(|active| active.inodes == inodes);
    others.any(|active| {
        active
            .filesystem()
            .is_some_and(|other| other.root().dcache_identity().0 == fs.root().dcache_identity().0)
    })
}

/// Every superblock with an active reference: the mounted ones and those
/// lazily detached with files still open on them. Linux's `iterate_supers`
/// walks `super_blocks`, which a detached superblock stays on until its last
/// reference goes, so `sync(2)` still reaches it.
pub(crate) fn active_filesystems() -> Vec<TcbArc<dyn FsInstance>> {
    let live: Vec<TcbArc<SuperActive>> = ACTIVE
        .lock()
        .values()
        .filter_map(TcbWeak::upgrade)
        .collect();
    let filesystems = live
        .iter()
        .filter_map(|active| active.inner.as_ref().map(|inner| TcbArc::clone(&inner.fs)))
        .collect();
    // Released outside the lock: one may be its superblock's last.
    drop(live);
    filesystems
}

/// The superblocks mounted from the block device registered as `id`.
pub(crate) fn filesystems_on(id: DevId) -> Vec<TcbArc<dyn FsInstance>> {
    let live: Vec<TcbArc<SuperActive>> = ACTIVE
        .lock()
        .values()
        .filter_map(TcbWeak::upgrade)
        .collect();
    let filesystems = live
        .iter()
        .filter(|active| *active.device.lock() == Some(id))
        .filter_map(|active| active.inner.as_ref().map(|inner| TcbArc::clone(&inner.fs)))
        .collect();
    // As in `active_filesystems`.
    drop(live);
    filesystems
}

impl SuperActive {
    /// Note the block device the superblock was mounted from, which a later
    /// rename of the device, or of the path that led to it, does not change.
    /// A type that takes no device calls its source what it likes.
    pub(crate) fn note_device(&self, source: &str) {
        let nodev = self.inner.as_ref().is_some_and(|inner| {
            crate::lookup_fstype(inner.fs.fs_type()).is_some_and(|t| !t.requires_device)
        });
        if nodev {
            return;
        }
        let Some(entry) = crate::fs_registry::block_source_name(source).and_then(|name| {
            narf_block::block_devices()
                .into_iter()
                .find(|entry| entry.name == name)
        }) else {
            return;
        };
        *self.device.lock() = Some(entry.dev_id);
    }

    /// What the [`InodeKey`](crate::InodeKey)s of its inodes are unique in
    /// ([`FsInstance::inode_identity`]), for as long as this is held.
    pub fn inode_identity(&self) -> usize {
        self.inodes
    }

    pub(crate) fn write_counts(&self) -> &Arc<WriteCounts> {
        &self.write_counts
    }

    /// Whether this is `fs`'s superblock.
    pub(crate) fn is_of(&self, fs: &TcbArc<dyn FsInstance>) -> bool {
        self.identity == fs.backing_identity()
    }

    /// The filesystem of this superblock; `None` once it is shut down.
    pub fn filesystem(&self) -> Option<&TcbArc<dyn FsInstance>> {
        self.inner.as_ref().map(|inner| &inner.fs)
    }

    /// Linux `sb->s_iflags & SB_I_NOEXEC` of this superblock
    /// ([`crate::super_magic::sb_noexec`]); false once it is shut down.
    pub fn sb_noexec(&self) -> bool {
        (self.inner.as_ref()).is_some_and(|inner| crate::super_magic::sb_noexec(inner.fs.magic()))
    }

    /// This superblock's `s_flags` ([`crate::sb_flags`]); 0 once it is shut
    /// down. What an open file description asks for `IS_SYNC(inode)` —
    /// Linux reads `inode->i_sb->s_flags & SB_SYNCHRONOUS` at write time,
    /// so a remount to `sync`/`async` reaches files already open.
    pub fn sb_flags(&self) -> u64 {
        (self.inner.as_ref()).map_or(0, |inner| crate::sb_flags::of(&inner.fs))
    }

    /// Hold `inode`, which is on this superblock ([`InodeHold`]).
    pub fn hold_inode(self: &TcbArc<Self>, inode: HeldInode) -> InodeHold {
        static NEXT_ID: AtomicU64 = AtomicU64::new(0);
        let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
        if let Some(inner) = &self.inner {
            inner.held.lock().insert(id, inode);
        }
        InodeHold {
            superblock: TcbArc::downgrade(self),
            id,
        }
    }

    /// Forget this superblock in [`ACTIVE`]. Its slot holds this reference
    /// unless a newer one replaced it after the last strong reference went;
    /// a slot nothing can upgrade any more is stale whichever it was.
    fn unregister(&self) {
        let mut live = ACTIVE.lock();
        if live
            .get(&self.identity)
            .is_some_and(|slot| slot.strong_count() == 0)
        {
            live.remove(&self.identity);
        }
    }
}

impl Drop for SuperActive {
    /// The last reference went somewhere that cannot wait: queue the
    /// shutdown (`delayed_mntput`).
    fn drop(&mut self) {
        if let Some(shutdown) = self.inner.take() {
            self.unregister();
            queue(shutdown);
        }
    }
}

/// Release `active`: what to shut down, if it was the last reference.
fn last_reference(active: TcbArc<SuperActive>) -> Option<Shutdown> {
    let mut last = TcbArc::into_inner(active)?;
    let shutdown = last.inner.take()?;
    last.unregister();
    Some(shutdown)
}

/// Release `active` and, when it was the superblock's last reference, shut
/// the superblock down before returning (`cleanup_mnt` from task work).
/// Errors are not returned: `generic_shutdown_super` ignores them too.
pub(crate) fn deactivate(active: TcbArc<SuperActive>) {
    if let Some(shutdown) = last_reference(active) {
        // The kernel tests run in no task and no executor polls beside them, but
        // a shutdown that one left queued may be what this one waits for.
        #[cfg(feature = "kernel-test")]
        if narf_scheduler::current_task_id() == narf_scheduler::TaskId::NONE {
            let _ = crate::__test_drive(start(shutdown), "the shutdown of a superblock");
            return;
        }
        // A syscall parks its task; boot code and the kernel tests take the
        // idling wait a device interrupt ends (see `mount_wait`).
        crate::fs_registry::mount_wait(run(shutdown));
    }
}

/// `sync_filesystem`: write out everything `fs` holds for its disk, unless
/// the superblock is read-only (nothing can be dirty, and a read-only
/// device must not be written).
pub async fn sync_filesystem(fs: &TcbArc<dyn FsInstance>) -> Result<(), FsError> {
    if crate::sb_flags::of(fs) & crate::sb_flags::RDONLY != 0 {
        return Ok(());
    }
    crate::sync_all::sync_one(fs).await
}

/// Whether an active superblock shows the inodes `inodes`.
fn shows(inodes: usize) -> bool {
    let live: Vec<TcbArc<SuperActive>> = ACTIVE
        .lock()
        .values()
        .filter_map(TcbWeak::upgrade)
        .collect();
    // Released outside the lock, as in `active_filesystems`.
    live.iter().any(|active| active.inodes == inodes)
}

static SHUTDOWNS: AtomicU64 = AtomicU64::new(0);

/// Superblock shutdowns completed this boot.
pub fn shutdowns() -> u64 {
    SHUTDOWNS.load(Ordering::Acquire)
}

/// `generic_shutdown_super`: the dentries go, then its sync, the writeback context's teardown
/// (`bdi_unregister`), then the module release.
async fn run(shutdown: Shutdown) {
    // `fsnotify_sb_delete`, while the inodes that are watched are held.
    let inodes = shutdown.fs.inode_identity();
    if !shows(inodes) {
        crate::watch::tell_gone(inodes);
    }
    // `security_sb_delete`. Before the sync, which writes out what an inode
    // whose last reference goes here leaves to be freed.
    let held = core::mem::take(&mut *shutdown.held.lock());
    drop(held);
    // `kill_sb`'s filesystem part comes first (`fuse_kill_sb_anon` aborts
    // the connection before `kill_anon_super` syncs).
    shutdown.fs.kill_sb();
    if !shares_names(&*shutdown.fs) {
        crate::pathwalk::shrink_dcache_for_umount(shutdown.fs.root()).await;
    }
    let _ = sync_filesystem(&shutdown.fs).await;
    // Nothing writes back to a superblock that is gone: inodes a failed
    // sync left dirty are let go rather than kept for a flusher. Wait for
    // a flusher pass that is running to return first, so unmount does not
    // return while a pass is still writing to the volume.
    if let Some(bdi) = shutdown.fs.bdi() {
        bdi.unregister_and_wait().await;
    }
    let below = shutdown.fs.put_super();
    drop(shutdown);
    crate::super_owner::release_unused();
    SHUTDOWNS.fetch_add(1, Ordering::AcqRel);
    // Their `mntput` is part of this unmount.
    for active in below {
        if let Some(shutdown) = last_reference(active) {
            start(shutdown).await;
        }
    }
}

/// A shutdown taken off the queue and started, boxed so that a runner
/// which goes away can hand it on unfinished.
type Started = Pin<Box<dyn Future<Output = ()> + Send>>;

fn start(shutdown: Shutdown) -> Started {
    Box::pin(run(shutdown))
}

/// Shutdowns queued by a destructor, and the ones being run.
struct Deferred {
    queue: TcbVec<Shutdown>,
    /// Started shutdowns whose runner was dropped before they finished
    /// (a [`flush_deactivations`] its caller gave up on). The worker, or the
    /// next flush, carries each on from where it stopped.
    handed_on: TcbVec<Started>,
    /// Shutdowns taken off the queue and not finished yet, the handed-on
    /// ones included.
    running: usize,
    /// A worker task is scheduled or running, and looks at the queue again
    /// before it ends.
    worker: bool,
    /// [`flush_deactivations`] callers waiting for `running` to drain.
    waiters: TcbVec<Waker>,
}

static DEFERRED: IrqSafeSpinLock<Deferred> = IrqSafeSpinLock::new(Deferred {
    queue: TcbVec::new(),
    handed_on: TcbVec::new(),
    running: 0,
    worker: false,
    waiters: TcbVec::new(),
});

/// `delayed_mntput`: queue `shutdown` for the worker, starting one if none
/// is scheduled (`schedule_delayed_work(&delayed_mntput_work, 1)`).
fn queue(shutdown: Shutdown) {
    let start = {
        let mut deferred = DEFERRED.lock();
        deferred.queue.push(shutdown);
        !core::mem::replace(&mut deferred.worker, true)
    };
    if start {
        spawn_worker();
    }
}

fn spawn_worker() {
    narf_scheduler::spawn_stackful_with_spec(
        async { while run_next(true).await {} },
        narf_scheduler::TaskSpec::kernel_any(),
        narf_scheduler::StackfulOptions::default(),
    );
}

/// Run one shutdown to its end, a handed-on one first; false once there is
/// none. The worker (`worker`) gives up its claim under the same lock that
/// saw nothing left, so a shutdown queued after that starts a new one.
async fn run_next(worker: bool) -> bool {
    let next = {
        let mut deferred = DEFERRED.lock();
        if let Some(started) = deferred.handed_on.pop() {
            Some(started)
        } else if let Some(shutdown) = deferred.queue.pop() {
            deferred.running += 1;
            Some(start(shutdown))
        } else {
            if worker {
                deferred.worker = false;
            }
            None
        }
    };
    let Some(started) = next else {
        return false;
    };
    let mut runner = Runner(Some(started));
    poll_fn(|cx| runner.poll(cx)).await;
    true
}

/// The runner of one started shutdown. Linux runs a superblock's shutdown
/// to its end in whatever context took it (`task_work_run`,
/// `delayed_mntput`), never abandoning it halfway. A runner dropped before
/// the shutdown finished hands it to the worker instead: dropped with it,
/// the superblock lost its final sync and writeback teardown, and leaving
/// it counted in `running` held every later flush.
struct Runner(Option<Started>);

impl Runner {
    fn poll(&mut self, cx: &mut Context<'_>) -> Poll<()> {
        let Some(started) = self.0.as_mut() else {
            return Poll::Ready(());
        };
        if started.as_mut().poll(cx).is_pending() {
            return Poll::Pending;
        }
        self.0 = None;
        let waiters = {
            let mut deferred = DEFERRED.lock();
            deferred.running -= 1;
            if deferred.running == 0 && deferred.queue.is_empty() {
                core::mem::take(&mut deferred.waiters)
            } else {
                TcbVec::new()
            }
        };
        for waiter in waiters {
            waiter.wake();
        }
        Poll::Ready(())
    }
}

impl Drop for Runner {
    fn drop(&mut self) {
        let Some(started) = self.0.take() else {
            return;
        };
        let start = {
            let mut deferred = DEFERRED.lock();
            deferred.handed_on.push(started);
            !core::mem::replace(&mut deferred.worker, true)
        };
        if start {
            spawn_worker();
        }
    }
}

/// Run every queued shutdown here, then wait for those another task is
/// running — `flush_delayed_fput` / `task_work_run`.
pub async fn flush_deactivations() {
    loop {
        while run_next(false).await {}
        let settled = poll_fn(|cx| {
            let mut deferred = DEFERRED.lock();
            if !deferred.queue.is_empty() || !deferred.handed_on.is_empty() {
                // Queued or handed on after the loop above looked: take it
                // here too.
                Poll::Ready(false)
            } else if deferred.running == 0 {
                Poll::Ready(true)
            } else {
                // One entry per waiter, as `add_wait_queue` links one: a
                // caller re-polling between wakes (the kernel tests drive
                // their own rounds) otherwise grew the list without bound.
                if !deferred.waiters.iter().any(|w| w.will_wake(cx.waker())) {
                    deferred.waiters.push(cx.waker().clone());
                }
                Poll::Pending
            }
        })
        .await;
        if settled {
            return;
        }
    }
}

mod tests {
    extern crate alloc;

    use alloc::boxed::Box;
    use alloc::sync::Arc;
    use core::future::poll_fn;
    use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use core::task::{Context, Poll, Waker};
    use narf_lib::tcb_arena::TcbArc;

    use narf_kernel_test::{kernel_test_in, TestResult};
    use narf_lib::sync::IrqSafeSpinLock;

    use crate::tcb_map::TcbMap;

    use crate::{DirEntry, DirOps, FileOps, FsFuture, FsInstance, HeldInode};

    #[derive(Debug, Default)]
    struct CountDir {
        syncs: AtomicUsize,
    }

    impl DirOps for CountDir {
        fn lookup(&self, _name: &str) -> Option<TcbArc<dyn FileOps>> {
            None
        }
        fn iter<'a>(&'a self) -> Box<dyn Iterator<Item = DirEntry> + 'a> {
            Box::new(core::iter::empty())
        }
        fn syncfs<'a>(&'a self) -> FsFuture<'a, ()> {
            self.syncs.fetch_add(1, Ordering::AcqRel);
            Box::pin(async { Ok(()) })
        }
    }

    #[derive(Debug, Default)]
    struct CountFs {
        root: TcbArc<CountDir>,
    }

    impl FsInstance for CountFs {
        fn root(&self) -> TcbArc<dyn DirOps> {
            self.root.clone()
        }
        fn name(&self) -> &str {
            "umount-sync-count"
        }
    }

    /// A root whose `syncfs` waits for the test to open its gate.
    struct GatedDir {
        open: AtomicBool,
        waiter: IrqSafeSpinLock<Option<Waker>>,
        started: AtomicUsize,
        finished: AtomicUsize,
    }

    impl core::fmt::Debug for GatedDir {
        fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
            f.debug_struct("GatedDir").finish_non_exhaustive()
        }
    }

    impl GatedDir {
        fn new() -> Self {
            Self {
                open: AtomicBool::new(false),
                waiter: IrqSafeSpinLock::new(None),
                started: AtomicUsize::new(0),
                finished: AtomicUsize::new(0),
            }
        }

        fn open(&self) {
            self.open.store(true, Ordering::Release);
            let waiter = self.waiter.lock().take();
            if let Some(waiter) = waiter {
                waiter.wake();
            }
        }
    }

    impl DirOps for GatedDir {
        fn lookup(&self, _name: &str) -> Option<TcbArc<dyn FileOps>> {
            None
        }
        fn iter<'a>(&'a self) -> Box<dyn Iterator<Item = DirEntry> + 'a> {
            Box::new(core::iter::empty())
        }
        fn syncfs<'a>(&'a self) -> FsFuture<'a, ()> {
            self.started.fetch_add(1, Ordering::AcqRel);
            Box::pin(async move {
                poll_fn(|cx| {
                    if self.open.load(Ordering::Acquire) {
                        return Poll::Ready(());
                    }
                    // Register, then re-check: an `open` between the two
                    // still wakes this sync.
                    let replaced = self.waiter.lock().replace(cx.waker().clone());
                    drop(replaced);
                    if self.open.load(Ordering::Acquire) {
                        Poll::Ready(())
                    } else {
                        Poll::Pending
                    }
                })
                .await;
                self.finished.fetch_add(1, Ordering::AcqRel);
                Ok(())
            })
        }
    }

    #[derive(Debug)]
    struct GatedFs {
        root: TcbArc<GatedDir>,
    }

    impl FsInstance for GatedFs {
        fn root(&self) -> TcbArc<dyn DirOps> {
            self.root.clone()
        }
        fn name(&self) -> &str {
            "umount-handed-on"
        }
    }

    /// A runner dropped while it runs a shutdown (a flush its caller gave up
    /// on) hands the shutdown on, and it runs to its end once, from where it
    /// stopped: Linux never abandons a superblock's shutdown halfway.
    /// Dropped with the runner, the superblock lost its final sync and
    /// writeback teardown.
    fn smoke_umount_dropped_flush_hands_its_shutdown_on() -> TestResult {
        if !crate::__test_flush_deactivations() {
            return TestResult::Fail("earlier deferred shutdowns did not settle");
        }
        let fs = TcbArc::new(GatedFs {
            root: TcbArc::new(GatedDir::new()),
        });
        let root = fs.root.clone();
        let weak = TcbArc::downgrade(&fs);
        // Start it as `run_next` does, and drop the runner mid-sync.
        super::DEFERRED.lock().running += 1;
        let stalled = {
            let mut runner = super::Runner(Some(Box::pin(super::run(super::Shutdown {
                fs: fs as TcbArc<dyn FsInstance>,
                _module_pins: None,
                held: IrqSafeSpinLock::new(TcbMap::new()),
            }))));
            let mut cx = Context::from_waker(Waker::noop());
            // The names go first, which takes a grace period.
            let end = narf_time::monotonic_ns() + 30_000_000_000;
            let mut pending = runner.poll(&mut cx).is_pending();
            while pending
                && root.started.load(Ordering::Acquire) == 0
                && narf_time::monotonic_ns() < end
            {
                let _ = narf_scheduler::poll_one_round();
                pending = runner.poll(&mut cx).is_pending();
            }
            pending
        };
        let started_once = root.started.load(Ordering::Acquire) == 1;
        // Open the gate whatever happened, so nothing is left stalled.
        root.open();
        let settled = crate::__test_flush_deactivations();
        if !stalled || !started_once {
            return TestResult::Fail("the shutdown did not stall in its sync");
        }
        if !settled {
            return TestResult::Fail("the handed-on shutdown did not finish");
        }
        if root.started.load(Ordering::Acquire) != 1 {
            return TestResult::Fail("the handed-on shutdown was started over");
        }
        if root.finished.load(Ordering::Acquire) != 1 {
            return TestResult::Fail("the handed-on shutdown's sync did not finish");
        }
        if weak.upgrade().is_some() {
            return TestResult::Fail("the finished shutdown kept its superblock");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "filesystem/umount",
        smoke_umount_dropped_flush_hands_its_shutdown_on
    );

    /// A held inode lives until its hold is dropped, or until the superblock is
    /// shut down, which the hold does not keep from happening.
    fn smoke_inode_hold_ends_with_the_superblock() -> TestResult {
        let fs = TcbArc::new(CountFs::default());
        let dynfs: TcbArc<dyn FsInstance> = fs.clone();
        let active = super::activate(&dynfs, None);
        let hold = |dir: &TcbArc<CountDir>| active.hold_inode(HeldInode::Dir(dir.clone()));
        let (short, long) = (
            TcbArc::new(CountDir::default()),
            TcbArc::new(CountDir::default()),
        );
        let (short_hold, long_hold) = (hold(&short), hold(&long));
        if TcbArc::strong_count(&short) != 2 || TcbArc::strong_count(&long) != 2 {
            return TestResult::Fail("hold_inode did not keep the inode");
        }
        drop(short_hold);
        if TcbArc::strong_count(&short) != 1 || TcbArc::strong_count(&long) != 2 {
            return TestResult::Fail("dropping a hold did not let its inode go");
        }
        super::deactivate(active);
        if fs.root.syncs.load(Ordering::Acquire) != 1 {
            return TestResult::Fail("a held inode kept the superblock from its shutdown");
        }
        if TcbArc::strong_count(&long) != 1 {
            return TestResult::Fail("a held inode outlived its superblock");
        }
        drop(long_hold);
        TestResult::Pass
    }
    kernel_test_in!(
        "filesystem/umount",
        smoke_inode_hold_ends_with_the_superblock
    );

    /// `shrink_dcache_for_umount`: the names that were looked up hold inodes,
    /// and those the filesystem, which has to be gone when the unmount returns.
    fn smoke_umount_drops_the_cached_names() -> TestResult {
        const AT: &str = "/__narf_umount_names";
        let auth = crate::bootstrap_mount_authority();
        let fs: TcbArc<dyn FsInstance> = TcbArc::new(crate::MemFs::new("umount-names"));
        let made = crate::wait_sync(async {
            let dir = fs.root().mkdir("dir").await?;
            dir.create("file").await?;
            Ok::<_, crate::FsError>(TcbArc::downgrade(&dir))
        });
        let Ok(dir) = made else {
            return TestResult::Fail("could not make a file");
        };
        let Ok(handle) = crate::registry().mount_arc(&auth, AT, fs) else {
            return TestResult::Fail("mount failed");
        };
        let found = crate::registry().resolve_absolute_with_root(AT, |_fs, root, _| {
            crate::resolve_dentry(root.clone(), "dir/file").is_ok()
                && crate::resolve_dentry(root, "dir/none").is_err()
        });
        let unmounted = crate::registry().unmount(&handle, AT);
        if found != Some(true) || unmounted.is_err() {
            return TestResult::Fail("lookup or unmount failed");
        }
        if dir.upgrade().is_some() {
            return TestResult::Fail("a cached name kept a filesystem that is unmounted");
        }
        TestResult::Pass
    }
    kernel_test_in!("filesystem/umount", smoke_umount_drops_the_cached_names);

    /// `deactivate_super`: a superblock is synced when its LAST mount goes,
    /// once, wherever its mounts are — two mounts of it, a bind of one, and
    /// a private namespace's copies of all three. An unmount that leaves
    /// another mount of it syncs nothing.
    fn smoke_umount_syncs_the_superblock_on_last_unmount() -> TestResult {
        let auth = crate::bootstrap_mount_authority();
        let reg = crate::registry();
        let fs = TcbArc::new(CountFs::default());
        let syncs = || fs.root.syncs.load(Ordering::Acquire);
        let (a, b, bind) = (
            "/__narf_umount_sync_a",
            "/__narf_umount_sync_b",
            "/__narf_umount_sync_bind",
        );
        let Ok(ha) = reg.mount_arc(&auth, a, fs.clone()) else {
            return TestResult::Fail("mount a failed");
        };
        let Ok(hb) = reg.mount_arc(&auth, b, fs.clone()) else {
            return TestResult::Fail("mount b failed");
        };
        let Ok(hbind) = reg.bind_mount(&auth, a, bind) else {
            return TestResult::Fail("bind mount failed");
        };
        let ns = crate::MountNamespace::snapshot_global();
        let mut early = 0;
        for (handle, path) in [(&ha, a), (&hbind, bind), (&hb, b)] {
            let _ = reg.unmount(handle, path);
            early += syncs();
        }
        for path in [a, bind] {
            let _ = ns.unmount(path);
            early += syncs();
        }
        let _ = ns.unmount(b);
        let last = syncs();
        drop(ns);
        let settled = crate::__test_flush_deactivations();
        let after = syncs();
        if !settled {
            return TestResult::Fail("the deferred shutdowns did not settle");
        }
        if early != 0 {
            return TestResult::Fail(
                "an unmount that left another mount of the superblock synced it",
            );
        }
        if last != 1 {
            return TestResult::Fail(
                "the last unmount did not sync the superblock before returning",
            );
        }
        if after != 1 {
            return TestResult::Fail("the superblock was synced again after its shutdown");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "filesystem/umount",
        smoke_umount_syncs_the_superblock_on_last_unmount
    );

    /// `sync_filesystem` returns at once for a read-only superblock: its
    /// last unmount writes nothing.
    fn smoke_umount_of_read_only_superblock_does_not_sync() -> TestResult {
        let auth = crate::bootstrap_mount_authority();
        let fs = TcbArc::new(CountFs::default());
        let dynfs: TcbArc<dyn FsInstance> = fs.clone();
        crate::sb_flags::update(&dynfs, crate::sb_flags::RDONLY, crate::sb_flags::RDONLY);
        let path = "/__narf_umount_sync_ro";
        let Ok(handle) = crate::registry().mount_arc(&auth, path, dynfs) else {
            return TestResult::Fail("mount failed");
        };
        let _ = crate::registry().unmount(&handle, path);
        if fs.root.syncs.load(Ordering::Acquire) != 0 {
            return TestResult::Fail("unmounting a read-only superblock synced it");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "filesystem/umount",
        smoke_umount_of_read_only_superblock_does_not_sync
    );

    /// An overlay keeps its layers' superblocks (`clone_private_mount`), and
    /// its own unmount shuts them down before it returns (`ovl_free_fs`).
    fn smoke_umount_of_a_layer_waits_for_the_overlay() -> TestResult {
        let auth = crate::bootstrap_mount_authority();
        let layer = TcbArc::new(CountFs::default());
        let layerfs: TcbArc<dyn FsInstance> = layer.clone();
        let (low, top) = ("/__narf_umount_layer", "/__narf_umount_overlay");
        let Ok(low_handle) = crate::registry().mount_arc(&auth, low, layerfs.clone()) else {
            return TestResult::Fail("mount failed");
        };
        let Some(active) = super::active_of(&*layerfs) else {
            return TestResult::Fail("a mounted superblock is not active");
        };
        let overlay = crate::OverlayFs::new_read_only("overlay", alloc::vec![layer.root()])
            .on_mounts(alloc::vec![active]);
        let Ok(top_handle) = crate::registry().mount_arc(&auth, top, TcbArc::new(overlay)) else {
            return TestResult::Fail("overlay mount failed");
        };
        let _ = crate::registry().unmount(&low_handle, low);
        let early = layer.root.syncs.load(Ordering::Acquire);
        let _ = crate::registry().unmount(&top_handle, top);
        if early != 0 {
            return TestResult::Fail("a layer was shut down under its overlay");
        }
        // The overlay's sync reaches the layer as well, before the layer's own.
        if layer.root.syncs.load(Ordering::Acquire) != 2 || super::active_of(&*layerfs).is_some() {
            return TestResult::Fail("the overlay's unmount did not shut its layer down");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "filesystem/umount",
        smoke_umount_of_a_layer_waits_for_the_overlay
    );

    /// A reference that outlives the mount — an open file on a lazily
    /// detached mount holds one — moves the shutdown to the moment it is
    /// dropped, and a destructor queues it (`delayed_mntput`):
    /// `flush_deactivations` runs it.
    fn smoke_umount_sync_waits_for_the_last_reference() -> TestResult {
        let auth = crate::bootstrap_mount_authority();
        let fs = TcbArc::new(CountFs::default());
        let dynfs: TcbArc<dyn FsInstance> = fs.clone();
        let path = "/__narf_umount_sync_lazy";
        let Ok(handle) = crate::registry().mount_arc(&auth, path, dynfs.clone()) else {
            return TestResult::Fail("mount failed");
        };
        // What an open file description takes through its mount.
        let pin = super::activate(&dynfs, None);
        let _ = crate::registry().unmount(&handle, path);
        let detached = fs.root.syncs.load(Ordering::Acquire);
        let shutdowns = super::shutdowns();
        drop(pin);
        // The runner's flush drives the executor: `wait_sync` here spun
        // without it, forever when the shutdown worker sat on this CPU.
        let settled = crate::__test_flush_deactivations();
        let closed = fs.root.syncs.load(Ordering::Acquire);
        if !settled {
            return TestResult::Fail("the deferred shutdown did not settle");
        }
        if detached != 0 {
            return TestResult::Fail("the superblock was synced while a reference was still held");
        }
        if closed != 1 || super::shutdowns() <= shutdowns {
            return TestResult::Fail(
                "dropping the last reference did not shut the superblock down",
            );
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "filesystem/umount",
        smoke_umount_sync_waits_for_the_last_reference
    );

    /// The active reference an open file holds answers its superblock's
    /// `s_flags` live: `MS_SYNC`/`MS_DIRSYNC` recorded at mount, and a
    /// remount to `async` clearing `SB_SYNCHRONOUS` for files already open
    /// (`IS_SYNC(inode)` reads the superblock at write time). Recording a
    /// sync flag also arms the sticky `any_sync` gate the write path
    /// tests first.
    fn smoke_super_active_reports_live_sb_sync_flags() -> TestResult {
        use crate::sb_flags::{DIRSYNC, SYNCHRONOUS};
        let fs = TcbArc::new(CountFs::default());
        let dynfs: TcbArc<dyn FsInstance> = fs.clone();
        let pin = super::activate(&dynfs, None);
        if pin.sb_flags() & (SYNCHRONOUS | DIRSYNC) != 0 {
            return TestResult::Fail("a fresh superblock claimed sync flags");
        }
        crate::sb_flags::update(&dynfs, SYNCHRONOUS | DIRSYNC, SYNCHRONOUS | DIRSYNC);
        if pin.sb_flags() & (SYNCHRONOUS | DIRSYNC) != SYNCHRONOUS | DIRSYNC
            || !crate::sb_flags::any_sync()
        {
            return TestResult::Fail("the mount's sync flags did not reach the active reference");
        }
        // `remount,async`: in MS_RMT_MASK, so the bit clears live.
        crate::sb_flags::update(&dynfs, 0, SYNCHRONOUS);
        if pin.sb_flags() & SYNCHRONOUS != 0 || pin.sb_flags() & DIRSYNC == 0 {
            return TestResult::Fail("a remount to async did not clear SB_SYNCHRONOUS live");
        }
        drop(pin);
        let _ = crate::__test_flush_deactivations();
        TestResult::Pass
    }
    kernel_test_in!(
        "filesystem/umount",
        smoke_super_active_reports_live_sb_sync_flags
    );
}
