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
//! `kill_sb` → `generic_shutdown_super`, whose first act is
//! `sync_filesystem`: everything the filesystem had written only in memory
//! or deferred to its `sync_fs` (FAT's FSInfo, a btrfs transaction) reaches
//! the disk before the device can be detached.
//!
//! NARF's equivalent is [`SuperActive`]: one per superblock
//! (`FsInstance::backing_identity`), shared through an `Arc` by every
//! [`crate::Mount`] of it — a bind, a namespace's copy and `pivot_root`'s
//! reattachment hold the original's — and by every open file description
//! opened through one. The last reference shuts the superblock down: a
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

use alloc::collections::BTreeMap;
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use core::fmt;
use core::future::poll_fn;
use core::sync::atomic::{AtomicU64, Ordering};
use core::task::{Poll, Waker};

use narf_lib::sync::IrqSafeSpinLock;

use crate::{FsError, FsInstance, ModuleMountPins};

/// One superblock's active state — Linux's `s_active` count is the
/// `Arc`'s strong count.
pub struct SuperActive {
    identity: usize,
    /// `None` only once the shutdown has taken it.
    inner: Option<Shutdown>,
}

/// What the last reference shuts down.
struct Shutdown {
    fs: Arc<dyn FsInstance>,
    /// The hold on the filesystem's (and its device's) module, released
    /// after the sync — `put_filesystem` after `kill_sb`.
    _module_pins: Option<Arc<ModuleMountPins>>,
}

impl fmt::Debug for SuperActive {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SuperActive")
            .field("fs", &self.inner.as_ref().map(|inner| inner.fs.name()))
            .finish_non_exhaustive()
    }
}

/// The live [`SuperActive`] of each superblock, by backing identity.
static ACTIVE: IrqSafeSpinLock<BTreeMap<usize, Weak<SuperActive>>> =
    IrqSafeSpinLock::new(BTreeMap::new());

/// Take an active reference on `fs`'s superblock: the existing one's, or a
/// new one holding `module_pins` (`sget` + `grab_super`, or a fresh
/// superblock).
pub(crate) fn activate(
    fs: &Arc<dyn FsInstance>,
    module_pins: Option<Arc<ModuleMountPins>>,
) -> Arc<SuperActive> {
    let identity = fs.backing_identity();
    let mut live = ACTIVE.lock();
    if let Some(active) = live.get(&identity).and_then(Weak::upgrade) {
        return active;
    }
    let active = Arc::new(SuperActive {
        identity,
        inner: Some(Shutdown {
            fs: Arc::clone(fs),
            _module_pins: module_pins,
        }),
    });
    live.insert(identity, Arc::downgrade(&active));
    active
}

/// Every superblock with an active reference: the mounted ones and those
/// lazily detached with files still open on them. Linux's `iterate_supers`
/// walks `super_blocks`, which a detached superblock stays on until its last
/// reference goes, so `sync(2)` still reaches it.
pub(crate) fn active_filesystems() -> Vec<Arc<dyn FsInstance>> {
    let live: Vec<Arc<SuperActive>> = ACTIVE.lock().values().filter_map(Weak::upgrade).collect();
    let filesystems = live
        .iter()
        .filter_map(|active| active.inner.as_ref().map(|inner| Arc::clone(&inner.fs)))
        .collect();
    // Released outside the lock: one may be its superblock's last.
    drop(live);
    filesystems
}

impl SuperActive {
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

/// Release `active` and, when it was the superblock's last reference, shut
/// the superblock down before returning (`cleanup_mnt` from task work).
/// Errors are not returned: `generic_shutdown_super` ignores them too.
pub(crate) fn deactivate(active: Arc<SuperActive>) {
    let Some(mut last) = Arc::into_inner(active) else {
        return;
    };
    if let Some(shutdown) = last.inner.take() {
        last.unregister();
        // A syscall parks its task; boot code and the kernel tests take the
        // idling wait a device interrupt ends (see `mount_wait`).
        crate::fs_registry::mount_wait(run(shutdown));
    }
}

/// `sync_filesystem`: write out everything `fs` holds for its disk, unless
/// the superblock is read-only (nothing can be dirty, and a read-only
/// device must not be written).
pub async fn sync_filesystem(fs: &Arc<dyn FsInstance>) -> Result<(), FsError> {
    if crate::sb_flags::of(fs) & crate::sb_flags::RDONLY != 0 {
        return Ok(());
    }
    crate::sync_all::sync_one(fs).await
}

static SHUTDOWNS: AtomicU64 = AtomicU64::new(0);

/// Superblock shutdowns completed this boot.
pub fn shutdowns() -> u64 {
    SHUTDOWNS.load(Ordering::Acquire)
}

/// `generic_shutdown_super`'s sync, the writeback context's teardown
/// (`bdi_unregister`), then the module release.
async fn run(shutdown: Shutdown) {
    // `kill_sb`'s filesystem part comes first (`fuse_kill_sb_anon` aborts
    // the connection before `kill_anon_super` syncs).
    shutdown.fs.kill_sb();
    let _ = sync_filesystem(&shutdown.fs).await;
    // Nothing writes back to a superblock that is gone: inodes a failed
    // sync left dirty are let go rather than kept for a flusher. Wait for
    // a flusher pass that is running to return first, so unmount does not
    // return while a pass is still writing to the volume.
    if let Some(bdi) = shutdown.fs.bdi() {
        bdi.unregister_and_wait().await;
    }
    drop(shutdown);
    SHUTDOWNS.fetch_add(1, Ordering::AcqRel);
}

/// Shutdowns queued by a destructor, and the ones being run.
struct Deferred {
    queue: Vec<Shutdown>,
    /// Shutdowns taken off the queue and not finished yet.
    running: usize,
    /// A worker task is scheduled or running, and looks at the queue again
    /// before it ends.
    worker: bool,
    /// [`flush_deactivations`] callers waiting for `running` to drain.
    waiters: Vec<Waker>,
}

static DEFERRED: IrqSafeSpinLock<Deferred> = IrqSafeSpinLock::new(Deferred {
    queue: Vec::new(),
    running: 0,
    worker: false,
    waiters: Vec::new(),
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
        narf_scheduler::spawn_stackful_with_spec(
            async { while run_next(true).await {} },
            narf_scheduler::TaskSpec::kernel_any(),
            narf_scheduler::StackfulOptions::default(),
        );
    }
}

/// Run one queued shutdown; false once the queue is empty. The worker
/// (`worker`) gives up its claim under the same lock that saw the queue
/// empty, so a shutdown queued after that starts a new one.
async fn run_next(worker: bool) -> bool {
    let next = {
        let mut deferred = DEFERRED.lock();
        let next = deferred.queue.pop();
        match next {
            Some(_) => deferred.running += 1,
            None if worker => deferred.worker = false,
            None => {}
        }
        next
    };
    let Some(shutdown) = next else {
        return false;
    };
    let _running = Running;
    run(shutdown).await;
    true
}

/// One shutdown counted in `running`. The count comes down when the
/// shutdown finishes, and also when the caller drops the future running it
/// (a flush the kernel-test driver gave up on): left up, every later flush
/// waited on a shutdown nobody was running.
struct Running;

impl Drop for Running {
    fn drop(&mut self) {
        let waiters = {
            let mut deferred = DEFERRED.lock();
            deferred.running -= 1;
            if deferred.running == 0 && deferred.queue.is_empty() {
                core::mem::take(&mut deferred.waiters)
            } else {
                Vec::new()
            }
        };
        for waiter in waiters {
            waiter.wake();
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
            if !deferred.queue.is_empty() {
                // Queued after the loop above looked: take it here too.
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
    use core::sync::atomic::{AtomicUsize, Ordering};

    use narf_kernel_test::{kernel_test_in, TestResult};

    use crate::{DirEntry, DirOps, FileOps, FsFuture, FsInstance};

    #[derive(Debug, Default)]
    struct CountDir {
        syncs: AtomicUsize,
    }

    impl DirOps for CountDir {
        fn lookup(&self, _name: &str) -> Option<Arc<dyn FileOps>> {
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
        root: Arc<CountDir>,
    }

    impl FsInstance for CountFs {
        fn root(&self) -> Arc<dyn DirOps> {
            self.root.clone()
        }
        fn name(&self) -> &str {
            "umount-sync-count"
        }
    }

    /// `deactivate_super`: a superblock is synced when its LAST mount goes,
    /// once, wherever its mounts are — two mounts of it, a bind of one, and
    /// a private namespace's copies of all three. An unmount that leaves
    /// another mount of it syncs nothing.
    fn smoke_umount_syncs_the_superblock_on_last_unmount() -> TestResult {
        let auth = crate::bootstrap_mount_authority();
        let reg = crate::registry();
        let fs = Arc::new(CountFs::default());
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
        let fs = Arc::new(CountFs::default());
        let dynfs: Arc<dyn FsInstance> = fs.clone();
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

    /// A reference that outlives the mount — an open file on a lazily
    /// detached mount holds one — moves the shutdown to the moment it is
    /// dropped, and a destructor queues it (`delayed_mntput`):
    /// `flush_deactivations` runs it.
    fn smoke_umount_sync_waits_for_the_last_reference() -> TestResult {
        let auth = crate::bootstrap_mount_authority();
        let fs = Arc::new(CountFs::default());
        let dynfs: Arc<dyn FsInstance> = fs.clone();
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
}
