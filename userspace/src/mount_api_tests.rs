// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Last-file-reference ownership for filesystem contexts and detached mounts.
use super::*;
use core::sync::atomic::AtomicUsize;
use narf_kernel_test::{kernel_test_in, TestResult};
use narf_lib::tcb_arena::TcbArc;

struct EmptyDir;
impl narf_filesystem::DirOps for EmptyDir {
    fn lookup(&self, _: &str) -> Option<TcbArc<dyn FileOps>> {
        None
    }
    fn iter<'a>(
        &'a self,
    ) -> alloc::boxed::Box<dyn Iterator<Item = narf_filesystem::DirEntry> + 'a> {
        alloc::boxed::Box::new(core::iter::empty())
    }
}

struct ReleaseProbe(Arc<AtomicUsize>);
impl FsInstance for ReleaseProbe {
    fn root(&self) -> TcbArc<dyn narf_filesystem::DirOps> {
        TcbArc::new(EmptyDir)
    }
    fn name(&self) -> &str {
        "mount-release-probe"
    }
}
impl Drop for ReleaseProbe {
    fn drop(&mut self) {
        // Destruction may reenter filesystem code. Check both locks
        // without hanging the regression if one is accidentally retained.
        let unlocked = CONTEXTS.try_lock().is_some() && MOUNTS.try_lock().is_some();
        self.0
            .store(if unlocked { 1 } else { 2 }, Ordering::Relaxed);
    }
}

fn context_file(released: &Arc<AtomicUsize>) -> TcbArc<dyn FileOps> {
    let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
    let made_in = ContextNamespaces::of_caller();
    with_contexts(|contexts| {
        contexts.insert(
            id,
            FsContext {
                fsname: String::from("mount-release-probe"),
                created: Some(TcbArc::new(ReleaseProbe(released.clone()))),
                active: None,
                options: BTreeMap::new(),
                sb_flags: 0,
                sb_mask: 0,
                uid: 0,
                gid: 0,
                phase: CtxPhase::AwaitingMount,
                made_in,
                _memory: narf_memory::KernelCharge::NONE,
            },
        )
    });
    TcbArc::new(FsContextFile { id })
}

fn entry(ops: TcbArc<dyn FileOps>) -> fd::FdEntry {
    fd::FdEntry {
        ops,
        offset: 0,
        flags: 0,
        status_flags: 0,
    }
}

fn smoke_fscontext_last_close_releases_filesystem() -> TestResult {
    let released = Arc::new(AtomicUsize::new(0));
    let mut parent = fd::FdTable::new();
    let mut child = fd::FdTable::new();
    let file = context_file(&released);
    let id = file.fs_context_id().unwrap();
    let first = parent.open(entry(file)).unwrap();
    let duplicate = parent.duplicate(first, 0, 0).unwrap();
    // fd::fork clones each FdEntry; the inherited FileOps must own the same
    // context even after all aliases in the parent have closed.
    let inherited = child.open(parent.get(first).unwrap().clone()).unwrap();
    parent.close(first);
    parent.close(duplicate);
    if released.load(Ordering::Relaxed) != 0
        || !with_contexts(|contexts| contexts.contains_key(&id))
    {
        return TestResult::Fail("context released before inherited fd closed");
    }
    child.close(inherited);
    if released.load(Ordering::Relaxed) != 1 || with_contexts(|contexts| contexts.contains_key(&id))
    {
        return TestResult::Fail("context leaked or filesystem dropped under registry lock");
    }
    TestResult::Pass
}
kernel_test_in!(
    "userspace/mount-api",
    smoke_fscontext_last_close_releases_filesystem
);

fn smoke_fscontext_failed_fd_install_releases_filesystem() -> TestResult {
    let released = Arc::new(AtomicUsize::new(0));
    let file = context_file(&released);
    let id = file.fs_context_id().unwrap();
    let mut table = fd::FdTable::new();
    table.set_nofile_limit(0);
    if table.open(entry(file)).is_some()
        || released.load(Ordering::Relaxed) != 1
        || with_contexts(|contexts| contexts.contains_key(&id))
    {
        return TestResult::Fail("failed fd installation leaked filesystem context");
    }
    TestResult::Pass
}
kernel_test_in!(
    "userspace/mount-api",
    smoke_fscontext_failed_fd_install_releases_filesystem
);

fn smoke_detached_mount_last_close_releases_tree_and_attrs() -> TestResult {
    let root_released = Arc::new(AtomicUsize::new(0));
    let child_released = Arc::new(AtomicUsize::new(0));
    let fs: TcbArc<dyn FsInstance> = TcbArc::new(ReleaseProbe(root_released.clone()));
    // An independently retained namespace mount must survive handle close.
    let namespace_mount = fs.clone();
    let root = MountRoot::of(&fs);
    let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
    with_mounts(|mounts| {
        mounts.insert(
            id,
            MountObject {
                fs,
                descendants: alloc::vec![TreeMount {
                    path: String::from("/child"),
                    fs: TcbArc::new(ReleaseProbe(child_released.clone())),
                    flags: 0,
                    devname: None,
                    propagation: MountPropagation::default(),
                    active: None,
                }],
                flags: narf_filesystem::mnt_flags::READONLY,
                devname: None,
                propagation: MountPropagation::default(),
                active: None,
            },
        )
    });
    let first = TcbArc::new(MountObjectFile::new(id, root));
    let alias = first.clone();
    drop(first);
    if !with_mounts(|mounts| mounts.contains_key(&id)) {
        return TestResult::Fail("detached mount released before final alias");
    }
    drop(alias);
    if with_mounts(|mounts| mounts.contains_key(&id))
        || child_released.load(Ordering::Relaxed) != 1
        || root_released.load(Ordering::Relaxed) != 0
    {
        return TestResult::Fail("detached tree leaked or namespace mount released");
    }
    drop(namespace_mount);
    if root_released.load(Ordering::Relaxed) != 1 {
        return TestResult::Fail("last namespace reference did not release filesystem");
    }
    TestResult::Pass
}
kernel_test_in!(
    "userspace/mount-api",
    smoke_detached_mount_last_close_releases_tree_and_attrs
);

fn close_fixture_fd(task: u64, fd_no: u32) {
    let entry = fd::with_table(task, |table| table.take(fd_no));
    drop(entry);
    fd::detach(task);
}

fn smoke_fscontext_operation_pins_state_after_concurrent_close() -> TestResult {
    const TASK: u64 = 0x4d4f_554e_5401;
    let released = Arc::new(AtomicUsize::new(0));
    let file = context_file(&released);
    let fd_no = fd::with_table(TASK, |table| table.open(entry(file)))
        .flatten()
        .unwrap();
    let (id, operation) = context_of(TASK, fd_no).unwrap();
    // Model another thread closing every descriptor while CMD_CREATE is
    // outside CONTEXTS constructing its filesystem. fdget pins the file.
    close_fixture_fd(TASK, fd_no);
    let still_present = with_contexts(|contexts| {
        contexts.get_mut(&id).is_some_and(|context| {
            context.phase = CtxPhase::AwaitingMount;
            true
        })
    });
    if !still_present || released.load(Ordering::Relaxed) != 0 {
        return TestResult::Fail("concurrent close destroyed in-flight filesystem context");
    }
    drop(operation);
    if with_contexts(|contexts| contexts.contains_key(&id)) || released.load(Ordering::Relaxed) != 1
    {
        return TestResult::Fail("completed operation retained filesystem context");
    }
    TestResult::Pass
}
kernel_test_in!(
    "userspace/mount-api",
    smoke_fscontext_operation_pins_state_after_concurrent_close
);

fn smoke_mount_operation_pins_attrs_after_concurrent_close() -> TestResult {
    const TASK: u64 = 0x4d4f_554e_5402;
    let released = Arc::new(AtomicUsize::new(0));
    let fs: TcbArc<dyn FsInstance> = TcbArc::new(ReleaseProbe(released.clone()));
    let root = MountRoot::of(&fs);
    let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
    with_mounts(|mounts| {
        mounts.insert(
            id,
            MountObject {
                fs,
                descendants: alloc::vec::Vec::new(),
                flags: 0,
                devname: None,
                propagation: MountPropagation::default(),
                active: None,
            },
        )
    });
    let fd_no = fd::with_table(TASK, |table| {
        table.open(entry(TcbArc::new(MountObjectFile::new(id, root))))
    })
    .flatten()
    .unwrap();
    let (mid, operation) = mount_of(TASK, fd_no).unwrap();
    close_fixture_fd(TASK, fd_no);
    if !with_mounts(|mounts| mounts.contains_key(&mid)) || released.load(Ordering::Relaxed) != 0 {
        return TestResult::Fail("concurrent close destroyed in-flight mount");
    }
    let set = set_detached_attr(
        mid,
        None,
        &MountAttr {
            attr_set: MOUNT_ATTR_RDONLY,
            attr_clr: 0,
            propagation: 0,
            idmap: IdmapChange::Keep,
        },
        false,
        false,
    );
    if set.is_err() {
        return TestResult::Fail("changing a detached mount failed");
    }
    drop(operation);
    if with_mounts(|mounts| mounts.contains_key(&mid)) || released.load(Ordering::Relaxed) != 1 {
        return TestResult::Fail("operation completion resurrected abandoned mount attributes");
    }
    TestResult::Pass
}
kernel_test_in!(
    "userspace/mount-api",
    smoke_mount_operation_pins_attrs_after_concurrent_close
);

/// A mount that is not attached keeps its superblock active, as one in a mount
/// table does (`mnt->mnt.mnt_sb`): an unmount of what it was copied from does not
/// shut that down, closing its descriptor does. An `O_PATH` one keeps only that of
/// the mount it is on.
fn smoke_detached_mount_keeps_its_superblock() -> TestResult {
    const TOP: &str = "/__narf_detached_top";
    const BELOW: &str = "/__narf_detached_top/below";
    let auth = narf_filesystem::bootstrap_mount_authority();
    let registry = narf_filesystem::registry();
    let active = |fs: &TcbArc<dyn FsInstance>| narf_filesystem::active_of(&**fs).is_some();
    for (purpose, want) in [
        (CloneFor::Detached, [true, true]),
        (CloneFor::Walk, [true, false]),
    ] {
        let mounted = ["top", "below"]
            .map(|name| TcbArc::new(narf_filesystem::MemFs::new(name)) as TcbArc<_>);
        let [top, below]: &[TcbArc<dyn FsInstance>; 2] = &mounted;
        let _ = crate::handlers::poll_blocking(top.root().mkdir("below"));
        let (Ok(on_top), Ok(on_below)) = (
            registry.mount_arc(&auth, TOP, top.clone()),
            registry.mount_arc(&auth, BELOW, below.clone()),
        ) else {
            return TestResult::Fail("mount failed");
        };
        let tree = registry.clone_mount_tree(TOP, true, purpose);
        let unmounted =
            registry.unmount(&on_below, BELOW).is_ok() && registry.unmount(&on_top, TOP).is_ok();
        let Some(mount) = tree.ok().and_then(MountObject::from_tree) else {
            return TestResult::Fail("the mounts were not copied");
        };
        if !unmounted {
            return TestResult::Fail("unmount failed");
        }
        let root = MountRoot::of(&mount.fs);
        let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
        with_mounts(|mounts| mounts.insert(id, mount));
        let file = MountObjectFile::new(id, root);
        if [active(top), active(below)] != want {
            return TestResult::Fail("a copied mount keeps the wrong superblocks");
        }
        // As `move_mount` does; what it attached may be unmounted before the
        // descriptor is closed.
        drop(with_mounts(|mounts| mounts.remove(&id)));
        if [active(top), active(below)] != [true, false] {
            return TestResult::Fail("the descriptor of an attached mount does not keep it");
        }
        drop(file);
        if active(top) || active(below) {
            return TestResult::Fail("closing the mount left its superblock active");
        }
    }
    let _ = narf_filesystem::__test_flush_deactivations();
    TestResult::Pass
}
kernel_test_in!(
    "userspace/mount-api",
    smoke_detached_mount_keeps_its_superblock
);

/// So does a filesystem context, from `FSCONFIG_CMD_CREATE` on: what was made
/// and never mounted is shut down with the last descriptor.
fn smoke_fscontext_keeps_its_superblock() -> TestResult {
    let fs: TcbArc<dyn FsInstance> = TcbArc::new(narf_filesystem::MemFs::new("context"));
    let Ok(active) = narf_filesystem::activate_created(&fs, Some("none")) else {
        return TestResult::Fail("a new filesystem did not become active");
    };
    let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
    let made_in = ContextNamespaces::of_caller();
    with_contexts(|contexts| {
        contexts.insert(
            id,
            FsContext {
                fsname: String::from("context"),
                created: Some(fs.clone()),
                active: Some(active),
                options: BTreeMap::new(),
                sb_flags: 0,
                sb_mask: 0,
                uid: 0,
                gid: 0,
                phase: CtxPhase::AwaitingMount,
                made_in,
                _memory: narf_memory::KernelCharge::NONE,
            },
        )
    });
    let file = FsContextFile { id };
    let held = narf_filesystem::active_of(&*fs).is_some();
    drop(file);
    if !held || narf_filesystem::active_of(&*fs).is_some() {
        return TestResult::Fail("the superblock does not go with the context");
    }
    if !narf_filesystem::__test_flush_deactivations() || TcbArc::strong_count(&fs) != 1 {
        return TestResult::Fail("a filesystem that was never mounted was not shut down");
    }
    TestResult::Pass
}
kernel_test_in!("userspace/mount-api", smoke_fscontext_keeps_its_superblock);
