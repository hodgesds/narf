// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Last-file-reference ownership for filesystem contexts and detached mounts.
use super::*;
use core::sync::atomic::AtomicUsize;
use narf_kernel_test::{kernel_test_in, TestResult};

struct EmptyDir;
impl narf_filesystem::DirOps for EmptyDir {
    fn lookup(&self, _: &str) -> Option<Arc<dyn FileOps>> {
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
    fn root(&self) -> Arc<dyn narf_filesystem::DirOps> {
        Arc::new(EmptyDir)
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

fn context_file(released: &Arc<AtomicUsize>) -> Arc<dyn FileOps> {
    let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
    with_contexts(|contexts| {
        contexts.insert(
            id,
            FsContext {
                fsname: String::from("mount-release-probe"),
                created: Some(Arc::new(ReleaseProbe(released.clone()))),
                options: BTreeMap::new(),
                sb_flags: 0,
                sb_mask: 0,
                uid: 0,
                gid: 0,
                phase: CtxPhase::AwaitingMount,
            },
        )
    });
    Arc::new(FsContextFile { id })
}

fn entry(ops: Arc<dyn FileOps>) -> fd::FdEntry {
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
    let fs: Arc<dyn FsInstance> = Arc::new(ReleaseProbe(root_released.clone()));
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
                    fs: Arc::new(ReleaseProbe(child_released.clone())),
                    flags: 0,
                    devname: None,
                    propagation: MountPropagation::default(),
                }],
                flags: narf_filesystem::mnt_flags::READONLY,
                devname: None,
                propagation: MountPropagation::default(),
            },
        )
    });
    let first = Arc::new(MountObjectFile::new(id, root));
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
    let fs: Arc<dyn FsInstance> = Arc::new(ReleaseProbe(released.clone()));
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
            },
        )
    });
    let fd_no = fd::with_table(TASK, |table| {
        table.open(entry(Arc::new(MountObjectFile::new(id, root))))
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
