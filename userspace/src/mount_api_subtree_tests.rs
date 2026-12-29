// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: 2026 NARF contributors
// Linux semantic reference: b90c984d615e8ce2af96f5b1411a962d83fed2ad,
// fs/namespace.c::vfs_open_tree/copy_tree/clone_mnt and fs/namei.c.
// NARF reference: https://github.com/hodgesds/narf, userspace/src/mount_api.rs
// and filesystem/src/lib.rs at 8e16087caf54b97590fd0bb1ed7710d6ce8f2b80.
// These fixtures exercise NARF-owned detached inode and subtree adapters.

use super::*;
use narf_kernel_test::{kernel_test_in, TestResult};
use narf_lib::tcb_arena::TcbArc;

fn check(f: impl FnOnce() -> Result<(), &'static str>) -> TestResult {
    match f() {
        Ok(()) => TestResult::Pass,
        Err(message) => TestResult::Fail(message),
    }
}

/// A private mount of `fs` at `path` in a detached tree.
fn tree_mount(path: &str, fs: TcbArc<dyn FsInstance>) -> TreeMount {
    TreeMount {
        path: String::from(path),
        fs,
        flags: 0,
        devname: None,
        propagation: MountPropagation::default(),
        active: None,
    }
}

fn fixture() -> Result<(MountObject, u64), &'static str> {
    let fs: TcbArc<dyn FsInstance> = TcbArc::new(narf_filesystem::MemFs::new("detached-parent"));
    let root = fs.root();
    let sub = crate::handlers::poll_blocking(root.mkdir("sub"))
        .and_then(Result::ok)
        .ok_or("subdirectory creation failed")?;
    crate::handlers::poll_blocking(sub.create("marker"))
        .and_then(Result::ok)
        .ok_or("marker creation failed")?;
    crate::handlers::poll_blocking(sub.mkdir("mounted"))
        .and_then(Result::ok)
        .ok_or("mountpoint creation failed")?;
    crate::handlers::poll_blocking(root.symlink("relative", "sub"))
        .and_then(Result::ok)
        .ok_or("relative symlink creation failed")?;
    crate::handlers::poll_blocking(root.symlink("absolute", "/sub"))
        .and_then(Result::ok)
        .ok_or("absolute symlink creation failed")?;
    let mounted: TcbArc<dyn FsInstance> = TcbArc::new(narf_filesystem::MemFs::with_seeds(
        "detached-child",
        &[("child-marker", b"child")],
    ));
    let unrelated: TcbArc<dyn FsInstance> =
        TcbArc::new(narf_filesystem::MemFs::new("detached-sibling"));
    Ok((
        MountObject {
            fs,
            descendants: alloc::vec![
                tree_mount("/sub/mounted", mounted),
                tree_mount("/sibling", unrelated),
            ],
            flags: 0,
            devname: Some(String::from("source-device")),
            propagation: MountPropagation::default(),
            active: None,
        },
        sub.ino(),
    ))
}

fn smoke_detached_clone_reroots_inode_and_descendants() -> TestResult {
    check(|| {
        let (base, sub_ino) = fixture()?;
        let selected = base
            .clone_relative("sub", CloneFor::Detached, true, false)
            .map_err(|_| "subtree lookup failed")?;
        if selected.fs.root().ino() != sub_ino
            || selected.fs.show_root() != "/sub"
            || selected.descendants.len() != 1
            || selected.descendants[0].path != "/mounted"
        {
            return Err("detached clone retained its old root or unrelated child mounts");
        }
        if !selected
            .fs
            .root()
            .lookup("marker")
            .is_some_and(|f| f.stat().mode.file_type == narf_filesystem::FileType::File)
        {
            return Err("selected directory does not expose its own file");
        }
        let leaf = selected
            .clone_relative("mounted/child-marker", CloneFor::Detached, true, false)
            .map_err(|_| "descendant mount lookup failed")?;
        let file = leaf.fs.root_file().ok_or("file clone became a directory")?;
        let descriptor = MountObjectFile::new(u64::MAX, MountRoot::of(&leaf.fs));
        if descriptor.ino() != file.ino()
            || descriptor.inode_attrs().dev != file.inode_attrs().dev
            || descriptor.stat().mode.file_type != narf_filesystem::FileType::File
            || descriptor.as_dir().is_some()
            || !leaf.descendants.is_empty()
        {
            return Err("detached file fd does not describe its selected inode");
        }
        if leaf
            .clone_relative(".", CloneFor::Detached, false, false)
            .err()
            != Some(ENOTDIR)
            || leaf
                .clone_relative("", CloneFor::Detached, false, false)
                .is_err()
        {
            return Err("file-root empty path and directory traversal were confused");
        }
        if base
            .clone_relative("missing", CloneFor::Detached, false, false)
            .err()
            != Some(ENOENT)
        {
            return Err("noncloning missing lookup succeeded with an ancestor");
        }
        Ok(())
    })
}
kernel_test_in!(
    "userspace/mount",
    smoke_detached_clone_reroots_inode_and_descendants
);

/// Without OPEN_TREE_CLONE the fd is for a place, and has every mount there. A
/// clone has no unbindable one, and is refused without one locked in place.
fn smoke_detached_place_keeps_every_mount() -> TestResult {
    check(|| {
        let (mut base, _) = fixture()?;
        base.descendants[0]
            .propagation
            .change(MntPropagation::Unbindable);
        let below = |base: &MountObject, purpose, recursive| {
            base.clone_relative("sub", purpose, recursive, false)
                .map(|mount| mount.descendants.len())
        };
        if below(&base, CloneFor::Walk, false) != Ok(1)
            || below(&base, CloneFor::Detached, true) != Ok(0)
        {
            return Err("an unbindable mount is not on the place, or is in a clone of it");
        }
        base.descendants[0].flags = mnt_flags::LOCKED;
        if below(&base, CloneFor::Walk, false) != Ok(1)
            || below(&base, CloneFor::Detached, true) != Err(EPERM)
            || below(&base, CloneFor::Detached, false) != Err(EINVAL)
        {
            return Err("a clone was made without a mount that is locked in place");
        }
        Ok(())
    })
}
kernel_test_in!("userspace/mount", smoke_detached_place_keeps_every_mount);

fn smoke_detached_clone_walks_links_and_checks_dot_components() -> TestResult {
    check(|| {
        let (base, sub_ino) = fixture()?;
        for path in ["relative", "sub/../sub", "../../sub"] {
            let selected = base
                .clone_relative(path, CloneFor::Detached, false, false)
                .map_err(|_| "directory link/dot lookup failed")?;
            if selected.fs.root().ino() != sub_ino || !selected.descendants.is_empty() {
                return Err("detached lookup escaped its root or changed selected inode");
            }
        }
        let symlink = base
            .clone_relative("relative", CloneFor::Detached, false, true)
            .map_err(|_| "nofollow lookup failed")?;
        if symlink.fs.root_file().map(|f| f.stat().mode.file_type)
            != Some(narf_filesystem::FileType::Symlink)
        {
            return Err("nofollow described the link target");
        }
        for path in ["sub/marker/.", "sub/marker/..", "sub/marker/"] {
            if base
                .clone_relative(path, CloneFor::Detached, false, false)
                .err()
                != Some(ENOTDIR)
            {
                return Err("dot normalization traversed a regular file");
            }
        }
        Ok(())
    })
}
kernel_test_in!(
    "userspace/mount",
    smoke_detached_clone_walks_links_and_checks_dot_components
);

fn smoke_detached_absolute_link_uses_caller_root() -> TestResult {
    check(|| {
        let (base, _) = fixture()?;
        let host: TcbArc<dyn FsInstance> = TcbArc::new(narf_filesystem::MemFs::new("caller-root"));
        let host_sub = crate::handlers::poll_blocking(host.root().mkdir("target"))
            .and_then(Result::ok)
            .ok_or("caller directory creation failed")?;
        crate::handlers::poll_blocking(host_sub.create("caller-marker"))
            .and_then(Result::ok)
            .ok_or("caller marker creation failed")?;
        crate::handlers::poll_blocking(host.root().symlink("sub", "/target"))
            .and_then(Result::ok)
            .ok_or("caller absolute link creation failed")?;
        // It is mounted somewhere, which is all that a walk knows of it.
        let mounted = narf_filesystem::activate_created(&host, None)
            .map_err(|_| "caller root activation failed")?;
        let mut root_calls = 0;
        let selected = base
            .clone_relative_with_root("absolute", CloneFor::Detached, false, false, || {
                root_calls += 1;
                Ok(MountObject {
                    fs: host.clone(),
                    descendants: alloc::vec::Vec::new(),
                    flags: 0,
                    devname: Some(String::from("caller-device")),
                    propagation: MountPropagation::default(),
                    active: None,
                })
            })
            .map_err(|_| "absolute link lookup failed")?;
        if root_calls != 1
            || selected.fs.root().lookup("caller-marker").is_none()
            || selected.fs.root().lookup("marker").is_some()
            || selected.devname.as_deref() != Some("caller-device")
        {
            return Err("absolute link used detached root instead of caller root");
        }
        if !(selected.active.as_ref()).is_some_and(|active| TcbArc::ptr_eq(active, &mounted)) {
            return Err("a copy made through an absolute link does not keep its superblock");
        }
        let link = base
            .clone_relative_with_root("absolute", CloneFor::Detached, false, true, || Err(EIO))
            .map_err(|_| "nofollow unexpectedly consulted caller root")?;
        if link.fs.root_file().map(|f| f.stat().mode.file_type)
            != Some(narf_filesystem::FileType::Symlink)
        {
            return Err("nofollow absolute link changed its selected inode");
        }
        Ok(())
    })
}
kernel_test_in!(
    "userspace/mount",
    smoke_detached_absolute_link_uses_caller_root
);

struct Ctx {
    args: crate::syscall::SyscallArgs,
    ret: Option<SyscallReturn>,
}
impl TrapContext for Ctx {
    fn args(&self) -> &crate::syscall::SyscallArgs {
        &self.args
    }
    fn set_return(&mut self, value: SyscallReturn) {
        self.ret = Some(value);
    }
    fn user_rsp(&self) -> u64 {
        0
    }
    fn rip(&self) -> u64 {
        0
    }
    fn set_rip(&mut self, _: u64) {}
    fn redirect_to_kernel(&mut self, _: u64, _: u64) -> bool {
        false
    }
}
fn test_task() -> u64 {
    0x7b88_f001
}

fn smoke_open_tree_detached_dirfd_preserves_selected_file() -> TestResult {
    let _buffers = crate::handlers::kernel_buffers_guard();
    crate::install_task_id_lookup(test_task);
    crate::handlers::__test_root_dir_reset();
    let result = check(|| {
        let (base, sub_ino) = fixture()?;
        let root = MountRoot::of(&base.fs);
        let mid = NEXT_ID.fetch_add(1, Ordering::Relaxed);
        with_mounts(|m| m.insert(mid, base));
        let fd = install_fd(TcbArc::new(MountObjectFile::new(mid, root)), false)
            .ok_or("source fd installation failed")?;
        let open = |dirfd: u32, path: &[u8], recursive| -> Result<u32, &'static str> {
            let mut ctx = Ctx {
                args: crate::syscall::SyscallArgs {
                    arg0: u64::from(dirfd),
                    arg1: path.as_ptr() as u64,
                    arg2: OPEN_TREE_CLONE | if recursive { AT_RECURSIVE } else { 0 },
                    ..Default::default()
                },
                ret: None,
            };
            sys_open_tree(&mut ctx);
            match ctx.ret {
                Some(ret) if ret.status == SyscallReturn::OK && ret.value as i64 >= 0 => {
                    Ok(ret.value as u32)
                }
                _ => Err("relative open_tree syscall failed"),
            }
        };
        let subfd = open(fd, b"sub\0", true)?;
        let filefd = open(subfd, b"mounted/child-marker\0", false)?;
        let truthful = fd::with_table(test_task(), |table| {
            let dir = table.get(subfd)?;
            let file = table.get(filefd)?;
            Some(
                dir.ops.ino() == sub_ino
                    && dir.ops.as_dir().is_some()
                    && file.ops.stat().mode.file_type == narf_filesystem::FileType::File
                    && file.ops.stat().size == 5
                    && file.ops.as_dir().is_none(),
            )
        })
        .flatten()
            == Some(true);
        if !truthful {
            return Err("syscall fd identity disagrees with selected subtree/file");
        }
        Ok(())
    });
    crate::fd::detach(test_task());
    result
}
kernel_test_in!(
    "userspace/mount",
    smoke_open_tree_detached_dirfd_preserves_selected_file
);
