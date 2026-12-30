// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Linux syscall ABI conformance — mount propagation.
//!
//! `mount(2)` with `MS_SHARED` / `MS_SLAVE` / `MS_PRIVATE` / `MS_UNBINDABLE`
//! and `mount_setattr(2)`'s `propagation`, as `/proc/self/mountinfo` and
//! `statmount(2)` report them and as binds, detached mounts and unmounts obey
//! them. The rules between peer groups themselves are tested in
//! `narf-filesystem` (`propagation_tests`).

use alloc::string::String;
use alloc::sync::Arc;

use narf_filesystem::{FsInstance, MountNamespace};

use crate::abi_test_support::*;
use narf_lib::tcb_arena::TcbArc;

const CLONE_NEWNS: u64 = 0x0002_0000;
const MS_BIND: u64 = 1 << 12;
const MS_REC: u64 = 1 << 14;
const MS_UNBINDABLE: u64 = 1 << 17;
const MS_PRIVATE: u64 = 1 << 18;
const MS_SLAVE: u64 = 1 << 19;
const MS_SHARED: u64 = 1 << 20;
const AT_EMPTY_PATH: u64 = 0x1000;
const AT_RECURSIVE: u64 = 0x8000;
const OPEN_TREE_CLONE: u64 = 1;
const MOVE_MOUNT_F_EMPTY_PATH: u64 = 4;

fn mount(source: &core::ffi::CStr, target: &core::ffi::CStr, flags: u64) -> Option<i64> {
    call(
        Syscall::Mount.raw(),
        a4(
            source.as_ptr() as u64,
            target.as_ptr() as u64,
            c"tmpfs".as_ptr() as u64,
            flags,
            0,
        ),
    )
}

/// `mount(NULL, target, NULL, flags, NULL)`.
fn change_type(target: &core::ffi::CStr, flags: u64) -> Option<i64> {
    call(
        Syscall::Mount.raw(),
        a4(0, target.as_ptr() as u64, 0, flags, 0),
    )
}

fn umount(target: &core::ffi::CStr) -> Option<i64> {
    call(Syscall::Umount2.raw(), a1(target.as_ptr() as u64, 0))
}

/// Make each of `targets` a directory of the initial namespace.
fn make_targets(targets: &[&str]) {
    for target in targets {
        narf_filesystem::__test_ensure_mount_target(target);
    }
}

/// The calling task's mountinfo row for `path`: its mount id and the optional
/// fields before the ` - `, as `/proc/self/mountinfo` prints them.
fn mountinfo_fields(path: &str) -> Option<(u64, String)> {
    let _hook =
        narf_filesystem::procfs::MountinfoHookGuard::install(crate::handlers::proc_ns_mountinfo);
    let fd = call(
        Syscall::Openat.raw(),
        a3(AT_FDCWD, c"/proc/self/mountinfo".as_ptr() as u64, 0, 0),
    )?;
    if fd < 0 {
        return None;
    }
    let mut body = alloc::vec::Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        match call(
            Syscall::Read.raw(),
            a2(fd as u64, buf.as_mut_ptr() as u64, buf.len() as u64),
        ) {
            Some(n) if n > 0 => body.extend_from_slice(&buf[..n as usize]),
            _ => break,
        }
    }
    let _ = call(Syscall::Close.raw(), a0(fd as u64));
    let text = core::str::from_utf8(&body).ok()?;
    let line = text
        .lines()
        .rfind(|line| line.split(' ').nth(4) == Some(path))?;
    let (head, _) = line.split_once(" - ")?;
    let id = head.split(' ').next()?.parse().ok()?;
    let fields: alloc::vec::Vec<&str> = head.split(' ').skip(6).collect();
    Some((id, fields.join(" ")))
}

/// `(mnt_propagation, mnt_peer_group, mnt_master)` from `statmount(2)`.
fn statmount_propagation(id: u64) -> Option<(u64, u64, u64)> {
    const MNT_UNIQUE_ID_OFFSET: u64 = 1 << 31;
    const STATMOUNT_MNT_BASIC: u64 = 2;
    let req: [u64; 4] = [32, id + MNT_UNIQUE_ID_OFFSET, STATMOUNT_MNT_BASIC, 0];
    // `struct statmount`: mnt_propagation, mnt_peer_group and mnt_master are
    // the 64-bit fields at 0x48, 0x50 and 0x58.
    let mut sm = [0u64; 64];
    let ret = call(
        Syscall::Statmount.raw(),
        a3(req.as_ptr() as u64, sm.as_mut_ptr() as u64, 512, 0),
    );
    (ret == Some(0)).then_some((sm[9], sm[10], sm[11]))
}

/// Attach an in-memory filesystem at `path` in `ns`, or in the initial
/// namespace.
fn attach(ns: Option<&MountNamespace>, path: &str) -> Result<(), &'static str> {
    let auth = narf_filesystem::bootstrap_mount_authority();
    let fs: TcbArc<dyn FsInstance> = TcbArc::new(MemFs::new("abi-prop"));
    match ns {
        Some(ns) => ns.mount_arc_on_top(&auth, path, fs, 0, None),
        None => narf_filesystem::registry().mount_arc_on_top(&auth, path, fs, 0, None),
    }
    .map(|_| ())
    .map_err(|_| "attaching an in-memory filesystem failed")
}

fn smoke_abi_propagation_slave_after_unshare() -> TestResult {
    with_setup(|| {
        make_targets(&["/abi-prop"]);
        let result = (|| {
            if mount(c"none", c"/abi-prop", 0) != Some(0)
                || change_type(c"/abi-prop", MS_SHARED) != Some(0)
            {
                return Err("could not set up a shared mount");
            }
            let (_, shared) = mountinfo_fields("/abi-prop").ok_or("no mountinfo row")?;
            let group: u64 = shared
                .strip_prefix("shared:")
                .and_then(|group| group.parse().ok())
                .ok_or("mountinfo does not show the peer group of a shared mount")?;
            if call(Syscall::Unshare.raw(), a0(CLONE_NEWNS)) != Some(0) {
                return Err("unshare(CLONE_NEWNS) failed");
            }
            // What systemd and bubblewrap do right after it.
            if change_type(c"/", MS_REC | MS_SLAVE) != Some(0) {
                return Err("mount(NULL, /, MS_REC|MS_SLAVE) failed");
            }
            let (id, fields) = mountinfo_fields("/abi-prop").ok_or("no mountinfo row")?;
            if fields != alloc::format!("master:{group}") {
                return Err("mountinfo does not show the slave's master and nothing else");
            }
            if statmount_propagation(id) != Some((MS_SLAVE, 0, group)) {
                return Err("statmount does not report the mount as a slave of that group");
            }
            attach(None, "/abi-prop/host")?;
            if mountinfo_fields("/abi-prop/host").is_none() {
                return Err("a host mount under the shared one did not reach the slave");
            }
            if narf_filesystem::registry()
                .unmount_tree("/abi-prop/host")
                .is_err()
                || mountinfo_fields("/abi-prop/host").is_some()
            {
                return Err("the host's unmount did not reach the slave");
            }
            // Back to shared: a group of its own under the same master.
            if change_type(c"/abi-prop", MS_SHARED) != Some(0) {
                return Err("making a slave shared failed");
            }
            let (id, fields) = mountinfo_fields("/abi-prop").ok_or("no mountinfo row")?;
            let own = fields
                .strip_prefix("shared:")
                .and_then(|rest| rest.strip_suffix(&alloc::format!(" master:{group}")))
                .and_then(|own| own.parse::<u64>().ok());
            match own {
                Some(own)
                    if own != group
                        && statmount_propagation(id)
                            == Some((MS_SHARED | MS_SLAVE, own, group)) => {}
                _ => return Err("a shared slave does not show both of its groups"),
            }
            Ok(())
        })();
        crate::handlers::clear_current_mount_namespace_for_test();
        let _ = narf_filesystem::registry().unmount_tree("/abi-prop");
        result
    })
}
kernel_test_in!(
    "syscall_abi/propagation",
    smoke_abi_propagation_slave_after_unshare
);

fn smoke_abi_propagation_unbindable_and_mountpoint_rules() -> TestResult {
    with_setup(|| {
        make_targets(&["/abi-unb", "/abi-unb-to", "/abi-unb-dir"]);
        let bind = |source, target| mount(source, target, MS_BIND);
        let open_tree = || {
            call(
                Syscall::OpenTree.raw(),
                a2(AT_FDCWD, c"/abi-unb".as_ptr() as u64, OPEN_TREE_CLONE),
            )
        };
        let result = (|| {
            if mount(c"none", c"/abi-unb", 0) != Some(0)
                || change_type(c"/abi-unb", MS_UNBINDABLE) != Some(0)
            {
                return Err("could not set up an unbindable mount");
            }
            let (id, fields) = mountinfo_fields("/abi-unb").ok_or("no mountinfo row")?;
            if fields != "unbindable" || statmount_propagation(id) != Some((MS_UNBINDABLE, 0, 0)) {
                return Err("the mount is not reported as unbindable");
            }
            if bind(c"/abi-unb", c"/abi-unb-to") != Some(EINVAL) {
                return Err("binding an unbindable mount must be -EINVAL");
            }
            if open_tree() != Some(EINVAL) {
                return Err("open_tree(OPEN_TREE_CLONE) of an unbindable mount must be -EINVAL");
            }
            if change_type(c"/abi-unb", MS_PRIVATE) != Some(0)
                || bind(c"/abi-unb", c"/abi-unb-to") != Some(0)
            {
                return Err("a mount made private again could not be bound");
            }
            // `do_change_type`: `if (!path_mounted(path)) return -EINVAL;`.
            // runc walks up from its rootfs until this succeeds.
            if change_type(c"/abi-unb-dir", MS_PRIVATE) != Some(EINVAL) {
                return Err("changing the type of a plain directory must be -EINVAL");
            }
            Ok(())
        })();
        for path in ["/abi-unb-to", "/abi-unb"] {
            let _ = narf_filesystem::registry().unmount_tree(path);
        }
        result
    })
}
kernel_test_in!(
    "syscall_abi/propagation",
    smoke_abi_propagation_unbindable_and_mountpoint_rules
);

fn smoke_abi_propagation_detached_mount_keeps_its_group() -> TestResult {
    with_setup(|| {
        make_targets(&["/abi-det", "/abi-det-peer", "/abi-det-own"]);
        let clone_to = |target: &core::ffi::CStr, propagation: u64| {
            let fd = call(
                Syscall::OpenTree.raw(),
                a2(AT_FDCWD, c"/abi-det".as_ptr() as u64, OPEN_TREE_CLONE),
            )
            .filter(|fd| *fd >= 0)
            .ok_or("open_tree(OPEN_TREE_CLONE) failed")? as u64;
            // struct mount_attr { attr_set, attr_clr, propagation, userns_fd }
            let attr: [u64; 4] = [0, 0, propagation, 0];
            let set = propagation == 0
                || call(
                    Syscall::MountSetattr.raw(),
                    a4(
                        fd,
                        c"".as_ptr() as u64,
                        AT_EMPTY_PATH | AT_RECURSIVE,
                        attr.as_ptr() as u64,
                        32,
                    ),
                ) == Some(0);
            let moved = call(
                Syscall::MoveMount.raw(),
                a4(
                    fd,
                    c"".as_ptr() as u64,
                    AT_FDCWD,
                    target.as_ptr() as u64,
                    MOVE_MOUNT_F_EMPTY_PATH,
                ),
            );
            let _ = call(Syscall::Close.raw(), a0(fd));
            if set && moved == Some(0) {
                Ok(())
            } else {
                Err("changing or attaching a detached mount failed")
            }
        };
        let result = (|| {
            if mount(c"none", c"/abi-det", 0) != Some(0)
                || change_type(c"/abi-det", MS_SHARED) != Some(0)
            {
                return Err("could not set up a shared mount");
            }
            let (_, group) = mountinfo_fields("/abi-det").ok_or("no mountinfo row")?;
            clone_to(c"/abi-det-peer", 0)?;
            clone_to(c"/abi-det-own", MS_PRIVATE)?;
            if mountinfo_fields("/abi-det-peer").map(|row| row.1) != Some(group) {
                return Err("a clone of a shared mount did not stay in its peer group");
            }
            if mountinfo_fields("/abi-det-own").map(|row| row.1) != Some(String::new()) {
                return Err("mount_setattr did not make the detached mount private");
            }
            attach(None, "/abi-det/sub")?;
            if mountinfo_fields("/abi-det-peer/sub").is_none()
                || mountinfo_fields("/abi-det-own/sub").is_some()
            {
                return Err("a mount must reach the clone in the group, and only that one");
            }
            Ok(())
        })();
        for path in ["/abi-det-own", "/abi-det-peer", "/abi-det"] {
            let _ = narf_filesystem::registry().unmount_tree(path);
        }
        result
    })
}
kernel_test_in!(
    "syscall_abi/propagation",
    smoke_abi_propagation_detached_mount_keeps_its_group
);

/// `propagate_mount_busy`: an unmount that would take a copy another
/// namespace is using is -EBUSY.
fn smoke_abi_propagation_unmount_sees_busy_copies() -> TestResult {
    with_setup(|| {
        const OTHER_TASK: u64 = 0x5050;
        const SHARER: u64 = 0x5051;
        make_targets(&["/abi-busy", "/abi-busy-other"]);
        let auth = narf_filesystem::bootstrap_mount_authority();
        let result = (|| {
            if mount(c"none", c"/abi-busy", 0) != Some(0)
                || change_type(c"/abi-busy", MS_SHARED) != Some(0)
            {
                return Err("could not set up a shared mount");
            }
            let other = MountNamespace::snapshot_global();
            if other
                .bind_mount_on_top(&auth, "/abi-busy", "/abi-busy-other")
                .is_err()
            {
                return Err("binding the shared mount in the other namespace failed");
            }
            attach(None, "/abi-busy/x")?;
            for task in [OTHER_TASK, SHARER] {
                crate::task::release_task(task);
                let _ = crate::task::Task::new_registered(task, task);
                crate::handlers::install_mount_namespace(task, other.clone());
            }
            crate::handlers::fs_fork(OTHER_TASK, SHARER, true);
            set_task(OTHER_TASK);
            let entered = call(
                Syscall::Chdir.raw(),
                a0(c"/abi-busy-other/x".as_ptr() as u64),
            );
            set_task(FAKE_TASK);
            if entered != Some(0) {
                return Err("chdir into the propagated copy failed");
            }
            if umount(c"/abi-busy/x") != Some(EBUSY) {
                return Err("unmounting a mount with a copy in use must be -EBUSY");
            }
            // The task that shares its fs_struct (CLONE_FS) stays there.
            set_task(OTHER_TASK);
            crate::handlers::clear_current_mount_namespace_for_test();
            set_task(FAKE_TASK);
            crate::handlers::__test_fs_release(OTHER_TASK);
            crate::task::release_task(OTHER_TASK);
            if umount(c"/abi-busy/x") != Some(EBUSY) {
                return Err("a cwd held through a shared fs_struct must be -EBUSY too");
            }
            set_task(SHARER);
            let left = call(Syscall::Chdir.raw(), a0(c"/".as_ptr() as u64));
            set_task(FAKE_TASK);
            if left != Some(0) || umount(c"/abi-busy/x") != Some(0) {
                return Err("the unmount failed once the copy was no longer in use");
            }
            if (other.list().iter())
                .any(|path| path == "/abi-busy/x" || path == "/abi-busy-other/x")
            {
                return Err("the unmount left copies in the other namespace");
            }
            Ok(())
        })();
        for task in [OTHER_TASK, SHARER] {
            set_task(task);
            crate::handlers::clear_current_mount_namespace_for_test();
            crate::handlers::__test_fs_release(task);
            crate::task::release_task(task);
        }
        set_task(FAKE_TASK);
        let _ = narf_filesystem::registry().unmount_tree("/abi-busy");
        result
    })
}
kernel_test_in!(
    "syscall_abi/propagation",
    smoke_abi_propagation_unmount_sees_busy_copies
);

/// A copy goes on the root of the mount that receives it, where a task may
/// have its root directory: PID 1 of an installed system, a pivoted service.
/// It must not cover what that task sees (`mount --bind / /b; mount /b`).
fn smoke_abi_propagation_copy_does_not_cover_a_task_root() -> TestResult {
    with_setup(|| {
        const JAILED: u64 = 0x5052;
        make_targets(&["/abi-jail", "/abi-jail-bind"]);
        narf_filesystem::propagation::install_task_root_hook(crate::handlers::task_roots_in);
        crate::task::release_task(JAILED);
        let _ = crate::task::Task::new_registered(JAILED, JAILED);
        let id_at = |path: &str| narf_filesystem::registry().mount_id_at(path);
        let result = (|| {
            if mount(c"none", c"/abi-jail", 0) != Some(0)
                || change_type(c"/abi-jail", MS_SHARED) != Some(0)
                || mount(c"/abi-jail", c"/abi-jail-bind", MS_BIND) != Some(0)
            {
                return Err("could not set up a shared mount and its bind");
            }
            let root = id_at("/abi-jail");
            set_task(JAILED);
            let entered = call(Syscall::Chroot.raw(), a0(c"/abi-jail".as_ptr() as u64));
            set_task(FAKE_TASK);
            if entered != Some(0) {
                return Err("chroot into the shared mount failed");
            }
            if mount(c"none", c"/abi-jail-bind", 0) != Some(0) {
                return Err("mounting on the bind failed");
            }
            if id_at("/abi-jail") != root {
                return Err("a propagated copy covered a task's root directory");
            }
            // With nobody's root there, it arrives as on Linux.
            if umount(c"/abi-jail-bind") != Some(0) {
                return Err("unmounting from the bind failed");
            }
            set_task(JAILED);
            crate::handlers::__test_fs_release(JAILED);
            set_task(FAKE_TASK);
            crate::task::release_task(JAILED);
            if mount(c"none", c"/abi-jail-bind", 0) != Some(0) || id_at("/abi-jail") == root {
                return Err("a copy did not arrive on a mount that is no task's root");
            }
            Ok(())
        })();
        crate::handlers::__test_fs_release(JAILED);
        crate::task::release_task(JAILED);
        set_task(FAKE_TASK);
        for path in ["/abi-jail-bind", "/abi-jail-bind", "/abi-jail", "/abi-jail"] {
            let _ = narf_filesystem::registry().unmount_tree(path);
        }
        result
    })
}
kernel_test_in!(
    "syscall_abi/propagation",
    smoke_abi_propagation_copy_does_not_cover_a_task_root
);

/// A copy that another namespace covered with a mount of its own is not in
/// use because a task is in the covering one (a service's private `/tmp`).
fn smoke_abi_propagation_covered_copy_is_not_busy() -> TestResult {
    with_setup(|| {
        const SERVICE: u64 = 0x5053;
        make_targets(&["/abi-cover"]);
        crate::task::release_task(SERVICE);
        let _ = crate::task::Task::new_registered(SERVICE, SERVICE);
        let result = (|| {
            if mount(c"none", c"/abi-cover", 0) != Some(0)
                || change_type(c"/abi-cover", MS_SHARED) != Some(0)
            {
                return Err("could not set up a shared mount");
            }
            let service = MountNamespace::snapshot_global();
            service.change_propagation_at(
                "/abi-cover",
                narf_filesystem::MntPropagation::Slave,
                false,
            );
            attach(None, "/abi-cover/tmp")?;
            attach(Some(service.as_ref()), "/abi-cover/tmp")?;
            crate::handlers::install_mount_namespace(SERVICE, service.clone());
            set_task(SERVICE);
            let entered = call(Syscall::Chdir.raw(), a0(c"/abi-cover/tmp".as_ptr() as u64));
            set_task(FAKE_TASK);
            if entered != Some(0) {
                return Err("chdir into the covering mount failed");
            }
            let before = service.list().len();
            if umount(c"/abi-cover/tmp") != Some(0) {
                return Err("a task in the covering mount made the copy beneath it busy");
            }
            if service.list().len() != before - 1 {
                return Err("the unmount must take the copy and leave the covering mount");
            }
            Ok(())
        })();
        set_task(SERVICE);
        crate::handlers::clear_current_mount_namespace_for_test();
        crate::handlers::__test_fs_release(SERVICE);
        crate::task::release_task(SERVICE);
        set_task(FAKE_TASK);
        let _ = narf_filesystem::registry().unmount_tree("/abi-cover");
        result
    })
}
kernel_test_in!(
    "syscall_abi/propagation",
    smoke_abi_propagation_covered_copy_is_not_busy
);

/// A cwd holds the mount it was opened on, not one mounted over that later,
/// though both have the same path.
fn smoke_abi_propagation_cwd_beneath_is_not_busy() -> TestResult {
    with_setup(|| {
        make_targets(&["/abi-below"]);
        let result = (|| {
            if mount(c"none", c"/abi-below", 0) != Some(0)
                || call(Syscall::Chdir.raw(), a0(c"/abi-below".as_ptr() as u64)) != Some(0)
                || mount(c"none", c"/abi-below", 0) != Some(0)
            {
                return Err("could not mount over the cwd");
            }
            if umount(c"/abi-below") != Some(0) {
                return Err("a cwd beneath a mount made it busy");
            }
            if umount(c"/abi-below") != Some(EBUSY) {
                return Err("unmounting the mount the cwd is on must be -EBUSY");
            }
            Ok(())
        })();
        let _ = call(Syscall::Chdir.raw(), a0(c"/".as_ptr() as u64));
        let _ = narf_filesystem::registry().unmount_tree("/abi-below");
        result
    })
}
kernel_test_in!(
    "syscall_abi/propagation",
    smoke_abi_propagation_cwd_beneath_is_not_busy
);

/// `chroot_fs_refs` moves a cwd at the old root onto the new one, so it does
/// not hold the old root's mount: a plain unmount of `put_old` works.
fn smoke_abi_propagation_pivoted_cwd_leaves_the_old_root() -> TestResult {
    with_setup(|| {
        const OTHER: u64 = 0x5054;
        make_targets(&["/abi-pivot"]);
        crate::handlers::__test_root_dir_reset();
        crate::handlers::__test_cwd_reset();
        crate::task::release_task(OTHER);
        let _ = crate::task::Task::new_registered(OTHER, OTHER);
        let result = (|| {
            if call(Syscall::Unshare.raw(), a0(CLONE_NEWNS)) != Some(0) {
                return Err("unshare(CLONE_NEWNS) failed");
            }
            let ns = crate::handlers::current_mount_namespace()
                .ok_or("unshare(CLONE_NEWNS) installed no namespace")?;
            crate::handlers::install_mount_namespace(OTHER, Arc::clone(&ns));
            ns.change_propagation_at("/", narf_filesystem::MntPropagation::Private, true);
            // An old root with nothing mounted on it.
            for path in ns.list().iter().rev().filter(|path| *path != "/") {
                let _ = ns.unmount_tree(path);
            }
            let chdir = |path: &core::ffi::CStr| {
                call(Syscall::Chdir.raw(), a0(path.as_ptr() as u64)) == Some(0)
            };
            set_task(OTHER);
            let entered = chdir(c"/");
            set_task(FAKE_TASK);
            if !entered
                || !chdir(c"/")
                || mount(c"none", c"/abi-pivot", 0) != Some(0)
                || call(
                    Syscall::Mkdir.raw(),
                    a1(c"/abi-pivot/old".as_ptr() as u64, 0o755),
                ) != Some(0)
                || call(
                    Syscall::PivotRoot.raw(),
                    a1(
                        c"/abi-pivot".as_ptr() as u64,
                        c"/abi-pivot/old".as_ptr() as u64,
                    ),
                ) != Some(0)
            {
                return Err("could not pivot into a new root");
            }
            if !chdir(c"/old") || umount(c"/old") != Some(EBUSY) {
                return Err("a cwd in the old root must hold it");
            }
            if !chdir(c"/") || umount(c"/old") != Some(0) {
                return Err("a cwd that moved to the new root holds the old one");
            }
            Ok(())
        })();
        set_task(OTHER);
        crate::handlers::clear_current_mount_namespace_for_test();
        crate::handlers::__test_fs_release(OTHER);
        crate::task::release_task(OTHER);
        set_task(FAKE_TASK);
        crate::handlers::__test_root_dir_reset();
        crate::handlers::__test_cwd_reset();
        result
    })
}
kernel_test_in!(
    "syscall_abi/propagation",
    smoke_abi_propagation_pivoted_cwd_leaves_the_old_root
);

/// `mount_setattr(fd, "", AT_EMPTY_PATH | AT_RECURSIVE)` on a detached tree
/// changes the mounts below its root as well.
fn smoke_abi_propagation_recursive_attr_on_detached_tree() -> TestResult {
    with_setup(|| {
        const MOUNT_ATTR_RDONLY: u64 = 1;
        make_targets(&["/abi-rec", "/abi-rec-to", "/abi-rec-copy"]);
        let result = (|| {
            if mount(c"none", c"/abi-rec", 0) != Some(0) {
                return Err("could not set up a mount");
            }
            attach(None, "/abi-rec/sub")?;
            let fd = call(
                Syscall::OpenTree.raw(),
                a2(
                    AT_FDCWD,
                    c"/abi-rec".as_ptr() as u64,
                    OPEN_TREE_CLONE | AT_RECURSIVE,
                ),
            )
            .filter(|fd| *fd >= 0)
            .ok_or("open_tree(OPEN_TREE_CLONE | AT_RECURSIVE) failed")? as u64;
            let attr: [u64; 4] = [MOUNT_ATTR_RDONLY, 0, 0, 0];
            let set = call(
                Syscall::MountSetattr.raw(),
                a4(
                    fd,
                    c"".as_ptr() as u64,
                    AT_EMPTY_PATH | AT_RECURSIVE,
                    attr.as_ptr() as u64,
                    32,
                ),
            );
            let moved = call(
                Syscall::MoveMount.raw(),
                a4(
                    fd,
                    c"".as_ptr() as u64,
                    AT_FDCWD,
                    c"/abi-rec-to".as_ptr() as u64,
                    MOVE_MOUNT_F_EMPTY_PATH,
                ),
            );
            let _ = call(Syscall::Close.raw(), a0(fd));
            if set != Some(0) || moved != Some(0) {
                return Err("changing or attaching the detached tree failed");
            }
            let read_only = |path: &str| {
                (narf_filesystem::registry().list_mountinfo().iter())
                    .rfind(|row| row.2 == path)
                    .is_some_and(|row| row.4.split(',').any(|option| option == "ro"))
            };
            if !read_only("/abi-rec-to") || !read_only("/abi-rec-to/sub") {
                return Err("a recursive change did not reach every mount of the tree");
            }
            if read_only("/abi-rec") || read_only("/abi-rec/sub") {
                return Err("changing the clone changed the mounts it was cloned from");
            }
            // `clone_mnt` copies the flags, from a path and from a mount's fd.
            let first = call(
                Syscall::OpenTree.raw(),
                a2(AT_FDCWD, c"/abi-rec-to".as_ptr() as u64, OPEN_TREE_CLONE),
            )
            .filter(|fd| *fd >= 0)
            .ok_or("cloning the read-only mount failed")? as u64;
            let second = call(
                Syscall::OpenTree.raw(),
                a2(first, c"".as_ptr() as u64, OPEN_TREE_CLONE | AT_EMPTY_PATH),
            )
            .filter(|fd| *fd >= 0);
            let _ = call(Syscall::Close.raw(), a0(first));
            let second = second.ok_or("cloning the detached mount failed")? as u64;
            let moved = call(
                Syscall::MoveMount.raw(),
                a4(
                    second,
                    c"".as_ptr() as u64,
                    AT_FDCWD,
                    c"/abi-rec-copy".as_ptr() as u64,
                    MOVE_MOUNT_F_EMPTY_PATH,
                ),
            );
            let _ = call(Syscall::Close.raw(), a0(second));
            if moved != Some(0) || !read_only("/abi-rec-copy") {
                return Err("a clone of a read-only mount is writable");
            }
            Ok(())
        })();
        for path in ["/abi-rec-copy", "/abi-rec-to", "/abi-rec"] {
            let _ = narf_filesystem::registry().unmount_tree(path);
        }
        result
    })
}
kernel_test_in!(
    "syscall_abi/propagation",
    smoke_abi_propagation_recursive_attr_on_detached_tree
);
