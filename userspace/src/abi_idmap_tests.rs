// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Linux syscall ABI conformance — ID-mapped mounts.
//!
//! `mount_setattr(2)` and `open_tree_attr(2)` with `MOUNT_ATTR_IDMAP`
//! (`fs/namespace.c`: `build_mount_idmapped`, `can_idmap_mount`), and what
//! `stat`, `chown` and `open` then do in the mount. The mapping itself is
//! tested in `narf-filesystem` (`idmap_tests`).

use alloc::sync::Arc;

use crate::abi_test_support::*;
use crate::namespaces::{global_user, HeldNs, IdMapEntry, NsFd, UserNamespace};

const EOVERFLOW: i64 = -75;
const O_CREAT_WRONLY: u64 = 0o101;
const AT_EMPTY_PATH: u64 = 0x1000;
const OPEN_TREE_CLONE: u64 = 1;
const MOVE_MOUNT_F_EMPTY_PATH: u64 = 4;
const MOUNT_ATTR_RDONLY: u64 = 1;
const MOUNT_ATTR_IDMAP: u64 = 0x0010_0000;
/// Ids 0 to 9 of the filesystem are 1000 to 1009 in the mount.
const FIRST: u32 = 1000;
const COUNT: u32 = 10;

type Step<T = ()> = Result<T, &'static str>;

fn ns_fd(ns: Arc<UserNamespace>) -> Step<u64> {
    let entry = crate::fd::FdEntry {
        ops: NsFd::new(HeldNs::User(ns)),
        offset: 0,
        flags: 0,
        status_flags: 0,
    };
    (crate::fd::install(FAKE_TASK, entry).map(u64::from)).ok_or("could not install an ns fd")
}

/// An fd of a user namespace with the mapping above.
fn mapping_fd() -> Step<u64> {
    let ns = UserNamespace::new_child(global_user(), 0);
    let entries = || {
        alloc::vec![IdMapEntry {
            inner_start: 0,
            outer_start: FIRST,
            count: COUNT,
        }]
    };
    if ns.write_uid_map(entries()).is_err() || ns.write_gid_map(entries()).is_err() {
        return Err("writing the ID maps failed");
    }
    ns_fd(ns)
}

fn open_tree(path: &core::ffi::CStr) -> Step<u64> {
    call(
        Syscall::OpenTree.raw(),
        a2(AT_FDCWD, path.as_ptr() as u64, OPEN_TREE_CLONE),
    )
    .filter(|fd| *fd >= 0)
    .map(|fd| fd as u64)
    .ok_or("open_tree(OPEN_TREE_CLONE) failed")
}

/// `mount_setattr` of the mount behind `tree`.
fn setattr(tree: u64, set: u64, clear: u64, userns_fd: u64) -> Option<i64> {
    // struct mount_attr { attr_set, attr_clr, propagation, userns_fd }
    let attr: [u64; 4] = [set, clear, 0, userns_fd];
    call(
        Syscall::MountSetattr.raw(),
        a4(
            tree,
            c"".as_ptr() as u64,
            AT_EMPTY_PATH,
            attr.as_ptr() as u64,
            32,
        ),
    )
}

/// `open_tree_attr(AT_FDCWD, path, OPEN_TREE_CLONE)`.
fn open_tree_attr(path: &core::ffi::CStr, set: u64, clear: u64, userns_fd: u64) -> Option<i64> {
    let attr: [u64; 4] = [set, clear, 0, userns_fd];
    call(
        Syscall::OpenTreeAttr.raw(),
        a4(
            AT_FDCWD,
            path.as_ptr() as u64,
            OPEN_TREE_CLONE,
            attr.as_ptr() as u64,
            32,
        ),
    )
}

fn mount(fs_type: &core::ffi::CStr, target: &core::ffi::CStr) -> Option<i64> {
    call(
        Syscall::Mount.raw(),
        a4(
            c"none".as_ptr() as u64,
            target.as_ptr() as u64,
            fs_type.as_ptr() as u64,
            0,
            0,
        ),
    )
}

fn attach(tree: u64, target: &core::ffi::CStr) -> Option<i64> {
    call(
        Syscall::MoveMount.raw(),
        a4(
            tree,
            c"".as_ptr() as u64,
            AT_FDCWD,
            target.as_ptr() as u64,
            MOVE_MOUNT_F_EMPTY_PATH,
        ),
    )
}

fn close(fd: u64) {
    let _ = call(Syscall::Close.raw(), a0(fd));
}

fn owners(path: &core::ffi::CStr) -> Option<(u32, u32)> {
    let mut stat = [0u8; STAT_SIZE];
    (call_stat(path.as_ptr() as u64, stat.as_mut_ptr() as u64) == Some(0))
        .then(|| (stat_uid(&stat), stat_gid(&stat)))
}

fn fd_uid(fd: u64) -> Option<u32> {
    let mut stat = [0u8; STAT_SIZE];
    (call(Syscall::Fstat.raw(), a1(fd, stat.as_mut_ptr() as u64)) == Some(0))
        .then(|| stat_uid(&stat))
}

fn create(path: &core::ffi::CStr) -> Option<i64> {
    let fd = call(
        Syscall::Openat.raw(),
        a3(AT_FDCWD, path.as_ptr() as u64, O_CREAT_WRONLY, 0o644),
    )?;
    if fd >= 0 {
        close(fd as u64);
        return Some(0);
    }
    Some(fd)
}

fn chown(path: &core::ffi::CStr, id: u32) -> Option<i64> {
    call_chown(path.as_ptr() as u64, u64::from(id), u64::from(id))
}

/// Run `body` with a tmpfs at `/abi-idmap` that has the file `f`, and an empty
/// directory `/abi-idmap-to`.
fn with_tmpfs(body: impl FnOnce() -> Step) -> TestResult {
    with_setup(|| {
        for target in ["/abi-idmap", "/abi-idmap-to"] {
            narf_filesystem::__test_ensure_mount_target(target);
        }
        let result = (|| {
            if mount(c"tmpfs", c"/abi-idmap") != Some(0) || create(c"/abi-idmap/f") != Some(0) {
                return Err("could not set up a tmpfs");
            }
            body()
        })();
        for target in [c"/abi-idmap-to", c"/abi-idmap"] {
            // `MNT_DETACH`: `body` may have left the fd of a mount open.
            let _ = call(Syscall::Umount2.raw(), a1(target.as_ptr() as u64, 2));
        }
        result
    })
}

fn smoke_abi_idmap_mount_shows_and_stores_mapped_owners() -> TestResult {
    with_tmpfs(|| {
        let tree = open_tree(c"/abi-idmap")?;
        let map = mapping_fd()?;
        if setattr(tree, MOUNT_ATTR_IDMAP, 0, map) != Some(0) {
            return Err("mount_setattr(MOUNT_ATTR_IDMAP) of a detached tmpfs failed");
        }
        // The mapping stays when the namespace's last fd goes.
        close(map);
        if fd_uid(tree) != Some(FIRST) {
            return Err("the fd of the mount does not show the mapped owner");
        }
        if attach(tree, c"/abi-idmap-to") != Some(0) {
            return Err("attaching an ID-mapped mount failed");
        }
        let map = mapping_fd()?;
        if setattr(tree, MOUNT_ATTR_IDMAP, 0, map) != Some(EPERM) {
            return Err("a mount that was attached with a mapping cannot get another");
        }
        close(tree);
        if owners(c"/abi-idmap-to/f") != Some((FIRST, FIRST))
            || owners(c"/abi-idmap/f") != Some((0, 0))
        {
            return Err("only the ID-mapped mount shows the mapped owners");
        }
        if chown(c"/abi-idmap-to/f", FIRST + 3) != Some(0)
            || owners(c"/abi-idmap/f") != Some((3, 3))
        {
            return Err("chown in the mount did not store the filesystem's ids");
        }
        if chown(c"/abi-idmap-to/f", FIRST + COUNT) != Some(EOVERFLOW)
            || owners(c"/abi-idmap/f") != Some((3, 3))
        {
            return Err("chown to an id the mount does not map must be EOVERFLOW");
        }
        // `may_o_create` -> `fsuidgid_has_mapping`: 0 is not in the mapping.
        if create(c"/abi-idmap-to/g") != Some(EOVERFLOW) || owners(c"/abi-idmap/g").is_some() {
            return Err("a file for an id the mount does not map must be EOVERFLOW");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_idmap_mount_shows_and_stores_mapped_owners
);

fn smoke_abi_idmap_refusals() -> TestResult {
    with_tmpfs(|| {
        let map = mapping_fd()?;
        let tree = open_tree(c"/abi-idmap")?;
        if setattr(tree, MOUNT_ATTR_IDMAP, 0, 900) != Some(EBADF)
            || setattr(tree, MOUNT_ATTR_IDMAP, 0, 1 << 40) != Some(EINVAL)
            || setattr(tree, MOUNT_ATTR_IDMAP, 0, tree) != Some(EINVAL)
        {
            return Err("userns_fd: EBADF when closed, EINVAL when it is no user namespace");
        }
        let initial = ns_fd(global_user())?;
        if setattr(tree, MOUNT_ATTR_IDMAP, 0, initial) != Some(EPERM) {
            return Err("the initial user namespace's mapping must be EPERM");
        }
        if setattr(tree, 0, MOUNT_ATTR_IDMAP, 0) != Some(EINVAL) {
            return Err("mount_setattr cannot clear an ID mapping");
        }
        if fd_uid(tree) != Some(0) {
            return Err("a refused mapping changed the mount");
        }

        // `can_idmap_mount`: "Mount has already been visible in the filesystem
        // hierarchy", and nothing else of the request is done either.
        let attr: [u64; 4] = [MOUNT_ATTR_IDMAP | MOUNT_ATTR_RDONLY, 0, 0, map];
        let attached = call(
            Syscall::MountSetattr.raw(),
            a4(
                AT_FDCWD,
                c"/abi-idmap".as_ptr() as u64,
                0,
                attr.as_ptr() as u64,
                32,
            ),
        );
        if attached != Some(EINVAL) || create(c"/abi-idmap/still-writable") != Some(0) {
            return Err("an attached mount cannot be ID-mapped");
        }

        // Nor can the mount behind an fd once it is attached.
        if attach(tree, c"/abi-idmap-to") != Some(0)
            || setattr(tree, MOUNT_ATTR_IDMAP, 0, map) != Some(EINVAL)
        {
            return Err("a mount attached since its fd was made cannot be ID-mapped");
        }
        let unmount = || {
            call(
                Syscall::Umount2.raw(),
                a1(c"/abi-idmap-to".as_ptr() as u64, 0),
            )
        };
        if unmount() != Some(EBUSY) {
            return Err("a mount whose own fd is open was unmounted");
        }
        close(tree);
        if unmount() != Some(0) {
            return Err("unmounting the attached clone failed");
        }

        // `FS_ALLOW_IDMAP`.
        if mount(c"ramfs", c"/abi-idmap-to") != Some(0) {
            return Err("mounting a ramfs failed");
        }
        let other = open_tree(c"/abi-idmap-to")?;
        if setattr(other, MOUNT_ATTR_IDMAP, 0, map) != Some(EINVAL) {
            return Err("a filesystem without FS_ALLOW_IDMAP must be EINVAL");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_idmap_refusals);

/// "Mount already has an idmapping": only `open_tree_attr` of a fresh clone
/// may replace it or take it off (`MOUNT_KATTR_IDMAP_REPLACE`).
fn smoke_abi_idmap_replaced_on_a_clone_only() -> TestResult {
    with_tmpfs(|| {
        let map = mapping_fd()?;
        let tree = open_tree(c"/abi-idmap")?;
        if setattr(tree, MOUNT_ATTR_IDMAP, 0, map) != Some(0) {
            return Err("mapping a detached tmpfs failed");
        }
        if setattr(tree, MOUNT_ATTR_IDMAP, 0, map) != Some(EPERM) {
            return Err("a second mapping must be EPERM");
        }
        if attach(tree, c"/abi-idmap-to") != Some(0) {
            return Err("attaching an ID-mapped mount failed");
        }
        let copy = open_tree(c"/abi-idmap-to")?;
        if fd_uid(copy) != Some(FIRST) || setattr(copy, MOUNT_ATTR_IDMAP, 0, map) != Some(EPERM) {
            return Err("a clone of an ID-mapped mount keeps its mapping");
        }

        let cleared = open_tree_attr(c"/abi-idmap-to", 0, MOUNT_ATTR_IDMAP, 0)
            .filter(|fd| *fd >= 0)
            .ok_or("open_tree_attr could not clear a mapping")?;
        let again = open_tree_attr(c"/abi-idmap-to", MOUNT_ATTR_IDMAP, MOUNT_ATTR_IDMAP, map)
            .filter(|fd| *fd >= 0)
            .ok_or("open_tree_attr could not replace a mapping")?;
        if fd_uid(cleared as u64) != Some(0) || fd_uid(again as u64) != Some(FIRST) {
            return Err("a clone has the wrong mapping after it was cleared or replaced");
        }
        if owners(c"/abi-idmap-to/f") != Some((FIRST, FIRST)) {
            return Err("changing a clone's mapping changed the mount it was made from");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_idmap_replaced_on_a_clone_only);

/// "Inode writeback is not safe when the uid or gid are invalid": in the mount,
/// nobody changes, moves or removes a file whose owner it does not map, until
/// it gets one that is.
fn smoke_abi_idmap_unmapped_owner_is_left_alone() -> TestResult {
    with_tmpfs(|| {
        if chown(c"/abi-idmap/f", 5000) != Some(0)
            || call_chmod(c"/abi-idmap/f".as_ptr() as u64, 0o600) != Some(0)
        {
            return Err("could not set up a file of another user");
        }
        let tree = open_tree(c"/abi-idmap")?;
        let map = mapping_fd()?;
        if setattr(tree, MOUNT_ATTR_IDMAP, 0, map) != Some(0)
            || attach(tree, c"/abi-idmap-to") != Some(0)
        {
            return Err("could not set up an ID-mapped mount");
        }
        let (f, g) = (
            c"/abi-idmap-to/f".as_ptr() as u64,
            c"/abi-idmap-to/g".as_ptr() as u64,
        );
        if call_unlink(f) != Some(EOVERFLOW)
            || call_rename(f, g) != Some(EOVERFLOW)
            || call_link(f, g) != Some(EOVERFLOW)
            || call_chmod(f, 0o666) != Some(EOVERFLOW)
        {
            return Err("a file whose owner the mount does not map was not EOVERFLOW");
        }
        const R_OK: u64 = 4;
        let opened = call(Syscall::Openat.raw(), a3(AT_FDCWD, f, 0, 0));
        if opened != Some(EACCES) || call_access(f, R_OK) != Some(EACCES) {
            return Err("no capability reaches a file whose owner the mount does not map");
        }
        if owners(c"/abi-idmap/f") != Some((5000, 5000)) {
            return Err("a refused call changed the file");
        }
        // Each of the two is replaced on its own (`chown_ok`, `chgrp_ok`).
        if call_chown(f, u64::from(FIRST), u64::MAX) != Some(EOVERFLOW)
            || chown(c"/abi-idmap-to/f", FIRST + 1) != Some(0)
            || owners(c"/abi-idmap/f") != Some((1, 1))
        {
            return Err("chown could not give the file an owner the mount maps");
        }
        if call_unlink(f) != Some(0) {
            return Err("unlinking a file with a mapped owner failed");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_idmap_unmapped_owner_is_left_alone);
