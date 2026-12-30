// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! ID-mapped mounts: what a filesystem looks like through one (Linux
//! `fs/mnt_idmapping.c`, `Documentation/filesystems/idmappings.rst`).

#![cfg(any(test, feature = "kernel-test"))]

use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::future::Future;
use core::task::{Context, Poll, Waker};

use narf_kernel_test::{kernel_test_in, TestResult};

use crate::idmap::{caps_root, IdMap, IdRange, IdmappedFs, INVALID_ID};
use crate::posix_acl::{
    AclEntry, PosixAcl, ACL_GROUP, ACL_GROUP_OBJ, ACL_MASK, ACL_OTHER, ACL_USER, ACL_USER_OBJ,
    XATTR_NAME_POSIX_ACL_ACCESS,
};
use crate::{
    bootstrap_mount_authority, clone_filesystem_subtree, posix_access_ok, AccessRequest, Accessor,
    DirOps, FileOps, FileOwner, FsError, FsInstance, MemFs, MountNamespace, OverlayFs,
};
use narf_lib::tcb_arena::TcbArc;

type Outcome = Result<(), &'static str>;

fn report(outcome: Outcome) -> TestResult {
    match outcome {
        Ok(()) => TestResult::Pass,
        Err(why) => TestResult::Fail(why),
    }
}

/// Every memfs operation completes at the first poll.
fn now<F: Future>(future: F) -> F::Output {
    let mut future = core::pin::pin!(future);
    match (future.as_mut()).poll(&mut Context::from_waker(Waker::noop())) {
        Poll::Ready(output) => output,
        Poll::Pending => panic!("a memfs operation did not complete at once"),
    }
}

/// Ids 0 to 999 of the filesystem are 100000 to 100999 in the mount.
fn container_map() -> Arc<IdMap> {
    let ids = || {
        alloc::vec![IdRange {
            fs: 0,
            mount: 100_000,
            count: 1000,
        }]
    };
    IdMap::new(ids(), ids())
}

/// A filesystem as itself, and as it looks through an ID-mapped mount.
type Mounts = (TcbArc<dyn FsInstance>, TcbArc<dyn FsInstance>);

/// A filesystem with the files `f` (owned by 5:6) and `d/g` (7:7), and `x`,
/// whose owner 5000 the map leaves out; as itself, and ID-mapped.
fn fixture() -> Result<Mounts, &'static str> {
    let fs: TcbArc<dyn FsInstance> = TcbArc::new(MemFs::new("idmap-src"));
    let root = fs.root();
    let make = |dir: &TcbArc<dyn DirOps>, name: &str, uid, gid| {
        now(dir.create_with_attrs(name, 0o640, uid, gid)).map_err(|_| "creating a file failed")
    };
    make(&root, "f", 5, 6)?;
    make(&root, "x", 5000, 0)?;
    let dir = now(root.mkdir("d")).map_err(|_| "creating a directory failed")?;
    make(&dir, "g", 7, 7)?;
    let mapped = IdmappedFs::mapped(&fs, container_map());
    Ok((fs, mapped))
}

fn file(fs: &TcbArc<dyn FsInstance>, name: &str) -> Result<TcbArc<dyn FileOps>, &'static str> {
    now(fs.root().lookup_async(name)).map_err(|_| "a file is missing")
}

fn owners_are_mapped() -> Outcome {
    let (fs, mapped) = fixture()?;
    let f = file(&mapped, "f")?;
    if f.owners() != (100_005, 100_006) || mapped.root().dir_owners() != (100_000, 100_000) {
        return Err("a mount does not show the mapped owners");
    }
    let nested = mapped.root().lookup_dir("d").ok_or("d is missing")?;
    if nested.lookup("g").map(|g| g.owners()) != Some((100_007, 100_007)) {
        return Err("a file below a directory is not mapped");
    }

    // `chown` in the mount stores the filesystem's id.
    if now(f.set_owners(100_010, 100_020)).is_err() || file(&fs, "f")?.owners() != (10, 20) {
        return Err("chown did not store the filesystem's ids");
    }
    // An id without a counterpart cannot be stored.
    if now(f.set_owners(1000, 100_020)) != Err(FsError::Overflow)
        || file(&fs, "f")?.owners() != (10, 20)
        || mapped.root().can_own(1000, 100_000)
        || !mapped.root().can_own(100_999, 100_000)
    {
        return Err("an id the mount does not map was stored");
    }
    // What is created there is stored with them too.
    let made = now(mapped
        .root()
        .create_with_attrs("new", 0o600, 100_001, 100_002))
    .map_err(|_| "creating a file in the mount failed")?;
    if made.owners() != (100_001, 100_002) || file(&fs, "new")?.owners() != (1, 2) {
        return Err("a new file has the wrong owner");
    }
    if now(mapped.root().create_with_attrs("bad", 0o600, 0, 0)).err() != Some(FsError::Overflow)
        || fs.root().lookup("bad").is_some()
    {
        return Err("a file was made for an id the mount does not map");
    }
    Ok(())
}

fn smoke_idmap_owners_are_mapped() -> TestResult {
    report(owners_are_mapped())
}
kernel_test_in!("filesystem/idmap", smoke_idmap_owners_are_mapped);

/// "Don't allow modifications of files with invalid uids or gids", and nobody
/// but `other` can read them.
fn unmapped_owner_is_nobody() -> Outcome {
    let (_fs, mapped) = fixture()?;
    let x = file(&mapped, "x")?;
    let (uid, gid) = x.owners();
    if (uid, gid) != (INVALID_ID, 100_000) {
        return Err("an owner the mount does not map has an id");
    }
    if now(x.set_perms(0o777)) != Err(FsError::Overflow)
        || x.set_times(None, Some(1)) != Err(FsError::Overflow)
        || x.stat().mode.perms != 0o640
    {
        return Err("a file with an unmapped owner was changed");
    }
    if now(x.set_owners(100_000, 100_000)).is_err() || x.owners() != (100_000, 100_000) {
        return Err("a file with an unmapped owner cannot be given a valid one");
    }
    let owner = FileOwner {
        uid,
        gid,
        perms: 0o666,
        is_dir: false,
    };
    let ask = |write: bool| AccessRequest {
        read: !write,
        write,
        exec: false,
    };
    let root = Accessor::new(0, 0);
    if posix_access_ok(owner, &root, ask(true)) || !posix_access_ok(owner, &root, ask(false)) {
        return Err("inode_permission: a file with an unmapped owner is never writable");
    }
    Ok(())
}

fn smoke_idmap_unmapped_owner_is_nobody() -> TestResult {
    report(unmapped_owner_is_nobody())
}
kernel_test_in!("filesystem/idmap", smoke_idmap_unmapped_owner_is_nobody);

fn acl(user: u32, group: u32) -> Vec<u8> {
    PosixAcl::from_entries(alloc::vec![
        AclEntry::tagged(ACL_USER_OBJ, 6),
        AclEntry::with_id(ACL_USER, user, 4),
        AclEntry::tagged(ACL_GROUP_OBJ, 4),
        AclEntry::with_id(ACL_GROUP, group, 4),
        AclEntry::tagged(ACL_MASK, 4),
        AclEntry::tagged(ACL_OTHER, 0),
    ])
    .to_xattr()
}

fn acls_and_capabilities_are_mapped() -> Outcome {
    let (fs, mapped) = fixture()?;
    let (stored, shown) = (file(&fs, "f")?, file(&mapped, "f")?);
    let get =
        |file: &TcbArc<dyn FileOps>, name: &str| now(file.get_xattr(name)).unwrap_or_default();

    let name = XATTR_NAME_POSIX_ACL_ACCESS;
    if now(shown.set_xattr(name, &acl(100_050, 100_060), 0)).is_err() {
        return Err("setting an access list in the mount failed");
    }
    if get(&stored, name) != acl(50, 60) || get(&shown, name) != acl(100_050, 100_060) {
        return Err("an access list has the wrong ids");
    }
    if now(shown.set_xattr(name, &acl(50, 100_060), 0)) != Err(FsError::InvalidData) {
        return Err("posix_acl_valid: an id without a counterpart is refused");
    }
    // An entry nobody in the mount matches does not make the list unreadable.
    if now(stored.set_xattr(name, &acl(5000, 60), 0)).is_err() {
        return Err("setting an access list failed");
    }
    let entries = PosixAcl::from_xattr(&get(&shown, name))
        .ok()
        .flatten()
        .map_or(0, |acl| acl.entries.len());
    if entries != 5 {
        return Err("an access list with an unmapped id cannot be used");
    }

    // `struct vfs_cap_data` revision 2, which means root on the filesystem.
    let name = "security.capability";
    let mut caps = alloc::vec![0u8; 20];
    caps[3] = 2;
    caps[4] = 1;
    if now(stored.set_xattr(name, &caps, 0)).is_err()
        || caps_root(&get(&shown, name)) != Some(100_000)
    {
        return Err("file capabilities do not belong to the mount's root");
    }
    // Revision 3, for the user the mount shows as root.
    caps[3] = 3;
    caps.extend_from_slice(&100_000u32.to_le_bytes());
    if now(shown.set_xattr(name, &caps, 0)).is_err()
        || caps_root(&get(&stored, name)) != Some(0)
        || get(&shown, name) != caps
    {
        return Err("file capabilities were stored for the wrong user");
    }
    caps[20..].copy_from_slice(&0u32.to_le_bytes());
    if now(shown.set_xattr(name, &caps, 0)) != Err(FsError::InvalidData) {
        return Err("cap_convert_nscap: an unmapped root is EINVAL");
    }
    Ok(())
}

fn smoke_idmap_acls_and_capabilities_are_mapped() -> TestResult {
    report(acls_and_capabilities_are_mapped())
}
kernel_test_in!(
    "filesystem/idmap",
    smoke_idmap_acls_and_capabilities_are_mapped
);

/// Names move between directories of the mount, which the filesystem below
/// has to recognise as its own.
fn names_move_in_the_mount() -> Outcome {
    let (fs, mapped) = fixture()?;
    let (root, dir) = (
        mapped.root(),
        mapped.root().lookup_dir("d").ok_or("d is missing")?,
    );
    if now(root.rename_to("f", dir.as_ref(), "f", 0)).is_err()
        || now(dir.link_to("g", root.as_ref(), "h")).is_err()
    {
        return Err("a rename or a link between two directories failed");
    }
    // `linkat` of an `O_TMPFILE` files the inode, not the mount's view of it.
    let unnamed = now(root.tmpfile(0o600, 100_001, 100_002)).map_err(|_| "O_TMPFILE failed")?;
    if now(unnamed.set_owners(100_003, 100_003)).is_err()
        || now(root.link_node("named", unnamed)).is_err()
    {
        return Err("naming an unnamed file failed");
    }
    let plain = fs.root();
    let below = plain.lookup_dir("d").ok_or("d is missing")?;
    if below.lookup("f").map(|f| f.owners()) != Some((5, 6))
        || plain.lookup("h").map(|h| h.owners()) != Some((7, 7))
        || plain.lookup("named").map(|n| n.owners()) != Some((3, 3))
    {
        return Err("the filesystem has the mount's ids");
    }
    Ok(())
}

fn smoke_idmap_names_move_in_the_mount() -> TestResult {
    report(names_move_in_the_mount())
}
kernel_test_in!("filesystem/idmap", smoke_idmap_names_move_in_the_mount);

/// `clone_mnt` copies the mapping, and mountinfo shows it.
fn binds_keep_the_mapping() -> Outcome {
    let (fs, mapped) = fixture()?;
    let auth = bootstrap_mount_authority();
    let ns = MountNamespace::from_mounts(&[], None, None);
    for (path, fs) in [("/", &fs), ("/m", &mapped)] {
        if ns
            .mount_arc_on_top(&auth, path, TcbArc::clone(fs), 0, None)
            .is_err()
        {
            return Err("mounting failed");
        }
    }
    if ns.bind_mount_on_top(&auth, "/m/d", "/b").is_err()
        || ns.bind_mount_on_top(&auth, "/m/f", "/bf").is_err()
    {
        return Err("binding part of an ID-mapped mount failed");
    }
    let bound = ns.fs_arc_at("/b").ok_or("/b is missing")?;
    let bound_file = ns.fs_arc_at("/bf").ok_or("/bf is missing")?;
    if bound.root().lookup("g").map(|g| g.owners()) != Some((100_007, 100_007))
        || bound_file.root_file().map(|f| f.owners()) != Some((100_005, 100_006))
        || bound.idmapped().is_none()
        || bound.backing_identity() != fs.backing_identity()
    {
        return Err("a bind of an ID-mapped mount lost the mapping");
    }
    let subtree =
        clone_filesystem_subtree(&mapped, "d").map_err(|_| "cloning a directory failed")?;
    let plain = IdmappedFs::unmapped(&subtree);
    if subtree.idmapped().is_none() || plain.root().lookup("g").map(|g| g.owners()) != Some((7, 7))
    {
        return Err("a mapping cannot be taken off a clone");
    }
    let options = |path: &str| -> String {
        (ns.list_mountinfo().iter())
            .rfind(|row| row.2 == path)
            .map(|row| row.4.clone())
            .unwrap_or_default()
    };
    if options("/") != "rw" || options("/m") != "rw,idmapped" || options("/b") != "rw,idmapped" {
        return Err("show_mnt_opts: only an ID-mapped mount is `idmapped`");
    }
    Ok(())
}

fn smoke_idmap_binds_keep_the_mapping() -> TestResult {
    report(binds_keep_the_mapping())
}
kernel_test_in!("filesystem/idmap", smoke_idmap_binds_keep_the_mapping);

/// An overlay stores in its upper layer, so what that layer's mount maps is
/// what it can hold (`ovl_upper_mnt_idmap`). A directory it cannot hold is not
/// copied up in part.
fn overlay_stores_through_the_upper_mapping() -> Outcome {
    let fs: TcbArc<dyn FsInstance> = TcbArc::new(MemFs::new("idmap-ovl-upper"));
    let lower = MemFs::new("idmap-ovl-lower").root();
    for (name, id) in [("held", 100_007), ("unheld", 7)] {
        let dir = now(lower.mkdir(name)).map_err(|_| "creating a directory failed")?;
        dir.set_dir_owners(id, id);
    }
    let upper = IdmappedFs::mapped(&fs, container_map()).root();
    let overlay = OverlayFs::new("idmap-ovl", upper, alloc::vec![lower]).root();
    if overlay.can_own(0, 0) || !overlay.can_own(100_001, 100_002) {
        return Err("an overlay does not have the ids of its upper mount");
    }
    let create = |dir: &str| {
        let dir = overlay.lookup_dir(dir).ok_or(FsError::NotFound)?;
        now(dir.create_with_attrs("new", 0o600, 100_001, 100_002)).map(drop)
    };
    if create("held").is_err() || create("unheld") != Err(FsError::Overflow) {
        return Err("a copy-up does not look at the ids of the upper mount");
    }
    let held = (fs.root().lookup_dir("held")).ok_or("a directory was not copied up")?;
    if held.dir_owners() != (7, 7) || held.lookup("new").map(|f| f.owners()) != Some((1, 2)) {
        return Err("a copy-up did not store the filesystem's ids");
    }
    if fs.root().lookup_dir("unheld").is_some() {
        return Err("a refused copy-up left a directory behind");
    }
    Ok(())
}

fn smoke_idmap_overlay_stores_through_the_upper_mapping() -> TestResult {
    report(overlay_stores_through_the_upper_mapping())
}
kernel_test_in!(
    "filesystem/idmap",
    smoke_idmap_overlay_stores_through_the_upper_mapping
);
