// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Linux syscall ABI conformance — who may create, snapshot, delete and flag a
//! btrfs subvolume (`fs/btrfs/ioctl.c`), and what a chown does to the mode of a
//! file on a disk filesystem.

use alloc::string::String;
use alloc::vec::Vec;

use narf_block::ram::RamBlockDevice;
use narf_drivers_fs_btrfs::volume::BtrfsVolume;

use crate::abi_test_support::*;
use narf_lib::tcb_arena::TcbArc;

const SUBVOL_CREATE: u64 = 0x5000_940e;
const SUBVOL_CREATE_V2: u64 = 0x5000_9418;
const SNAP_DESTROY: u64 = 0x5000_940f;
const SNAP_CREATE_V2: u64 = 0x5000_9417;
const SNAP_DESTROY_V2: u64 = 0x5000_943f;
const SUBVOL_GETFLAGS: u64 = 0x8008_9419;
const SUBVOL_SETFLAGS: u64 = 0x4008_941a;
const QUOTA_RESCAN: u64 = 0x4040_942c;
const FITRIM: u64 = 0xc018_5879;
const SUBVOL_RDONLY: u64 = 1 << 1;
const SUBVOL_SPEC_BY_ID: u64 = 1 << 4;
/// Neither the owner of the mount's root nor in its group.
const USER: u32 = 1000;

type Volume = TcbArc<BtrfsVolume<RamBlockDevice>>;

/// Run `body` with a writable btrfs at `at`. Its root directory belongs to
/// `0:0`, mode 0755, and holds the file `narf.txt`.
fn with_btrfs(
    at: &'static str,
    body: impl FnOnce(&Volume) -> Result<(), &'static str>,
) -> TestResult {
    with_setup(|| {
        let volume = crate::abi_fault_write_tests::btrfs_volume_with_file_on(
            crate::abi_fault_write_tests::BTRFS_FST_FIXTURE_SPARSE,
            b"seed",
        )?;
        let handle = registry()
            .mount_arc(&bootstrap_mount_authority(), at, volume.clone())
            .map_err(|_| "mounting the btrfs fixture failed")?;
        let result = if chown(at, 0, 0) != Some(0) || chmod(at, 0o755) != Some(0) {
            Err("preparing the root directory failed")
        } else {
            body(&volume)
        };
        // The unmount is the last to let go of the volume then.
        become_root();
        fd::__test_reset();
        let _ = registry().unmount(&handle, at);
        result
    })
}

fn cstr(path: &str) -> String {
    alloc::format!("{path}\0")
}

fn chown(path: &str, uid: u32, gid: u32) -> Option<i64> {
    let path = cstr(path);
    call_chown(path.as_ptr() as u64, u64::from(uid), u64::from(gid))
}

fn chmod(path: &str, mode: u64) -> Option<i64> {
    let path = cstr(path);
    call_chmod(path.as_ptr() as u64, mode)
}

/// The permission bits, the owner and the group of `path`, if it is there.
fn attrs_of(path: &str) -> Option<(u32, u32, u32)> {
    let path = cstr(path);
    let mut sb = [0u8; 144];
    (call_stat(path.as_ptr() as u64, sb.as_mut_ptr() as u64) == Some(0))
        .then(|| (stat_mode(&sb) & 0o7777, stat_uid(&sb), stat_gid(&sb)))
}

/// The permission bits of `path`, if it is there.
fn mode_of(path: &str) -> Option<u32> {
    attrs_of(path).map(|(mode, ..)| mode)
}

/// The extended attribute `name` of `path`, if it is there.
fn xattr_of(path: &str, name: &core::ffi::CStr) -> Option<Vec<u8>> {
    let path = cstr(path);
    let mut value = alloc::vec![0u8; 256];
    let args = a3(
        path.as_ptr() as u64,
        name.as_ptr() as u64,
        value.as_mut_ptr() as u64,
        value.len() as u64,
    );
    let len = usize::try_from(call(Syscall::Getxattr.raw(), args)?).ok()?;
    value.truncate(len);
    Some(value)
}

fn open_dir(path: &str) -> Result<u64, &'static str> {
    let path = cstr(path);
    match call_open(path.as_ptr() as u64, 0) {
        Some(fd) if fd >= 0 => Ok(fd as u64),
        _ => Err("opening the directory for reading failed"),
    }
}

/// From here on the caller is an ordinary user, in group 0.
fn become_user() -> Result<(), &'static str> {
    let uid = u64::from(USER);
    match call(Syscall::Setresuid.raw(), a2(uid, uid, uid)) {
        Some(0) => Ok(()),
        _ => Err("setresuid to an ordinary user failed"),
    }
}

fn become_root() {
    crate::handlers::__test_uidgid_reset();
    crate::handlers::__test_caps_reset();
}

/// `struct btrfs_ioctl_vol_args`.
fn by_name(fd: u64, cmd: u64, name: &str) -> Option<i64> {
    let mut args = alloc::vec![0u8; 4096];
    args[8..8 + name.len()].copy_from_slice(name.as_bytes());
    call(Syscall::Ioctl.raw(), a2(fd, cmd, args.as_ptr() as u64))
}

/// `struct btrfs_ioctl_vol_args_v2` with the name or subvolume id `target`.
fn v2(fd: u64, cmd: u64, source: u64, flags: u64, target: &[u8]) -> Option<i64> {
    let mut args = alloc::vec![0u8; 4096];
    args[..8].copy_from_slice(&source.to_ne_bytes());
    args[16..24].copy_from_slice(&flags.to_ne_bytes());
    args[56..56 + target.len()].copy_from_slice(target);
    call(Syscall::Ioctl.raw(), a2(fd, cmd, args.as_ptr() as u64))
}

fn set_flags(fd: u64, flags: u64) -> Option<i64> {
    let flags = flags.to_ne_bytes();
    let args = a2(fd, SUBVOL_SETFLAGS, flags.as_ptr() as u64);
    call(Syscall::Ioctl.raw(), args)
}

fn get_flags(fd: u64) -> Option<u64> {
    let mut flags = [0u8; 8];
    let args = a2(fd, SUBVOL_GETFLAGS, flags.as_mut_ptr() as u64);
    (call(Syscall::Ioctl.raw(), args) == Some(0)).then(|| u64::from_ne_bytes(flags))
}

/// A descriptor open for reading is no leave to change subvolumes: that takes
/// the permissions of the directory and the ownership of the subvolume. Root
/// goes on creating, snapshotting, flagging and deleting them.
fn smoke_abi_btrfs_subvol_ioctls_need_permission() -> TestResult {
    const AT: &str = "/abi-btrfs-subvol";
    const SV: &str = "/abi-btrfs-subvol/sv";
    with_btrfs(AT, |_| {
        let fd = open_dir(AT)?;
        if by_name(fd, SUBVOL_CREATE, "sv") != Some(0) || mode_of(SV).is_none() {
            return Err("root could not create a subvolume");
        }

        become_user()?;
        let user_fd = open_dir(AT)?;
        if by_name(user_fd, SUBVOL_CREATE, "mine") != Some(EACCES) {
            return Err("SUBVOL_CREATE in another user's directory must be -EACCES");
        }
        if v2(user_fd, SNAP_CREATE_V2, user_fd, 0, b"snap") != Some(EPERM) {
            return Err("a snapshot of another user's subvolume must be -EPERM");
        }
        if by_name(user_fd, SNAP_DESTROY, "sv") != Some(EPERM)
            || v2(user_fd, SNAP_DESTROY_V2, 0, 0, b"sv") != Some(EPERM)
        {
            return Err("SNAP_DESTROY without CAP_SYS_ADMIN must be -EPERM");
        }
        let id = 256u64.to_ne_bytes();
        if v2(user_fd, SNAP_DESTROY_V2, 0, SUBVOL_SPEC_BY_ID, &id) != Some(EPERM) {
            return Err("SNAP_DESTROY by id without CAP_SYS_ADMIN must be -EPERM");
        }
        if by_name(user_fd, SNAP_DESTROY, "nx") != Some(ENOENT) {
            return Err("SNAP_DESTROY of a name that is not there must be -ENOENT");
        }
        if set_flags(user_fd, SUBVOL_RDONLY) != Some(EPERM) {
            return Err("SUBVOL_SETFLAGS on another user's subvolume must be -EPERM");
        }
        let range = [0u8; 24];
        let trim = a2(user_fd, FITRIM, range.as_ptr() as u64);
        if call(Syscall::Ioctl.raw(), trim) != Some(EPERM) {
            return Err("FITRIM without CAP_SYS_ADMIN must be -EPERM");
        }
        // Looking is free.
        if get_flags(user_fd) != Some(0) {
            return Err("SUBVOL_GETFLAGS must work for anyone and show no flag");
        }

        become_root();
        if mode_of(SV).is_none() || mode_of("/abi-btrfs-subvol/mine").is_some() {
            return Err("a refused ioctl changed the directory");
        }
        if by_name(fd, SNAP_DESTROY, "sv") != Some(0) || mode_of(SV).is_some() {
            return Err("root could not delete a subvolume");
        }
        if v2(fd, SNAP_CREATE_V2, fd, 0, b"snap") != Some(0) {
            return Err("root could not create a snapshot");
        }
        if set_flags(fd, SUBVOL_RDONLY) != Some(0)
            || get_flags(fd) != Some(SUBVOL_RDONLY)
            || set_flags(fd, 0) != Some(0)
        {
            return Err("root could not set and clear the read-only flag");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/btrfs",
    smoke_abi_btrfs_subvol_ioctls_need_permission
);

/// The owner of a directory creates subvolumes and snapshots in it, and with
/// `user_subvol_rm_allowed` deletes those that it may write to.
fn smoke_abi_btrfs_owner_manages_own_subvolumes() -> TestResult {
    const AT: &str = "/abi-btrfs-own";
    with_btrfs(AT, |volume| {
        if chown(AT, USER, 0) != Some(0) {
            return Err("giving the directory to the user failed");
        }
        become_user()?;
        let fd = open_dir(AT)?;
        // The root directory of a snapshot belongs to whom the source's does.
        if v2(fd, SNAP_CREATE_V2, fd, 0, b"snap") != Some(0) {
            return Err("the owner could not take a snapshot");
        }
        let _ = call(Syscall::Umask.raw(), a0(0o027));
        let made = by_name(fd, SUBVOL_CREATE, "mine");
        let _ = call(Syscall::Umask.raw(), a0(0o022));
        if made != Some(0) {
            return Err("the owner could not create a subvolume");
        }
        if attrs_of("/abi-btrfs-own/mine") != Some((0o750, USER, 0)) {
            return Err("a new subvolume must belong to its maker, with the umask applied");
        }
        if by_name(fd, SNAP_DESTROY, "snap") != Some(EPERM) {
            return Err("deleting a subvolume needs CAP_SYS_ADMIN by default");
        }
        let mut options = narf_drivers_fs_btrfs::mount_opts::parse("user_subvol_rm_allowed")
            .map_err(|_| "the option did not parse")?;
        options.inherit_from(&volume.mount_options());
        volume.set_mount_options(options);
        if by_name(fd, SNAP_DESTROY, "snap") != Some(0) {
            return Err("user_subvol_rm_allowed did not let the owner delete its snapshot");
        }
        become_root();
        if by_name(fd, SUBVOL_CREATE, "roots") != Some(0) {
            return Err("root could not create a subvolume");
        }
        become_user()?;
        if by_name(fd, SNAP_DESTROY, "roots") != Some(EACCES) {
            return Err("a subvolume that the caller may not write to must be -EACCES");
        }
        if by_name(fd, SNAP_DESTROY, "mine") != Some(0) {
            return Err("user_subvol_rm_allowed did not let a user delete its own subvolume");
        }
        become_root();
        if by_name(fd, SNAP_DESTROY, "roots") != Some(0) {
            return Err("root could not delete a subvolume");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/btrfs",
    smoke_abi_btrfs_owner_manages_own_subvolumes
);

/// `btrfs_new_subvol_inode`: a new subvolume, a read-only one too, belongs to
/// its maker with the umask applied. A setgid directory hands it neither group nor
/// setgid bit, and a default access list narrows the mode but is not inherited.
fn smoke_abi_btrfs_new_subvolume_belongs_to_its_maker() -> TestResult {
    use narf_filesystem::{AclEntry, PosixAcl};
    const AT: &str = "/abi-btrfs-born";
    const GROUP: u32 = 7700;
    const ACCESS: &core::ffi::CStr = c"system.posix_acl_access";
    const DEFAULT: &core::ffi::CStr = c"system.posix_acl_default";
    with_btrfs(AT, |_| {
        if chown(AT, 0, GROUP) != Some(0) || chmod(AT, 0o2755) != Some(0) {
            return Err("preparing the directory failed");
        }
        let fd = open_dir(AT)?;
        let check = |paths: [&str; 2], umask: u64, mode: u32| {
            let _ = call(Syscall::Umask.raw(), a0(umask));
            let names = paths.map(|path| &path[AT.len() + 1..]);
            let made = by_name(fd, SUBVOL_CREATE, names[0]);
            let made_ro = v2(fd, SUBVOL_CREATE_V2, 0, SUBVOL_RDONLY, names[1].as_bytes());
            let _ = call(Syscall::Umask.raw(), a0(0o022));
            if made != Some(0) || made_ro != Some(0) {
                return Err("root could not create a subvolume");
            }
            for path in paths {
                if attrs_of(path) != Some((mode, 0, 0)) {
                    return Err("a new subvolume has the wrong mode, owner or group");
                }
                if xattr_of(path, ACCESS).is_some() || xattr_of(path, DEFAULT).is_some() {
                    return Err("a new subvolume must not inherit an access list");
                }
            }
            Ok(())
        };
        check(["/abi-btrfs-born/sv", "/abi-btrfs-born/ro"], 0o022, 0o755)?;

        let nobody = narf_filesystem::posix_acl::ACL_UNDEFINED_ID;
        let entry = |tag, id| AclEntry { tag, perm: 7, id };
        let acl = PosixAcl {
            entries: alloc::vec![
                entry(narf_filesystem::ACL_USER_OBJ, nobody),
                entry(narf_filesystem::ACL_USER, USER),
                entry(narf_filesystem::ACL_GROUP_OBJ, nobody),
                entry(narf_filesystem::ACL_MASK, nobody),
                entry(narf_filesystem::ACL_OTHER, nobody),
            ],
        }
        .to_xattr();
        let at = cstr(AT);
        let set_default = a4(
            at.as_ptr() as u64,
            DEFAULT.as_ptr() as u64,
            acl.as_ptr() as u64,
            acl.len() as u64,
            0,
        );
        if call(Syscall::Setxattr.raw(), set_default) != Some(0)
            || xattr_of(AT, DEFAULT).as_ref() != Some(&acl)
        {
            return Err("giving the directory a default access list failed");
        }
        // Unlike for a directory from mkdir, the umask counts all the same.
        check(["/abi-btrfs-born/sv2", "/abi-btrfs-born/ro2"], 0o027, 0o750)
    })
}
kernel_test_in!(
    "syscall_abi/btrfs",
    smoke_abi_btrfs_new_subvolume_belongs_to_its_maker
);

/// `mapped_fsuid`: what is made through an ID-mapped mount is stored with the
/// filesystem's ids, and has the caller's in the mount.
fn smoke_abi_btrfs_new_subvolume_through_an_idmapped_mount() -> TestResult {
    use narf_filesystem::idmap::{IdMap, IdRange, IdmappedFs};
    const AT: &str = "/abi-btrfs-plain";
    const MAPPED: &str = "/abi-btrfs-mapped";
    const STORED: u32 = 500;
    with_btrfs(AT, |volume| {
        // Root of the mount is the user 500 of the filesystem.
        let ids = || {
            alloc::vec![IdRange {
                fs: STORED,
                mount: 0,
                count: 1000,
            }]
        };
        if chown(AT, STORED, STORED) != Some(0) {
            return Err("giving the root directory to a mapped user failed");
        }
        let plain: TcbArc<dyn narf_filesystem::FsInstance> = volume.clone();
        let mapped = IdmappedFs::mapped(&plain, IdMap::new(ids(), ids()));
        let handle = registry()
            .mount_arc(&bootstrap_mount_authority(), MAPPED, mapped)
            .map_err(|_| "mounting the volume ID-mapped failed")?;
        let made = open_dir(MAPPED).map(|fd| by_name(fd, SUBVOL_CREATE, "sv"));
        let shown = attrs_of("/abi-btrfs-mapped/sv");
        let stored = attrs_of("/abi-btrfs-plain/sv");
        fd::__test_reset();
        let _ = registry().unmount(&handle, MAPPED);
        if made? != Some(0) {
            return Err("creating a subvolume through an ID-mapped mount failed");
        }
        if stored != Some((0o755, STORED, STORED)) {
            return Err("a new subvolume was not stored with the filesystem's ids");
        }
        if shown != Some((0o755, 0, 0)) {
            return Err("a new subvolume does not belong to its maker in the mount");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/btrfs",
    smoke_abi_btrfs_new_subvolume_through_an_idmapped_mount
);

/// `mnt_want_write_file` goes by the mount that the file was opened on, also
/// for a caller that is in a copy of its mount namespace since and has a
/// writable mount on the path there.
#[cfg(feature = "container")]
fn smoke_abi_btrfs_subvol_ioctls_go_by_the_opened_mount() -> TestResult {
    const CLONE_NEWNS: u64 = 0x0002_0000;
    const AT: &str = "/abi-btrfs-ns";
    with_btrfs(AT, |_| {
        let fd = open_dir(AT)?;
        if !registry().set_flags_at(AT, narf_filesystem::mnt_flags::READONLY) {
            return Err("making the mount read-only failed");
        }
        if call(Syscall::Unshare.raw(), a0(CLONE_NEWNS)) != Some(0) {
            return Err("unshare(CLONE_NEWNS) failed");
        }
        let cover = TcbArc::new(MemFs::with_seeds("abi-btrfs-ns", &[]));
        let covered = crate::handlers::current_mount_namespace().is_some_and(|ns| {
            ns.mount_arc_on_top(&bootstrap_mount_authority(), AT, cover, 0, None)
                .is_ok()
        });
        let path_is_writable = crate::handlers::mnt_want_write(AT).is_ok();
        let made = by_name(fd, SUBVOL_CREATE, "sv");
        crate::handlers::clear_current_mount_namespace_for_test();
        if !covered || !path_is_writable {
            return Err("covering the path with a writable mount failed");
        }
        if made != Some(EROFS) {
            return Err("a file opened on a read-only mount must be -EROFS in any namespace");
        }
        Ok(())
    })
}
#[cfg(feature = "container")]
kernel_test_in!(
    "syscall_abi/btrfs",
    smoke_abi_btrfs_subvol_ioctls_go_by_the_opened_mount
);

/// `mnt_want_write_file`: a read-only mount of a writable volume refuses the
/// ioctls that change it, for a file that was open before too.
fn smoke_abi_btrfs_subvol_ioctls_want_a_writable_mount() -> TestResult {
    const AT: &str = "/abi-btrfs-ro";
    with_btrfs(AT, |_| {
        let fd = open_dir(AT)?;
        if by_name(fd, SUBVOL_CREATE, "sv") != Some(0) {
            return Err("root could not create a subvolume");
        }
        if !registry().set_flags_at(AT, narf_filesystem::mnt_flags::READONLY) {
            return Err("making the mount read-only failed");
        }
        let rescan = [0u8; 64];
        let refused = [
            by_name(fd, SUBVOL_CREATE, "other"),
            by_name(fd, SNAP_DESTROY, "sv"),
            v2(fd, SNAP_CREATE_V2, fd, 0, b"snap"),
            set_flags(fd, SUBVOL_RDONLY),
            call(
                Syscall::Ioctl.raw(),
                a2(fd, QUOTA_RESCAN, rescan.as_ptr() as u64),
            ),
        ];
        if refused.iter().any(|ret| *ret != Some(EROFS)) {
            return Err("a subvolume ioctl through a read-only mount must be -EROFS");
        }
        if !registry().set_flags_at(AT, 0) {
            return Err("making the mount writable again failed");
        }
        if by_name(fd, SNAP_DESTROY, "sv") != Some(0) {
            return Err("a mount that is writable again must allow the ioctl");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/btrfs",
    smoke_abi_btrfs_subvol_ioctls_want_a_writable_mount
);

/// A filesystem that has no subvolumes says so (-ENOTTY) to everyone, which is
/// how a program finds out that it has to make a plain directory.
fn smoke_abi_btrfs_subvol_ioctls_elsewhere_are_enotty() -> TestResult {
    with_memfs("/abi-btrfs-not", "abi-btrfs-not", &[], || {
        become_user()?;
        let fd = open_dir("/abi-btrfs-not")?;
        let answers = [
            by_name(fd, SUBVOL_CREATE, "sv"),
            by_name(fd, SNAP_DESTROY, "sv"),
            set_flags(fd, SUBVOL_RDONLY),
        ];
        let snapshot = v2(fd, SNAP_CREATE_V2, fd, 0, b"snap");
        become_root();
        if answers.iter().any(|ret| *ret != Some(ENOTTY)) {
            return Err("a subvolume ioctl on a tmpfs must be -ENOTTY");
        }
        if snapshot != Some(EOPNOTSUPP) {
            return Err("a snapshot on a tmpfs must be -EOPNOTSUPP");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/btrfs",
    smoke_abi_btrfs_subvol_ioctls_elsewhere_are_enotty
);

/// `setattr_should_drop_sgid`: a chown by somebody outside the file's old group
/// takes the setgid bit, also one without group execute; one by a member leaves
/// that one.
fn smoke_abi_btrfs_chown_drops_sgid_for_a_non_member() -> TestResult {
    const FILE: &str = "/abi-btrfs-chgrp/narf.txt";
    const GROUP: u32 = 7700;
    with_btrfs("/abi-btrfs-chgrp", |_| {
        for (gid, want) in [(GROUP, 0o644), (0, 0o2644)] {
            if chown(FILE, USER, gid) != Some(0) || chmod(FILE, 0o2644) != Some(0) {
                return Err("preparing the file failed");
            }
            if mode_of(FILE) != Some(0o2644) {
                return Err("root must be able to set the setgid bit");
            }
            become_user()?;
            let changed = chown(FILE, u32::MAX, 0);
            become_root();
            if changed != Some(0) {
                return Err("the owner could not give the file to a group it is in");
            }
            if mode_of(FILE) != Some(want) {
                return Err("chown did not treat the setgid bit by the old group");
            }
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/btrfs",
    smoke_abi_btrfs_chown_drops_sgid_for_a_non_member
);
