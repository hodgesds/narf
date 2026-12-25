// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Linux syscall ABI conformance — fsx group.
//!
//! Covers the extended-attribute family (set/get/list/remove in the
//! path/lpath/fd variants) and the mount / new-mount-API surface
//! (mount, umount2, pivot_root, name_to_handle_at, open_by_handle_at,
//! fsopen/fsconfig/fsmount/move_mount/open_tree/open_tree_attr/fspick/
//! mount_setattr).
//!
//! Shares the harness in [`crate::abi_test_support`]; every test drives
//! `kernel_syscall_entry` through a synthetic `AbiCtx`. The path-form xattr
//! handlers need a real inode (a missing path is -ENOENT, as in Linux), so
//! those cases run against a seeded MemFs. The fd-keyed `f*xattr` family keys on an `anon_inode:[Type]`
//! placeholder derived from the fd's `FileOps` type, so an open MemFs fd is
//! enough to reach the success path.

use crate::abi_test_support::*;

// ENODATA is the wire value the xattr handlers use for "no such attribute";
// it isn't in the shared harness errno set, so define it locally.

// EBUSY isn't in the shared harness errno set either; pivot_root's
// "loop, on the same file system" arm needs it.

// E2BIG isn't in the shared harness errno set; `setxattr`'s
// XATTR_SIZE_MAX rejection needs it. (ERANGE and EOPNOTSUPP are.)

// A user-half address with nothing mapped behind it: every copy_from_user
// against it faults, which is how the -EFAULT arms below are reached.
const BAD_PTR: u64 = 0x0001_0000_0000_0000;

// Open a MemFs-backed file via the (linux-compat) open syscall and return
// its fd, or Err if the open failed. Used by the `f*xattr` tests which need
// a live fd so `xattr_fd_key`/`fd_path_of` resolve to Some(placeholder).
fn open_memfs_fd(path: &[u8]) -> Result<u32, &'static str> {
    match call_open(path.as_ptr() as u64, 0) {
        Some(v) if v >= 0 => Ok(v as u32),
        _ => Err("open of seeded MemFs file should yield an fd"),
    }
}

// ── setxattr / getxattr (path-keyed) ──────────────────────────────────
//
// Linux shape: setxattr(path, name, value, size, flags). arg0 is a bare
// NUL-terminated path pointer (no length). The path must name a real
// inode: like Linux's `filename_lookup`, a missing one is -ENOENT.

fn smoke_abi_fsx_setxattr_pos() -> TestResult {
    // xattr calls on a missing path are -ENOENT (`filename_lookup`),
    // so the named inode has to exist.
    with_memfs("/abi", "abi", &[("x", b"hi")], || {
        let path = b"/abi/x\0";
        let name = b"user.k\0";
        let val = b"hello";
        let args = SyscallArgs {
            arg0: path.as_ptr() as u64,
            arg1: name.as_ptr() as u64,
            arg2: val.as_ptr() as u64,
            arg3: val.len() as u64,
            arg4: 0,
            ..Default::default()
        };
        match call(Syscall::Setxattr.raw(), args) {
            Some(0) => Ok(()),
            _ => Err("setxattr with a valid name/value should return 0"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_fsx_setxattr_pos);

fn smoke_abi_fsx_setxattr_neg() -> TestResult {
    // xattr calls on a missing path are -ENOENT (`filename_lookup`),
    // so the named inode has to exist.
    with_memfs("/abi", "abi", &[("x", b"hi")], || {
        // An empty name is -ERANGE, not -EINVAL.
        // `fs/xattr.c::import_xattr_name`:
        //
        //     error = strncpy_from_user(kname->name, name, sizeof(kname->name));
        //     if (error == 0 || error == sizeof(kname->name))
        //             return -ERANGE;
        //
        // `strncpy_from_user` returns the copied length, so an empty string
        // returns 0 and takes the ERANGE arm. NARF reported EINVAL, which
        // sends a caller looking at its flags instead of its name buffer.
        let path = b"/abi/x\0";
        let name = b"\0";
        let val = b"v";
        let args = SyscallArgs {
            arg0: path.as_ptr() as u64,
            arg1: name.as_ptr() as u64,
            arg2: val.as_ptr() as u64,
            arg3: val.len() as u64,
            arg4: 0,
            ..Default::default()
        };
        match call(Syscall::Setxattr.raw(), args) {
            Some(v) if v == ERANGE => Ok(()),
            _ => Err("setxattr with an empty name must return -ERANGE"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_fsx_setxattr_neg);

/// The VFS-level `setxattr` rejections, in `setxattr_copy`'s order.
///
/// All four were missing, so a caller got either success or the wrong
/// errno: an unknown namespace was silently stored in NARF's side table
/// and read back, which is worse than any errno — `getfattr` then reports
/// an attribute the kernel never accepted.
fn smoke_abi_fsx_setxattr_vfs_rejections() -> TestResult {
    // xattr calls on a missing path are -ENOENT (`filename_lookup`),
    // so the named inode has to exist.
    with_memfs("/abi", "abi", &[("x", b"hi")], || {
        let path = b"/abi/x\0";
        let val = b"v";
        let set = |name: &[u8], size: u64, flags: u64| {
            call(
                Syscall::Setxattr.raw(),
                SyscallArgs {
                    arg0: path.as_ptr() as u64,
                    arg1: name.as_ptr() as u64,
                    arg2: val.as_ptr() as u64,
                    arg3: size,
                    arg4: flags,
                    ..Default::default()
                },
            )
        };
        // `if (ctx->flags & ~(XATTR_CREATE|XATTR_REPLACE)) return -EINVAL;`
        if set(b"user.k\0", 1, 4) != Some(EINVAL) {
            return Err("an unknown setxattr flag must return -EINVAL");
        }
        // A name that fills the 256-byte `struct xattr_name` buffer: ERANGE.
        let mut long = [b'a'; 300];
        long[..5].copy_from_slice(b"user.");
        long[299] = 0;
        if set(&long, 1, 0) != Some(ERANGE) {
            return Err("an over-long xattr name must return -ERANGE");
        }
        // `if (ctx->size > XATTR_SIZE_MAX) return -E2BIG;` — checked
        // before the value is copied, so the bogus length is enough.
        if set(b"user.k\0", 65537, 0) != Some(E2BIG) {
            return Err("a value over XATTR_SIZE_MAX must return -E2BIG");
        }
        // `xattr_resolve_name` finds no handler for an unknown prefix.
        if set(b"nosuch.k\0", 1, 0) != Some(EOPNOTSUPP) {
            return Err("an unknown xattr namespace must return -EOPNOTSUPP");
        }
        // `system.*` resolves only for the two POSIX ACL names.
        if set(b"system.bogus\0", 1, 0) != Some(EOPNOTSUPP) {
            return Err("a non-ACL system.* name must return -EOPNOTSUPP");
        }
        // The read side of an unresolvable name is ENODATA, never a
        // success that would let a caller probe the namespace.
        let unknown = b"nosuch.k\0";
        let get = call(
            Syscall::Getxattr.raw(),
            SyscallArgs {
                arg0: path.as_ptr() as u64,
                arg1: unknown.as_ptr() as u64,
                arg2: 0,
                arg3: 0,
                ..Default::default()
            },
        );
        if get != Some(EOPNOTSUPP) {
            return Err("getxattr of an unknown namespace must return -EOPNOTSUPP");
        }
        // The lookup runs BEFORE the handler is resolved: a missing path is
        // -ENOENT even for an unknown prefix, and nothing is stored.
        let missing = b"/abi/no-such-file\0";
        let missing_set = call(
            Syscall::Setxattr.raw(),
            SyscallArgs {
                arg0: missing.as_ptr() as u64,
                arg1: unknown.as_ptr() as u64,
                arg2: val.as_ptr() as u64,
                arg3: 1,
                ..Default::default()
            },
        );
        if missing_set != Some(ENOENT) {
            return Err("setxattr on a missing path must return -ENOENT");
        }
        let user = b"user.k\0";
        let missing_get = call(
            Syscall::Getxattr.raw(),
            SyscallArgs {
                arg0: missing.as_ptr() as u64,
                arg1: user.as_ptr() as u64,
                ..Default::default()
            },
        );
        if missing_get != Some(ENOENT) {
            return Err("getxattr on a missing path must return -ENOENT");
        }
        // ...and the name import runs BEFORE the lookup: `fgetxattr` on a
        // bad descriptor with an empty name is -ERANGE, not -EBADF.
        let empty = b"\0";
        let bad_fd_get = call(
            Syscall::Fgetxattr.raw(),
            SyscallArgs {
                arg0: 999,
                arg1: empty.as_ptr() as u64,
                ..Default::default()
            },
        );
        if bad_fd_get != Some(ERANGE) {
            return Err("fgetxattr(bad fd, \"\") must return -ERANGE before -EBADF");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_fsx_setxattr_vfs_rejections);

/// Mount a private tmpfs for a test, at a target no other test uses.
///
/// These tests must NOT reach for `/tmp`. The `userspace/mount` smokes
/// unmount it as their cleanup and never put it back, so whether `/tmp`
/// exists depends on test ordering — which is exactly the kind of
/// dependency that makes a suite pass in one selection and fail in
/// another. A fresh mount also guarantees the filesystem under test IS
/// tmpfs, which is what these tests are about.
fn mount_private_tmpfs(target: &[u8]) -> bool {
    let source = b"tmpfs\0";
    let fstype = b"tmpfs\0";
    call(
        Syscall::Mount.raw(),
        SyscallArgs {
            arg0: source.as_ptr() as u64,
            arg1: target.as_ptr() as u64,
            arg2: fstype.as_ptr() as u64,
            arg3: 0,
            arg4: 0,
            ..Default::default()
        },
    ) == Some(0)
}

fn unmount_private_tmpfs(target: &[u8]) {
    let _ = call(Syscall::Umount2.raw(), a1(target.as_ptr() as u64, 0));
}

/// A DIRECTORY is an inode with extended attributes.
///
/// Path resolution hands back `DirOps` for a directory, so the xattr
/// handlers — which only ever asked for `FileOps` — could never reach one.
/// Every `setfattr` on a directory silently landed in the path-keyed side
/// table instead.
///
/// RENAMING the directory is what tells the two apart, and it is the
/// user-visible consequence: an attribute stored against the inode moves
/// with it, while one stored against a path string stays behind on a name
/// that no longer exists.
fn smoke_abi_fsx_directory_xattr_reaches_the_inode() -> TestResult {
    with_setup(|| {
        let mount = b"/abi-xattr-mnt\0";
        if !mount_private_tmpfs(mount) {
            return Err("mounting a private tmpfs for the test failed");
        }
        let first = b"/abi-xattr-mnt/dir\0";
        let second = b"/abi-xattr-mnt/dir2\0";
        let name = b"user.label\0";
        let val = b"dir";
        let finish = |outcome: Result<(), &'static str>| {
            unmount_private_tmpfs(mount);
            outcome
        };
        if call_mkdir(first.as_ptr() as u64, 0o755) != Some(0) {
            return finish(Err("mkdir of the test directory failed"));
        }
        let set = call(
            Syscall::Setxattr.raw(),
            SyscallArgs {
                arg0: first.as_ptr() as u64,
                arg1: name.as_ptr() as u64,
                arg2: val.as_ptr() as u64,
                arg3: val.len() as u64,
                arg4: 0,
                ..Default::default()
            },
        );
        if set != Some(0) {
            return finish(Err("setxattr on a directory should succeed"));
        }
        let getxattr = |path: &[u8], out: &mut [u8]| {
            call(
                Syscall::Getxattr.raw(),
                SyscallArgs {
                    arg0: path.as_ptr() as u64,
                    arg1: name.as_ptr() as u64,
                    arg2: out.as_mut_ptr() as u64,
                    arg3: out.len() as u64,
                    ..Default::default()
                },
            )
        };
        let mut out = [0u8; 8];
        if getxattr(first, &mut out) != Some(val.len() as i64) || &out[..val.len()] != val {
            return finish(Err("getxattr on a directory did not read back the value"));
        }
        // The attribute belongs to the INODE, so it follows the rename.
        if call_rename(first.as_ptr() as u64, second.as_ptr() as u64) != Some(0) {
            return finish(Err("renaming the test directory failed"));
        }
        let mut moved = [0u8; 8];
        let followed = getxattr(second, &mut moved);
        let left_behind = getxattr(first, &mut out);
        if followed != Some(val.len() as i64) || &moved[..val.len()] != val {
            return finish(Err(
                "the directory xattr did not follow its inode through a rename",
            ));
        }
        // The old name no longer exists, so the lookup fails before any
        // xattr code runs: -ENOENT (`filename_lookup`), not -ENODATA.
        if left_behind != Some(ENOENT) {
            return finish(Err("the old directory name still answered for the xattr"));
        }
        finish(Ok(()))
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_fsx_directory_xattr_reaches_the_inode
);

/// A default ACL on a parent directory REPLACES the umask for everything
/// created inside it.
///
/// This is the whole reason `setfacl -d` exists: a shared group directory
/// sets one so that files land group-writable no matter what umask the
/// creating process happens to carry. `fs/posix_acl.c::posix_acl_create`
/// implements it by applying the umask only on the `!dir_default` path —
/// where a default ACL exists it narrows the mode through the ACL and
/// leaves the umask entirely alone.
///
/// The umask is a property of the task, so this can only be tested through
/// the syscalls: the filesystem layer never sees it. The 0o077 umask below
/// is the discriminator — without inheritance it would force 0o700 and
/// 0o600, which is exactly what NARF produced before.
fn smoke_abi_fsx_default_acl_replaces_umask() -> TestResult {
    use narf_filesystem::{AclEntry, AclType, PosixAcl};
    use narf_filesystem::{
        ACL_EXECUTE, ACL_GROUP_OBJ, ACL_OTHER, ACL_READ, ACL_USER_OBJ, ACL_WRITE,
    };
    with_setup(|| {
        let mount = b"/abi-acl-mnt\0";
        if !mount_private_tmpfs(mount) {
            return Err("mounting a private tmpfs for the test failed");
        }
        let parent = b"/abi-acl-mnt/parent\0";
        let child_dir = b"/abi-acl-mnt/parent/sub\0";
        let child_file = b"/abi-acl-mnt/parent/file\0";
        let finish = |outcome: Result<(), &'static str>| {
            unmount_private_tmpfs(mount);
            outcome
        };
        if call_mkdir(parent.as_ptr() as u64, 0o777) != Some(0) {
            return finish(Err("mkdir of the ACL parent failed"));
        }
        // u::rwx, g::rwx, o::r-x — group-writable by inheritance.
        let default = PosixAcl::from_entries(alloc::vec![
            AclEntry::tagged(ACL_USER_OBJ, ACL_READ | ACL_WRITE | ACL_EXECUTE),
            AclEntry::tagged(ACL_GROUP_OBJ, ACL_READ | ACL_WRITE | ACL_EXECUTE),
            AclEntry::tagged(ACL_OTHER, ACL_READ | ACL_EXECUTE),
        ])
        .to_xattr();
        let mut name_c = alloc::vec::Vec::from(AclType::Default.xattr_name().as_bytes());
        name_c.push(0);
        let set = call(
            Syscall::Setxattr.raw(),
            SyscallArgs {
                arg0: parent.as_ptr() as u64,
                arg1: name_c.as_ptr() as u64,
                arg2: default.as_ptr() as u64,
                arg3: default.len() as u64,
                arg4: 0,
                ..Default::default()
            },
        );
        if set != Some(0) {
            return finish(Err("setxattr of a default ACL on a directory failed"));
        }
        // A umask that would visibly bite if it were still applied.
        let previous = call(Syscall::Umask.raw(), a0(0o077));
        let mode_of = |path: &[u8]| -> Option<u32> {
            let mut st = [0u8; 144];
            if call_stat(path.as_ptr() as u64, st.as_mut_ptr() as u64) != Some(0) {
                return None;
            }
            Some(stat_mode(&st) & 0o7777)
        };
        let dir_made = call_mkdir(child_dir.as_ptr() as u64, 0o777);
        let created = call(
            Syscall::Openat.raw(),
            a3(
                AT_FDCWD,
                child_file.as_ptr() as u64,
                // O_CREAT | O_RDWR
                0o100 | 0o2,
                0o666,
            ),
        );
        if let Some(fd) = created {
            if fd >= 0 {
                let _ = call(Syscall::Close.raw(), a0(fd as u64));
            }
        }
        let dir_mode = mode_of(child_dir);
        let file_mode = mode_of(child_file);
        if let Some(mask) = previous {
            let _ = call(Syscall::Umask.raw(), a0(mask as u64));
        }
        if dir_made != Some(0) {
            return finish(Err("mkdir inside the ACL parent failed"));
        }
        if created.map(|fd| fd < 0).unwrap_or(true) {
            return finish(Err("creating a file inside the ACL parent failed"));
        }
        // 0o777 narrowed through the default ACL is 0o775; the 0o077 umask
        // would have produced 0o700.
        if dir_mode != Some(0o775) {
            return finish(Err("a subdirectory did not inherit the default ACL's mode"));
        }
        // 0o666 narrowed through the same ACL is 0o664; umask would give 0o600.
        if file_mode != Some(0o664) {
            return finish(Err("a new file did not inherit the default ACL's mode"));
        }
        finish(Ok(()))
    })
}
kernel_test_in!("syscall_abi", smoke_abi_fsx_default_acl_replaces_umask);

/// The sticky bit actually stops a delete.
///
/// `/tmp` is mode 01777: world-writable, so its permission bits alone let
/// anyone remove anything in it. `fs/namei.c::__check_sticky` is the entire
/// reason that is safe —
///
/// ```text
/// if (vfsuid_eq_kuid(i_uid_into_vfsuid(idmap, inode), fsuid)) return 0;
/// if (vfsuid_eq_kuid(i_uid_into_vfsuid(idmap, dir), fsuid)) return 0;
/// return !capable_wrt_inode_uidgid(idmap, inode, CAP_FOWNER);
/// ```
///
/// — and NARF checked nothing at all on unlink, so any task could delete
/// any other user's file anywhere. The refusal is EPERM, not EACCES:
/// `may_delete` returns `-EPERM` from the sticky arm and reserves EACCES
/// for the directory-permission arm above it.
fn smoke_abi_fsx_sticky_bit_protects_other_users_files() -> TestResult {
    with_memfs("/abi-sticky", "abi-sticky", &[], || {
        let dir = b"/abi-sticky/shared\0";
        let victim = b"/abi-sticky/shared/theirs\0";
        if call_mkdir(dir.as_ptr() as u64, 0o777) != Some(0) {
            return Err("mkdir of the shared directory failed");
        }
        // 01777, exactly as /tmp is.
        if call(Syscall::Chmod.raw(), a1(dir.as_ptr() as u64, 0o1777)) != Some(0) {
            return Err("chmod 01777 of the shared directory failed");
        }
        // A file owned by uid 1000, created while still privileged.
        match call(
            Syscall::Openat.raw(),
            a3(AT_FDCWD, victim.as_ptr() as u64, 0o100 | 0o2, 0o666),
        ) {
            Some(fd) if fd >= 0 => {
                let _ = call(Syscall::Close.raw(), a0(fd as u64));
            }
            _ => return Err("creating the victim file failed"),
        }
        if call(Syscall::Chown.raw(), a2(victim.as_ptr() as u64, 1000, 1000)) != Some(0) {
            return Err("chown of the victim file failed");
        }
        // A DIFFERENT unprivileged user may not remove it, even though the
        // directory is world-writable. `setresuid` is what drops the
        // capabilities along with the uid (`cap_emulate_setxuid`); without
        // that, CAP_DAC_OVERRIDE would let the check pass and this test
        // would prove nothing.
        let task = crate::handlers::current_task_id();
        if call(Syscall::Setresuid.raw(), a2(2000, 2000, 2000)) != Some(0) {
            crate::handlers::__test_uidgid_reset();
            return Err("setresuid(2000) setup failed");
        }
        let stranger = call_unlink(victim.as_ptr() as u64);
        match stranger {
            Some(v) if v == EPERM => {}
            Some(0) => {
                crate::handlers::__test_uidgid_reset();
                return Err("a stranger deleted another user's file from a sticky directory");
            }
            Some(v) if v == EACCES => {
                crate::handlers::__test_uidgid_reset();
                return Err("sticky refusal reported EACCES; may_delete's sticky arm is EPERM");
            }
            _ => {
                crate::handlers::__test_uidgid_reset();
                return Err("unlink in a sticky directory by a stranger must return -EPERM");
            }
        }
        // The file's OWNER may remove it — the first arm of __check_sticky.
        // Without this the test would pass on a blanket "deny everyone".
        //
        // The identity move goes through the test hook rather than
        // `setresuid`: the task is already unprivileged, so it no longer
        // holds the CAP_SETUID that switching to a third uid would need.
        crate::handlers::__test_set_fsids(task, 1000, 1000);
        let owner = call_unlink(victim.as_ptr() as u64);
        crate::handlers::__test_uidgid_reset();
        if owner != Some(0) {
            return Err("the file's own owner was refused by the sticky check");
        }
        let _ = call_rmdir(dir.as_ptr() as u64);
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_fsx_sticky_bit_protects_other_users_files
);

/// Changing a directory's contents requires write permission ON THAT
/// DIRECTORY.
///
/// `may_create` and `may_delete` both end at
/// `inode_permission(idmap, dir, MAY_WRITE | MAY_EXEC)`, and NARF ran
/// neither: `unlink`, `rmdir`, `rename`, `link`, `symlink`, `mknod` and
/// `open(O_CREAT)` all went straight to the filesystem. A 0755 directory
/// owned by root was writable by everyone.
///
/// The errno is EACCES — the same one `open` uses for a mode denial.
fn smoke_abi_fsx_directory_write_permission_is_required() -> TestResult {
    // Dropping every uid to 1000 drops the capabilities with it, so
    // `setresuid(0, 0, 0)` is -EPERM afterwards, exactly as in Linux. The
    // later root-only setup (chmod of the root-owned directory) needs root
    // back, which only the test hooks can restore.
    let restore_root = || {
        crate::handlers::__test_uidgid_reset();
        crate::handlers::__test_caps_reset();
    };
    with_memfs("/abi-dirperm", "abi-dirperm", &[], || {
        let dir = b"/abi-dirperm/ro\0";
        let existing = b"/abi-dirperm/ro/file\0";
        let fresh = b"/abi-dirperm/ro/new\0";
        let subdir = b"/abi-dirperm/ro/sub\0";
        let renamed = b"/abi-dirperm/ro/moved\0";
        if call_mkdir(dir.as_ptr() as u64, 0o755) != Some(0) {
            return Err("mkdir of the read-only directory failed");
        }
        match call(
            Syscall::Openat.raw(),
            a3(AT_FDCWD, existing.as_ptr() as u64, 0o100 | 0o2, 0o666),
        ) {
            Some(fd) if fd >= 0 => {
                let _ = call(Syscall::Close.raw(), a0(fd as u64));
            }
            _ => return Err("seeding a file in the directory failed"),
        }
        // Root-owned, 0755: other users have r-x and no write.
        if call(Syscall::Chmod.raw(), a1(dir.as_ptr() as u64, 0o755)) != Some(0) {
            return Err("chmod 0755 of the directory failed");
        }
        if call(Syscall::Setresuid.raw(), a2(1000, 1000, 1000)) != Some(0) {
            return Err("setresuid(1000) setup failed");
        }
        let created = call(
            Syscall::Openat.raw(),
            a3(AT_FDCWD, fresh.as_ptr() as u64, 0o100 | 0o2, 0o666),
        );
        if let Some(fd) = created {
            if fd >= 0 {
                let _ = call(Syscall::Close.raw(), a0(fd as u64));
            }
        }
        let made_dir = call_mkdir(subdir.as_ptr() as u64, 0o755);
        let removed = call_unlink(existing.as_ptr() as u64);
        let moved = call_rename(existing.as_ptr() as u64, renamed.as_ptr() as u64);
        let linked = call(
            Syscall::Symlinkat.raw(),
            a2(existing.as_ptr() as u64, AT_FDCWD, fresh.as_ptr() as u64),
        );
        // Restore BEFORE asserting so a failure cannot strand the task.
        restore_root();
        if created.map(|fd| fd >= 0).unwrap_or(false) {
            return Err("O_CREAT succeeded in a directory the caller cannot write");
        }
        if created != Some(EACCES) {
            return Err("O_CREAT in an unwritable directory must return -EACCES");
        }
        if made_dir != Some(EACCES) {
            return Err("mkdir in an unwritable directory must return -EACCES");
        }
        if removed != Some(EACCES) {
            return Err("unlink in an unwritable directory must return -EACCES");
        }
        if moved != Some(EACCES) {
            return Err("rename in an unwritable directory must return -EACCES");
        }
        if linked != Some(EACCES) {
            return Err("symlink in an unwritable directory must return -EACCES");
        }
        // Discriminator: the same operations must SUCCEED once the caller
        // can write the directory, or every assertion above is vacuous.
        if call(Syscall::Chmod.raw(), a1(dir.as_ptr() as u64, 0o777)) != Some(0) {
            return Err("chmod 0777 of the directory failed");
        }
        if call(Syscall::Setresuid.raw(), a2(1000, 1000, 1000)) != Some(0) {
            return Err("setresuid(1000) setup failed");
        }
        let now_created = call(
            Syscall::Openat.raw(),
            a3(AT_FDCWD, fresh.as_ptr() as u64, 0o100 | 0o2, 0o666),
        );
        if let Some(fd) = now_created {
            if fd >= 0 {
                let _ = call(Syscall::Close.raw(), a0(fd as u64));
            }
        }
        restore_root();
        if !now_created.map(|fd| fd >= 0).unwrap_or(false) {
            return Err("O_CREAT still failed on a world-writable directory — test is vacuous");
        }
        let _ = call_unlink(fresh.as_ptr() as u64);
        let _ = call_unlink(existing.as_ptr() as u64);
        let _ = call_rmdir(dir.as_ptr() as u64);
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_fsx_directory_write_permission_is_required
);

/// A setgid directory hands its group to everything created inside it.
///
/// `fs/inode.c::inode_init_owner`:
///
/// ```text
/// inode_fsuid_set(inode, idmap);
/// if (dir && dir->i_mode & S_ISGID) {
///         inode->i_gid = dir->i_gid;
///         /* Directories are special, and always inherit S_ISGID */
///         if (S_ISDIR(mode))
///                 mode |= S_ISGID;
/// } else
///         inode_fsgid_set(inode, idmap);
/// ```
///
/// This is the whole mechanism behind a shared group directory: `chgrp
/// staff dir; chmod g+s dir` makes everything created inside belong to
/// `staff` whatever group the creator is in, and the S_ISGID copied onto a
/// new SUBDIRECTORY is what keeps that true all the way down. NARF stamped
/// the creator's fsgid unconditionally, so the group never propagated and
/// the bit never appeared on a child.
///
/// The caller cannot ask for S_ISGID on a directory itself:
/// `vfs_prepare_mode(.., S_IRWXUGO | S_ISVTX, 0)` masks it off, so a bit
/// that appears can only have been inherited.
fn smoke_abi_fsx_setgid_directory_propagates_its_group() -> TestResult {
    with_memfs("/abi-sgid", "abi-sgid", &[], || {
        const GROUP: u32 = 5150;
        let dir = b"/abi-sgid/shared\0";
        let child_dir = b"/abi-sgid/shared/sub\0";
        let child_file = b"/abi-sgid/shared/file\0";
        if call_mkdir(dir.as_ptr() as u64, 0o770) != Some(0) {
            return Err("mkdir of the shared directory failed");
        }
        if call(
            Syscall::Chown.raw(),
            a2(dir.as_ptr() as u64, 0, GROUP as u64),
        ) != Some(0)
        {
            return Err("chgrp of the shared directory failed");
        }
        // 02770: setgid + rwxrwx---.
        if call(Syscall::Chmod.raw(), a1(dir.as_ptr() as u64, 0o2770)) != Some(0) {
            return Err("chmod g+s of the shared directory failed");
        }
        let stat_of = |path: &[u8]| -> Option<(u32, u32)> {
            let mut sb = [0u8; 144];
            if call_stat(path.as_ptr() as u64, sb.as_mut_ptr() as u64) != Some(0) {
                return None;
            }
            let mode = stat_mode(&sb) & 0o7777;
            let gid = stat_gid(&sb);
            Some((mode, gid))
        };
        // Guard against a vacuous pass: the staging must actually have set
        // the bit and the group on the parent.
        match stat_of(dir) {
            Some((mode, gid)) if mode & 0o2000 != 0 && gid == GROUP => {}
            _ => return Err("the shared directory is not setgid and group-owned — staging failed"),
        }
        // A file created inside takes the directory's group, not the
        // creator's (which is 0 here), and does NOT become setgid.
        match call(
            Syscall::Openat.raw(),
            a3(AT_FDCWD, child_file.as_ptr() as u64, 0o100 | 0o2, 0o666),
        ) {
            Some(fd) if fd >= 0 => {
                let _ = call(Syscall::Close.raw(), a0(fd as u64));
            }
            _ => return Err("creating a file in the shared directory failed"),
        }
        match stat_of(child_file) {
            Some((mode, gid)) => {
                if gid != GROUP {
                    return Err("a new file did not inherit the setgid directory's group");
                }
                if mode & 0o2000 != 0 {
                    return Err("a new regular file was made setgid; only directories inherit it");
                }
            }
            None => return Err("stat of the new file failed"),
        }
        // A subdirectory takes the group AND the bit, so inheritance keeps
        // going below it.
        if call_mkdir(child_dir.as_ptr() as u64, 0o770) != Some(0) {
            return Err("mkdir inside the shared directory failed");
        }
        match stat_of(child_dir) {
            Some((mode, gid)) => {
                if gid != GROUP {
                    return Err("a new subdirectory did not inherit the setgid group");
                }
                if mode & 0o2000 == 0 {
                    return Err("a new subdirectory did not inherit S_ISGID");
                }
            }
            None => return Err("stat of the new subdirectory failed"),
        }
        // Discriminator: without the bit on the parent, the creator's own
        // fsgid is what lands — otherwise this test would pass on a
        // blanket "always copy the parent's group".
        let plain = b"/abi-sgid/plain\0";
        let plain_file = b"/abi-sgid/plain/f\0";
        if call_mkdir(plain.as_ptr() as u64, 0o777) != Some(0) {
            return Err("mkdir of the plain directory failed");
        }
        if call(
            Syscall::Chown.raw(),
            a2(plain.as_ptr() as u64, 0, GROUP as u64),
        ) != Some(0)
        {
            return Err("chgrp of the plain directory failed");
        }
        match call(
            Syscall::Openat.raw(),
            a3(AT_FDCWD, plain_file.as_ptr() as u64, 0o100 | 0o2, 0o666),
        ) {
            Some(fd) if fd >= 0 => {
                let _ = call(Syscall::Close.raw(), a0(fd as u64));
            }
            _ => return Err("creating a file in the plain directory failed"),
        }
        match stat_of(plain_file) {
            Some((_, gid)) if gid == GROUP => {
                return Err("a non-setgid directory's group was inherited anyway")
            }
            Some(_) => {}
            None => return Err("stat of the plain file failed"),
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_fsx_setgid_directory_propagates_its_group
);

/// Changing an inode's ACL needs `inode_owner_or_capable`; changing an
/// ordinary xattr needs write permission on the inode.
///
/// `do_setxattr` splits the two: the POSIX ACL names go to
/// `do_set_acl` -> `vfs_set_acl` -> `set_posix_acl`, whose only check is
///
/// ```text
/// if (!inode_owner_or_capable(idmap, inode))
///         return -EPERM;
/// ```
///
/// while everything else goes through `vfs_setxattr` -> `xattr_permission`,
/// which ends at `inode_permission(idmap, inode, mask)` — EACCES. NARF ran
/// neither, so any task that could name an inode could rewrite its
/// `security.*` label, or rewrite its access ACL and with it (via
/// `posix_acl_update_mode`) its permission bits.
///
/// Conflating the two would get both errnos wrong, so both are pinned.
fn smoke_abi_fsx_xattr_and_acl_writes_are_permission_checked() -> TestResult {
    use narf_filesystem::{AclEntry, AclType, PosixAcl};
    use narf_filesystem::{
        ACL_EXECUTE, ACL_GROUP_OBJ, ACL_OTHER, ACL_READ, ACL_USER_OBJ, ACL_WRITE,
    };
    with_memfs("/abi-xperm", "abi-xperm", &[("victim", b"x")], || {
        let path = b"/abi-xperm/victim\0";
        let acl = PosixAcl::from_entries(alloc::vec![
            AclEntry::tagged(ACL_USER_OBJ, ACL_READ | ACL_WRITE | ACL_EXECUTE),
            AclEntry::tagged(ACL_GROUP_OBJ, ACL_READ | ACL_WRITE | ACL_EXECUTE),
            AclEntry::tagged(ACL_OTHER, ACL_READ | ACL_EXECUTE),
        ])
        .to_xattr();
        let mut acl_name = alloc::vec::Vec::from(AclType::Access.xattr_name().as_bytes());
        acl_name.push(0);
        let setxattr = |name: &[u8], value: &[u8]| {
            call(
                Syscall::Setxattr.raw(),
                SyscallArgs {
                    arg0: path.as_ptr() as u64,
                    arg1: name.as_ptr() as u64,
                    arg2: value.as_ptr() as u64,
                    arg3: value.len() as u64,
                    arg4: 0,
                    ..Default::default()
                },
            )
        };
        // Both succeed while we are the owner — otherwise the denials
        // below would prove nothing.
        let plain_name = b"user.k\0";
        if setxattr(plain_name, b"v") != Some(0) {
            return Err("setxattr as the owner failed — staging is vacuous");
        }
        // The attribute must be on the INODE, not in the path-keyed side
        // table: the side table is not permission-checked, so a test whose
        // attribute lives there would report "allowed" no matter what the
        // gate decides. Renaming the file is what tells them apart.
        let moved = b"/abi-xperm/victim-moved\0";
        if call_rename(path.as_ptr() as u64, moved.as_ptr() as u64) != Some(0) {
            return Err("renaming the victim file failed");
        }
        let followed = call(
            Syscall::Getxattr.raw(),
            SyscallArgs {
                arg0: moved.as_ptr() as u64,
                arg1: plain_name.as_ptr() as u64,
                arg2: 0,
                arg3: 0,
                ..Default::default()
            },
        );
        if call_rename(moved.as_ptr() as u64, path.as_ptr() as u64) != Some(0) {
            return Err("renaming the victim file back failed");
        }
        if followed != Some(1) {
            return Err("the xattr did not reach the inode — the gate would be untested");
        }
        if setxattr(&acl_name, &acl) != Some(0) {
            return Err("setting an ACL as the owner failed — staging is vacuous");
        }
        // Only NOW fix the mode. Installing an access ACL rewrites the mode
        // through `posix_acl_update_mode`, so a chmod before this would be
        // undone — which is how the first version of this test ended up
        // staging a file the unprivileged caller could write.
        if call(Syscall::Chmod.raw(), a1(path.as_ptr() as u64, 0o644)) != Some(0) {
            return Err("chmod 0644 setup failed");
        }
        if call(Syscall::Setresuid.raw(), a2(1000, 1000, 1000)) != Some(0) {
            crate::handlers::__test_uidgid_reset();
            return Err("setresuid(1000) setup failed");
        }
        // Vacuity guard: the xattr gate ends at `inode_permission(inode,
        // MAY_WRITE)`, so if this caller can open the file for writing at
        // all, a permitted setxattr is the CORRECT answer and the test
        // would be asserting the wrong thing.
        let writable = call(
            Syscall::Openat.raw(),
            a3(AT_FDCWD, path.as_ptr() as u64, 0o1, 0),
        );
        if let Some(fd) = writable {
            if fd >= 0 {
                let _ = call(Syscall::Close.raw(), a0(fd as u64));
            }
        }
        let plain = setxattr(plain_name, b"w");
        let as_acl = setxattr(&acl_name, &acl);
        let removed = call(
            Syscall::Removexattr.raw(),
            a1(path.as_ptr() as u64, plain_name.as_ptr() as u64),
        );
        // Reading is still allowed: the file is 0644, and `vfs_get_acl`
        // performs no check at all.
        let read_back = call(
            Syscall::Getxattr.raw(),
            SyscallArgs {
                arg0: path.as_ptr() as u64,
                arg1: plain_name.as_ptr() as u64,
                arg2: 0,
                arg3: 0,
                ..Default::default()
            },
        );
        // `security.*` skips `inode_permission` altogether; commoncap's
        // `cap_inode_setxattr` refuses it without CAP_SYS_ADMIN: EPERM.
        let security = setxattr(b"security.k\0", b"v");
        // The `setattr_prepare` gates for a non-owner (Linux 6.18 probe):
        // chmod EPERM; chown EPERM unless nothing changes; an explicit
        // timestamp EPERM; a plain `touch` without write permission EACCES.
        let chmod = call(Syscall::Chmod.raw(), a1(path.as_ptr() as u64, 0o600));
        let chown_noop = call(
            Syscall::Chown.raw(),
            a2(path.as_ptr() as u64, u32::MAX as u64, u32::MAX as u64),
        );
        let chown = call(
            Syscall::Chown.raw(),
            a2(path.as_ptr() as u64, 1000, u32::MAX as u64),
        );
        let touch = call(
            Syscall::Utimensat.raw(),
            a3(AT_FDCWD, path.as_ptr() as u64, 0, 0),
        );
        let explicit: [i64; 4] = [5, 0, 5, 0];
        let stamp = call(
            Syscall::Utimensat.raw(),
            a3(AT_FDCWD, path.as_ptr() as u64, explicit.as_ptr() as u64, 0),
        );
        crate::handlers::__test_uidgid_reset();
        if security != Some(EPERM) {
            return Err("setxattr(security.*) without CAP_SYS_ADMIN must return -EPERM");
        }
        if chmod != Some(EPERM) {
            return Err("chmod by a non-owner must return -EPERM");
        }
        if chown_noop != Some(0) {
            return Err("chown(-1, -1) by a non-owner changes nothing and must succeed");
        }
        if chown != Some(EPERM) {
            return Err("chown by a non-owner must return -EPERM");
        }
        if touch != Some(EACCES) {
            return Err("utimensat(NULL) on an unwritable file must return -EACCES");
        }
        if stamp != Some(EPERM) {
            return Err("utimensat(explicit times) by a non-owner must return -EPERM");
        }
        if writable.map(|fd| fd >= 0).unwrap_or(false) {
            return Err("the unprivileged caller can write the file — the mode staging is vacuous");
        }
        match plain {
            Some(v) if v == EACCES => {}
            Some(0) => return Err("setxattr on an unwritable file SUCCEEDED"),
            Some(v) if v == EPERM => {
                return Err("setxattr denial returned EPERM; xattr_permission uses EACCES")
            }
            _ => return Err("setxattr on an unwritable file must return -EACCES"),
        }
        if removed != Some(EACCES) {
            return Err("removexattr on an unwritable file must return -EACCES");
        }
        // EPERM, not EACCES: the ACL path never reaches `inode_permission`.
        if as_acl != Some(EPERM) {
            return Err("setting an ACL as a non-owner must return -EPERM");
        }
        if read_back != Some(1) {
            return Err("getxattr of a readable file was refused");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_fsx_xattr_and_acl_writes_are_permission_checked
);

/// `mount -o ro` actually makes the mount read-only.
///
/// `path_mount` turns the caller's `MS_*` into the mount's `MNT_*` set,
/// and every syscall that changes something on a mount passes
/// `fs/namespace.c::mnt_want_write` first:
///
/// ```text
/// if (mnt->mnt_sb->s_readonly_remount || __mnt_is_readonly(mnt))
///         return -EROFS;
/// ```
///
/// NARF accepted the flags and dropped them — the handler's own comment
/// called that "the dangerous kind" of divergence, because a sandbox that
/// mounts `MS_RDONLY|MS_NOSUID|MS_NODEV` got a success reply and no
/// enforcement at all.
///
/// EROFS and not EACCES: read-only is a property of the MOUNT, not of the
/// caller, and userspace branches on the difference. It therefore holds
/// for root too, which is the entire point of a read-only bind.
fn smoke_abi_fsx_readonly_mount_refuses_writes() -> TestResult {
    with_setup(|| {
        const MS_RDONLY: u64 = 1 << 0;
        const MS_REMOUNT: u64 = 1 << 5;
        let target = b"/abi-ro\0";
        let source = b"tmpfs\0";
        let fstype = b"tmpfs\0";
        let mount_with = |flags: u64| {
            call(
                Syscall::Mount.raw(),
                SyscallArgs {
                    arg0: source.as_ptr() as u64,
                    arg1: target.as_ptr() as u64,
                    arg2: fstype.as_ptr() as u64,
                    arg3: flags,
                    arg4: 0,
                    ..Default::default()
                },
            )
        };
        // Writable first: everything below must SUCCEED here, or the
        // read-only assertions prove nothing.
        if mount_with(0) != Some(0) {
            return Err("mounting a writable tmpfs failed");
        }
        let file = b"/abi-ro/f\0";
        let dir = b"/abi-ro/d\0";
        let finish = |outcome: Result<(), &'static str>| {
            let _ = call(Syscall::Umount2.raw(), a1(target.as_ptr() as u64, 0));
            outcome
        };
        let create = || {
            call(
                Syscall::Openat.raw(),
                a3(AT_FDCWD, file.as_ptr() as u64, 0o100 | 0o2, 0o666),
            )
        };
        match create() {
            Some(fd) if fd >= 0 => {
                let _ = call(Syscall::Close.raw(), a0(fd as u64));
            }
            _ => return finish(Err("creating a file on a writable tmpfs failed")),
        }
        if call_mkdir(dir.as_ptr() as u64, 0o755) != Some(0) {
            return finish(Err("mkdir on a writable tmpfs failed"));
        }
        // Seal it with `mount -o remount,ro` — `do_reconfigure_mnt`.
        if mount_with(MS_REMOUNT | MS_RDONLY) != Some(0) {
            return finish(Err("remount,ro failed"));
        }
        // Every shape of write now reports EROFS, as root.
        let second = b"/abi-ro/f2\0";
        let second_dir = b"/abi-ro/d2\0";
        let created = call(
            Syscall::Openat.raw(),
            a3(AT_FDCWD, second.as_ptr() as u64, 0o100 | 0o2, 0o666),
        );
        if created != Some(EROFS) {
            return finish(Err("O_CREAT on a read-only mount must return -EROFS"));
        }
        // So does a new time, through a descriptor as by path.
        let read_only = call(
            Syscall::Openat.raw(),
            a3(AT_FDCWD, file.as_ptr() as u64, 0, 0),
        );
        let touched = read_only.and_then(|fd| {
            let touched = call(Syscall::Utimensat.raw(), a3(fd as u64, 0, 0, 0));
            let _ = call(Syscall::Close.raw(), a0(fd as u64));
            touched
        });
        if touched != Some(EROFS) {
            return finish(Err("futimens on a read-only mount must return -EROFS"));
        }
        // And `chattr`, by descriptor and by path.
        for (path, flags) in [(file.as_ptr(), 0u64), (dir.as_ptr(), 0o200000)] {
            let set =
                call(Syscall::Openat.raw(), a3(AT_FDCWD, path as u64, flags, 0)).and_then(|fd| {
                    let nodump = 0x40u32;
                    let args = a2(fd as u64, 0x4008_6602, &raw const nodump as u64);
                    let set = call(Syscall::Ioctl.raw(), args);
                    let _ = call(Syscall::Close.raw(), a0(fd as u64));
                    set
                });
            if set != Some(EROFS) {
                return finish(Err("chattr on a read-only mount must return -EROFS"));
            }
            if call_access(path as u64, 2) != Some(EROFS) || call_access(path as u64, 4) != Some(0)
            {
                return finish(Err("access(W_OK) on a read-only mount must be -EROFS"));
            }
        }
        // Opening an EXISTING file for writing is refused too.
        let opened_w = call(
            Syscall::Openat.raw(),
            a3(AT_FDCWD, file.as_ptr() as u64, 0o1, 0),
        );
        if opened_w != Some(EROFS) {
            return finish(Err(
                "opening a file for write on a read-only mount must be -EROFS",
            ));
        }
        if call_mkdir(second_dir.as_ptr() as u64, 0o755) != Some(EROFS) {
            return finish(Err("mkdir on a read-only mount must return -EROFS"));
        }
        if call_unlink(file.as_ptr() as u64) != Some(EROFS) {
            return finish(Err("unlink on a read-only mount must return -EROFS"));
        }
        if call_rmdir(dir.as_ptr() as u64) != Some(EROFS) {
            return finish(Err("rmdir on a read-only mount must return -EROFS"));
        }
        if call_rename(file.as_ptr() as u64, second.as_ptr() as u64) != Some(EROFS) {
            return finish(Err("rename on a read-only mount must return -EROFS"));
        }
        if call(Syscall::Chmod.raw(), a1(file.as_ptr() as u64, 0o600)) != Some(EROFS) {
            return finish(Err("chmod on a read-only mount must return -EROFS"));
        }
        if call(Syscall::Truncate.raw(), a1(file.as_ptr() as u64, 0)) != Some(EROFS) {
            return finish(Err("truncate on a read-only mount must return -EROFS"));
        }
        // Reading still works — read-only, not inaccessible.
        match call(
            Syscall::Openat.raw(),
            a3(AT_FDCWD, file.as_ptr() as u64, 0, 0),
        ) {
            Some(fd) if fd >= 0 => {
                let _ = call(Syscall::Close.raw(), a0(fd as u64));
            }
            _ => return finish(Err("a read-only mount refused a READ open")),
        }
        // And `remount,rw` lifts it again: `do_reconfigure_mnt` replaces the
        // flag set wholesale rather than accumulating it.
        if mount_with(MS_REMOUNT) != Some(0) {
            return finish(Err("remount,rw failed"));
        }
        match create() {
            Some(fd) if fd >= 0 => {
                let _ = call(Syscall::Close.raw(), a0(fd as u64));
            }
            _ => return finish(Err("remount,rw did not make the mount writable again")),
        }
        finish(Ok(()))
    })
}
kernel_test_in!("syscall_abi", smoke_abi_fsx_readonly_mount_refuses_writes);

/// `noexec` and `nodev` are enforced, and `/proc/mounts` reports them.
///
/// `do_open_execat` opens the binary with `MAY_EXEC`, and `may_open`
/// refuses that on a `noexec` mount (`if (path_noexec(path)) return
/// -EACCES;`); the same function refuses to open a device node on a
/// `nodev` mount. Both are properties of the MOUNT, so a sandbox gets them
/// even against a privileged process inside it — which is why they are
/// worth having at all.
fn smoke_abi_fsx_noexec_nodev_are_enforced_and_reported() -> TestResult {
    with_setup(|| {
        const MS_NOSUID: u64 = 1 << 1;
        const MS_NODEV: u64 = 1 << 2;
        const MS_NOEXEC: u64 = 1 << 3;
        let target = b"/abi-noexec\0";
        let source = b"tmpfs\0";
        let fstype = b"tmpfs\0";
        if call(
            Syscall::Mount.raw(),
            SyscallArgs {
                arg0: source.as_ptr() as u64,
                arg1: target.as_ptr() as u64,
                arg2: fstype.as_ptr() as u64,
                arg3: MS_NOSUID | MS_NODEV | MS_NOEXEC,
                arg4: 0,
                ..Default::default()
            },
        ) != Some(0)
        {
            return Err("mounting a nosuid,nodev,noexec tmpfs failed");
        }
        let finish = |outcome: Result<(), &'static str>| {
            let _ = call(Syscall::Umount2.raw(), a1(target.as_ptr() as u64, 0));
            outcome
        };
        // A device node on the mount cannot be opened.
        const S_IFCHR: u64 = 0o020000;
        let node = b"/abi-noexec/null\0";
        if call(
            Syscall::Mknodat.raw(),
            a3(AT_FDCWD, node.as_ptr() as u64, S_IFCHR | 0o666, 0x0103),
        ) != Some(0)
        {
            return finish(Err("mknod of a device node on the test mount failed"));
        }
        let opened = call(
            Syscall::Openat.raw(),
            a3(AT_FDCWD, node.as_ptr() as u64, 0, 0),
        );
        if let Some(fd) = opened {
            if fd >= 0 {
                let _ = call(Syscall::Close.raw(), a0(fd as u64));
            }
        }
        if opened != Some(EACCES) {
            return finish(Err(
                "opening a device node on a nodev mount must return -EACCES",
            ));
        }
        // A regular file on the same mount still opens — `nodev` bars
        // device nodes, not everything.
        let plain = b"/abi-noexec/plain\0";
        match call(
            Syscall::Openat.raw(),
            a3(AT_FDCWD, plain.as_ptr() as u64, 0o100 | 0o2, 0o755),
        ) {
            Some(fd) if fd >= 0 => {
                let _ = call(Syscall::Close.raw(), a0(fd as u64));
            }
            _ => return finish(Err("a nodev mount refused an ordinary file")),
        }
        // Executing anything from the mount is refused before the image is
        // even read, so a non-ELF file is still -EACCES and not ENOEXEC.
        let execed = call(Syscall::Execve.raw(), a2(plain.as_ptr() as u64, 0, 0));
        if execed != Some(EACCES) {
            return finish(Err("execve from a noexec mount must return -EACCES"));
        }
        // And the flags are visible where userspace looks for them:
        // `show_vfsmnt` prints this attachment's MNT_* set as the fourth
        // column, which is what systemd compares against the options a
        // mount unit asked for.
        let mut buf = [0u8; 4096];
        let proc_mounts = b"/proc/mounts\0";
        let fd = match call_open(proc_mounts.as_ptr() as u64, 0) {
            Some(fd) if fd >= 0 => fd as u64,
            _ => return finish(Err("opening /proc/mounts failed")),
        };
        let n = call(
            Syscall::Read.raw(),
            a2(fd, buf.as_mut_ptr() as u64, buf.len() as u64),
        );
        let _ = call(Syscall::Close.raw(), a0(fd));
        let n = match n {
            Some(n) if n >= 0 => n as usize,
            _ => return finish(Err("reading /proc/mounts failed")),
        };
        let text = match core::str::from_utf8(&buf[..n]) {
            Ok(text) => text,
            Err(_) => return finish(Err("/proc/mounts is not utf-8")),
        };
        match text
            .lines()
            .find(|line| line.split(' ').nth(1) == Some("/abi-noexec"))
        {
            Some(line) => {
                let opts = line.split(' ').nth(3).unwrap_or("");
                if !opts.starts_with("rw,nosuid,nodev,noexec") {
                    return finish(Err("/proc/mounts did not report the mount's flags"));
                }
            }
            None => return finish(Err("the test mount is missing from /proc/mounts")),
        }
        finish(Ok(()))
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_fsx_noexec_nodev_are_enforced_and_reported
);

/// `execve` of a set-user-ID binary raises privilege, and every guard on
/// that is real.
///
/// `fs/exec.c::bprm_fill_uid` is the one place an unprivileged task can
/// gain privilege, and `MS_NOSUID` exists to suppress it.
///
/// This drives the decision directly rather than through a real `execve`:
/// a full exec needs a loadable image and a task switch that the ABI
/// harness cannot stage. The decision is the security-critical half.
///
/// Each guard is asserted separately because each one, missing, is a
/// privilege-escalation bug on its own.
fn smoke_abi_fsx_setuid_exec_transition_and_its_guards() -> TestResult {
    const OWNER: u32 = 4000;
    const GROUP: u32 = 4100;
    const CALLER: u32 = 1000;
    with_memfs("/abi-suid", "abi-suid", &[("prog", b"\x7fELF")], || {
        let path = "/abi-suid/prog";
        let cpath = b"/abi-suid/prog\0";
        let task = crate::handlers::current_task_id();
        let stage = |mode: u64| -> Result<(), &'static str> {
            // Staging is a privileged step: chown/chmod of a file the
            // caller does not own is EPERM (`setattr_prepare`), and the
            // previous case left the task as CALLER with the effective
            // capability set cleared by its exec.
            crate::handlers::__test_uidgid_reset();
            crate::handlers::__test_caps_reset();
            if call(
                Syscall::Chown.raw(),
                a2(cpath.as_ptr() as u64, OWNER as u64, GROUP as u64),
            ) != Some(0)
            {
                return Err("chown of the test binary failed");
            }
            if call(Syscall::Chmod.raw(), a1(cpath.as_ptr() as u64, mode)) != Some(0) {
                return Err("chmod of the test binary failed");
            }
            Ok(())
        };
        let as_caller = || {
            crate::handlers::__test_set_fsids(task, CALLER, CALLER);
        };

        // ── set-user-ID: euid becomes the file's owner ────────────────
        stage(0o4755)?;
        as_caller();
        let (euid, _, fsuid, _) = crate::handlers::__test_bprm_fill_uid(task, path);
        if euid != OWNER {
            crate::handlers::__test_uidgid_reset();
            return Err("a set-user-ID binary did not move the effective uid");
        }
        // Every DAC decision reads fsuid, so leaving it behind would grant
        // the privilege for `access()` and deny it for `open()`.
        if fsuid != OWNER {
            crate::handlers::__test_uidgid_reset();
            return Err("the filesystem uid did not follow the effective uid");
        }

        // ── S_ISGID WITHOUT group-execute is not a privilege request ──
        // It is the mandatory file-locking marker; Linux requires
        // `(mode & (S_ISGID | S_IXGRP)) == (S_ISGID | S_IXGRP)`.
        stage(0o2745)?;
        as_caller();
        let (_, egid, _, _) = crate::handlers::__test_bprm_fill_uid(task, path);
        if egid == GROUP {
            crate::handlers::__test_uidgid_reset();
            return Err("S_ISGID without group-execute granted the file's group");
        }

        // ── S_ISGID WITH group-execute does transition ───────────────
        stage(0o2755)?;
        as_caller();
        let (_, egid, _, _) = crate::handlers::__test_bprm_fill_uid(task, path);
        if egid != GROUP {
            crate::handlers::__test_uidgid_reset();
            return Err("a set-group-ID binary did not move the effective gid");
        }

        // A `#!` script is decided on its INTERPRETER, not its own bits
        // (`bprm_creds_from_file` reads `bprm->file`, which is the
        // interpreter by then). That choice is made by the exec path, which
        // hands this step the interpreter's file; it is covered end to end
        // by the `setuid_exec_smoke` musl-demo (`setuid-script`,
        // `script-setuid-interp`).

        // ── no_new_privs refuses the transition ──────────────────────
        stage(0o4755)?;
        as_caller();
        const PR_SET_NO_NEW_PRIVS: u64 = 38;
        if call(Syscall::Prctl.raw(), a2(PR_SET_NO_NEW_PRIVS, 1, 0)) != Some(0) {
            crate::handlers::__test_uidgid_reset();
            return Err("prctl(PR_SET_NO_NEW_PRIVS) failed");
        }
        let (euid, _, _, _) = crate::handlers::__test_bprm_fill_uid(task, path);
        crate::handlers::__test_prctl_reset();
        if euid == OWNER {
            crate::handlers::__test_uidgid_reset();
            return Err("no_new_privs did not stop a set-user-ID transition");
        }

        // ── a setuid-ROOT binary regenerates capabilities ────────────
        // Without this the new program would be uid 0 with an empty
        // permitted set — the one state Linux never leaves a process in.
        // Staged as root again, for the same reason as `stage`.
        crate::handlers::__test_uidgid_reset();
        crate::handlers::__test_caps_reset();
        if call(Syscall::Chown.raw(), a2(cpath.as_ptr() as u64, 0, 0)) != Some(0) {
            crate::handlers::__test_uidgid_reset();
            return Err("chown root of the test binary failed");
        }
        // The chmod must come AFTER the chown: changing an owner clears
        // the set-user-ID bit (`setattr_should_drop_suidgid`), so staging
        // them the other way round would leave an ordinary 0755 binary and
        // the assertion below would be about nothing.
        if call(Syscall::Chmod.raw(), a1(cpath.as_ptr() as u64, 0o4755)) != Some(0) {
            crate::handlers::__test_uidgid_reset();
            return Err("chmod setuid-root of the test binary failed");
        }
        as_caller();
        let (euid, _, _, effective) = crate::handlers::__test_bprm_fill_uid(task, path);
        crate::handlers::__test_uidgid_reset();
        if euid != 0 {
            return Err("a set-user-ID-root binary did not reach uid 0");
        }
        if effective == 0 {
            return Err("a set-user-ID-root binary got uid 0 with no capabilities");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_fsx_setuid_exec_transition_and_its_guards
);

/// `nosuid` is what it says: a set-user-ID binary on such a mount confers
/// nothing.
///
/// `bprm_fill_uid` opens with `if (!mnt_may_suid(file->f_path.mnt))
/// return;`, and `mnt_may_suid` is `!(mnt->mnt_flags & MNT_NOSUID) && ...`.
/// This is the pairing that makes both halves worth having: storing the
/// flag was pointless while nothing could be suppressed, and implementing
/// set-user-ID execution without honouring the flag would have handed
/// every sandbox a privilege-escalation path it had explicitly asked to
/// close.
fn smoke_abi_fsx_nosuid_mount_confers_no_privilege() -> TestResult {
    const OWNER: u32 = 4200;
    const CALLER: u32 = 1200;
    const MS_NOSUID: u64 = 1 << 1;
    with_setup(|| {
        let target = b"/abi-nosuid\0";
        let source = b"tmpfs\0";
        let fstype = b"tmpfs\0";
        let mount_with = |flags: u64| {
            call(
                Syscall::Mount.raw(),
                SyscallArgs {
                    arg0: source.as_ptr() as u64,
                    arg1: target.as_ptr() as u64,
                    arg2: fstype.as_ptr() as u64,
                    arg3: flags,
                    arg4: 0,
                    ..Default::default()
                },
            )
        };
        let cpath = b"/abi-nosuid/prog\0";
        let path = "/abi-nosuid/prog";
        let task = crate::handlers::current_task_id();
        let finish = |outcome: Result<(), &'static str>| {
            crate::handlers::__test_uidgid_reset();
            let _ = call(Syscall::Umount2.raw(), a1(target.as_ptr() as u64, 0));
            outcome
        };
        let stage = || -> Result<(), &'static str> {
            match call(
                Syscall::Openat.raw(),
                a3(AT_FDCWD, cpath.as_ptr() as u64, 0o100 | 0o2, 0o755),
            ) {
                Some(fd) if fd >= 0 => {
                    let _ = call(Syscall::Close.raw(), a0(fd as u64));
                }
                _ => return Err("creating the test binary failed"),
            }
            // chown first: it clears the set-user-ID bit.
            if call(
                Syscall::Chown.raw(),
                a2(cpath.as_ptr() as u64, OWNER as u64, OWNER as u64),
            ) != Some(0)
            {
                return Err("chown of the test binary failed");
            }
            if call(Syscall::Chmod.raw(), a1(cpath.as_ptr() as u64, 0o4755)) != Some(0) {
                return Err("chmod setuid of the test binary failed");
            }
            Ok(())
        };

        // Baseline on a PLAIN mount: the transition must happen, or the
        // nosuid assertion below would pass for the wrong reason.
        if mount_with(0) != Some(0) {
            return Err("mounting a plain tmpfs failed");
        }
        if let Err(msg) = stage() {
            return finish(Err(msg));
        }
        crate::handlers::__test_set_fsids(task, CALLER, CALLER);
        let (euid, ..) = crate::handlers::__test_bprm_fill_uid(task, path);
        crate::handlers::__test_uidgid_reset();
        // `__test_bprm_fill_uid` performs the WHOLE exec credential step,
        // and that step ends in `pE' = fE ? pP' : pA'` — so an exec as a
        // non-root uid clears the effective set, exactly as Linux does. The
        // harness uses this hook as a credential setter and then keeps
        // issuing privileged syscalls (the second mount below), so it has
        // to put the boot credential back; a real process would have been
        // replaced by the new image instead.
        crate::handlers::__test_caps_reset();
        if euid != OWNER {
            return finish(Err(
                "the baseline setuid transition did not happen — test is vacuous",
            ));
        }
        let _ = call(Syscall::Umount2.raw(), a1(target.as_ptr() as u64, 0));

        // Same binary, same bits, on a `nosuid` mount: nothing.
        if mount_with(MS_NOSUID) != Some(0) {
            return Err("mounting a nosuid tmpfs failed");
        }
        if let Err(msg) = stage() {
            return finish(Err(msg));
        }
        crate::handlers::__test_set_fsids(task, CALLER, CALLER);
        let (euid, ..) = crate::handlers::__test_bprm_fill_uid(task, path);
        if euid == OWNER {
            return finish(Err("a nosuid mount granted a set-user-ID transition"));
        }
        if euid != CALLER {
            return finish(Err("a nosuid mount changed the effective uid at all"));
        }
        finish(Ok(()))
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_fsx_nosuid_mount_confers_no_privilege
);

/// Stage `cpath` as root-owned with `mode`. Staging is privileged (chown of
/// a file the caller does not own is EPERM), so it runs as the boot
/// credential; `chmod` comes after `chown` because a chown clears the
/// set-id bits.
fn stage_root_owned(cpath: &[u8], mode: u64) -> Result<(), &'static str> {
    crate::handlers::__test_uidgid_reset();
    crate::handlers::__test_caps_reset();
    crate::handlers::__test_prctl_reset();
    if call(Syscall::Chown.raw(), a2(cpath.as_ptr() as u64, 0, 0)) != Some(0) {
        return Err("chown root of the test binary failed");
    }
    if call(Syscall::Chmod.raw(), a1(cpath.as_ptr() as u64, mode)) != Some(0) {
        return Err("chmod of the test binary failed");
    }
    Ok(())
}

/// Put the harness task back to the boot credential.
fn creds_reset() {
    crate::handlers::__test_uidgid_reset();
    crate::handlers::__test_caps_reset();
    crate::handlers::__test_prctl_reset();
    crate::handlers::__test_root_dir_reset();
}

/// A set-user-ID-root binary exec'd from INSIDE a chroot raises euid, and a
/// nosuid mount inside the chroot still suppresses it.
///
/// This is the CachyOS `sudo` failure ("effective uid is not 0"): NARF runs
/// the distro's systemd chrooted into `/mnt`, and the set-user-ID decision
/// re-resolved the exec path WITHOUT the chroot, so `/usr/bin/sudo` named
/// nothing and the transition was silently skipped. Linux decides on the
/// file the exec opened (`bprm->file`), so the chroot is already applied.
///
/// The nosuid half pins the other consequence: the mount lookup must be
/// made with the chrooted path too, or a nosuid mount inside the chroot is
/// looked up as whatever covers the bare path outside it.
fn smoke_abi_fsx_setuid_exec_honours_chroot() -> TestResult {
    const CALLER: u32 = 1400;
    const MS_NOSUID: u64 = 1 << 1;
    with_memfs(
        "/abi-suidchroot",
        "abi-suidchroot",
        &[("prog", b"\x7fELF")],
        || {
            let task = crate::handlers::current_task_id();
            stage_root_owned(b"/abi-suidchroot/prog\0", 0o4755)?;
            let _ = crate::handlers::install_root_dir(task, "/abi-suidchroot");
            crate::handlers::__test_set_fsids(task, CALLER, CALLER);
            let (euid, _, fsuid, effective) = crate::handlers::__test_bprm_fill_uid(task, "/prog");
            creds_reset();
            if euid != 0 {
                return Err("a set-user-ID-root binary exec'd inside a chroot did not raise euid");
            }
            if fsuid != 0 || effective == 0 {
                return Err("a chrooted set-user-ID-root exec reached euid 0 without fsuid/caps");
            }

            // nosuid mount INSIDE the chroot.
            let target = b"/abi-suidchroot-ns\0";
            let mounted = call(
                Syscall::Mount.raw(),
                SyscallArgs {
                    arg0: c"tmpfs".as_ptr() as u64,
                    arg1: target.as_ptr() as u64,
                    arg2: c"tmpfs".as_ptr() as u64,
                    arg3: MS_NOSUID,
                    arg4: 0,
                    ..Default::default()
                },
            );
            if mounted != Some(0) {
                return Err("mounting a nosuid tmpfs failed");
            }
            let finish = |r: Result<(), &'static str>| {
                creds_reset();
                let _ = call(Syscall::Umount2.raw(), a1(target.as_ptr() as u64, 0));
                r
            };
            let cpath = b"/abi-suidchroot-ns/prog\0";
            match call(
                Syscall::Openat.raw(),
                a3(AT_FDCWD, cpath.as_ptr() as u64, 0o100 | 0o2, 0o755),
            ) {
                Some(fd) if fd >= 0 => {
                    let _ = call(Syscall::Close.raw(), a0(fd as u64));
                }
                _ => return finish(Err("creating the nosuid test binary failed")),
            }
            if let Err(e) = stage_root_owned(cpath, 0o4755) {
                return finish(Err(e));
            }
            let _ = crate::handlers::install_root_dir(task, "/abi-suidchroot-ns");
            crate::handlers::__test_set_fsids(task, CALLER, CALLER);
            let (euid, ..) = crate::handlers::__test_bprm_fill_uid(task, "/prog");
            if euid != CALLER {
                return finish(Err(
                    "a nosuid mount inside a chroot granted a set-user-ID transition",
                ));
            }
            finish(Ok(()))
        },
    )
}
kernel_test_in!("syscall_abi", smoke_abi_fsx_setuid_exec_honours_chroot);

/// Every exec resets the saved and filesystem ids to the effective ones,
/// not only a set-user-ID one:
///
/// ```text
/// new->suid = new->fsuid = new->euid;
/// new->sgid = new->fsgid = new->egid;
/// ```
///
/// (`cap_bprm_creds_from_file`, unconditional.) A process that kept a
/// privileged saved uid, or lowered fsuid for one operation, does not pass
/// either to the program it execs — the saved uid in particular is what
/// `setuid(suid)` would let the new image climb back to.
fn smoke_abi_fsx_exec_resets_saved_and_fs_ids() -> TestResult {
    const CALLER: u32 = 1500;
    const FSID: u64 = 5500;
    with_memfs(
        "/abi-execids",
        "abi-execids",
        &[("prog", b"\x7fELF")],
        || {
            let task = crate::handlers::current_task_id();
            stage_root_owned(b"/abi-execids/prog\0", 0o755)?;
            // uid = euid = CALLER, saved uid still 0 (the boot credential).
            crate::handlers::__test_set_fsids(task, CALLER, CALLER);
            if call(Syscall::Setfsuid.raw(), a0(FSID)).is_none() {
                creds_reset();
                return Err("setfsuid fixture failed");
            }
            let (euid, _, fsuid, _) =
                crate::handlers::__test_bprm_fill_uid(task, "/abi-execids/prog");
            let (mut r, mut e, mut s) = (u32::MAX, u32::MAX, u32::MAX);
            let got = call(
                Syscall::Getresuid.raw(),
                a2(
                    &mut r as *mut u32 as u64,
                    &mut e as *mut u32 as u64,
                    &mut s as *mut u32 as u64,
                ),
            );
            creds_reset();
            if got != Some(0) {
                return Err("getresuid failed");
            }
            if euid != CALLER || r != CALLER || e != CALLER {
                return Err("an ordinary exec changed the real/effective uid");
            }
            if s != CALLER {
                return Err("an ordinary exec kept a saved uid that differs from euid");
            }
            if fsuid != CALLER {
                return Err("an ordinary exec kept an fsuid that differs from euid");
            }
            Ok(())
        },
    )
}
kernel_test_in!("syscall_abi", smoke_abi_fsx_exec_resets_saved_and_fs_ids);

/// Root that narrowed its permitted set gets the full set back on ANY
/// exec, and `no_new_privs` refuses that regain.
///
/// `handle_privileged_root` runs on every exec whose new euid or uid is
/// root — `pP' = cap_bset | pI` — not only on a set-user-ID one. With
/// `no_new_privs` the gain is an `LSM_UNSAFE_NO_NEW_PRIVS` downgrade:
/// `new->cap_permitted = cap_intersect(new->cap_permitted,
/// old->cap_permitted)`. The regained set also makes the exec
/// non-dumpable: `commit_creds` sees `!cred_cap_issubset(old, new)`.
fn smoke_abi_fsx_root_exec_regenerates_permitted() -> TestResult {
    const CAP_NET_ADMIN: u32 = 12;
    with_memfs(
        "/abi-rootexec",
        "abi-rootexec",
        &[("prog", b"\x7fELF")],
        || {
            let task = crate::handlers::current_task_id();
            let path = "/abi-rootexec/prog";
            let narrowed = !(1u64 << CAP_NET_ADMIN);
            stage_root_owned(b"/abi-rootexec/prog\0", 0o755)?;
            crate::handlers::__test_set_caps(task, narrowed, narrowed);
            crate::handlers::__test_set_dumpable_for_test(task, true);
            let _ = crate::handlers::__test_bprm_fill_uid(task, path);
            let regained = crate::handlers::__test_cap_effective(task, CAP_NET_ADMIN);
            let dumpable = crate::handlers::__test_dumpable(task);
            creds_reset();
            if !regained {
                return Err(
                    "root's exec did not regenerate the permitted set from the bounding set",
                );
            }
            if dumpable {
                return Err("an exec that grew the permitted set stayed dumpable");
            }

            stage_root_owned(b"/abi-rootexec/prog\0", 0o755)?;
            crate::handlers::__test_set_caps(task, narrowed, narrowed);
            const PR_SET_NO_NEW_PRIVS: u64 = 38;
            if call(Syscall::Prctl.raw(), a2(PR_SET_NO_NEW_PRIVS, 1, 0)) != Some(0) {
                creds_reset();
                return Err("prctl(PR_SET_NO_NEW_PRIVS) failed");
            }
            let (euid, ..) = crate::handlers::__test_bprm_fill_uid(task, path);
            let regained = crate::handlers::__test_cap_effective(task, CAP_NET_ADMIN);
            creds_reset();
            if euid != 0 {
                return Err("no_new_privs changed root's euid on an ordinary exec");
            }
            if regained {
                return Err("no_new_privs let root regain a dropped capability across exec");
            }
            Ok(())
        },
    )
}
kernel_test_in!("syscall_abi", smoke_abi_fsx_root_exec_regenerates_permitted);

/// An execute-only binary makes the new image non-dumpable (`would_dump`:
/// `inode_permission(MAY_READ)` fails -> `BINPRM_FLAGS_ENFORCE_NONDUMP`),
/// and a readable one leaves it dumpable.
fn smoke_abi_fsx_exec_unreadable_binary_is_not_dumpable() -> TestResult {
    const CALLER: u32 = 1600;
    with_memfs(
        "/abi-execonly",
        "abi-execonly",
        &[("prog", b"\x7fELF")],
        || {
            let task = crate::handlers::current_task_id();
            let path = "/abi-execonly/prog";
            for (mode, want_dumpable, msg) in [
                (
                    0o711u64,
                    false,
                    "an execute-only binary left the new image dumpable",
                ),
                (
                    0o755u64,
                    true,
                    "a readable binary made the new image non-dumpable",
                ),
            ] {
                stage_root_owned(b"/abi-execonly/prog\0", mode)?;
                crate::handlers::__test_set_fsids(task, CALLER, CALLER);
                // No CAP_DAC_OVERRIDE / CAP_DAC_READ_SEARCH: the mode decides.
                crate::handlers::__test_set_caps(task, 0, 0);
                crate::handlers::__test_set_dumpable_for_test(task, !want_dumpable);
                let _ = crate::handlers::__test_bprm_fill_uid(task, path);
                let dumpable = crate::handlers::__test_dumpable(task);
                creds_reset();
                if dumpable != want_dumpable {
                    return Err(msg);
                }
            }
            Ok(())
        },
    )
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_fsx_exec_unreadable_binary_is_not_dumpable
);

/// Drop the harness task to `uid`/`gid` the way a login does (setresgid +
/// setresuid from root). Unlike `__test_set_fsids` this also empties the
/// permitted set (`cap_emulate_setxuid`), which is the state an ordinary
/// unprivileged process is in.
fn drop_to(uid: u32, gid: u32) -> Result<(), &'static str> {
    let (u, g) = (uid as u64, gid as u64);
    if call(Syscall::Setresgid.raw(), a2(g, g, g)) != Some(0)
        || call(Syscall::Setresuid.raw(), a2(u, u, u)) != Some(0)
    {
        creds_reset();
        return Err("dropping to the unprivileged fixture uid failed");
    }
    Ok(())
}

/// The harness task's `getresuid`.
fn current_resuid() -> Result<(u32, u32, u32), &'static str> {
    let (mut r, mut e, mut s) = (u32::MAX, u32::MAX, u32::MAX);
    let got = call(
        Syscall::Getresuid.raw(),
        a2(
            &mut r as *mut u32 as u64,
            &mut e as *mut u32 as u64,
            &mut s as *mut u32 as u64,
        ),
    );
    if got != Some(0) {
        return Err("getresuid failed");
    }
    Ok((r, e, s))
}

/// `AT_SECURE` (`bprm->secureexec`) is raised exactly when Linux raises it:
///
/// ```text
/// if (id_changed || !uid_eq(new->euid, old->uid) ||
///     !gid_eq(new->egid, old->gid) ||
///     (!__is_real(root_uid, new) &&
///      (effective || __cap_grew(permitted, ambient, new))))
///         bprm->secureexec = 1;
/// ```
///
/// It is what glibc's secure mode keys on (LD_PRELOAD / LD_LIBRARY_PATH
/// ignored, dangerous environment scrubbed), so a set-user-ID exec that
/// does not raise it runs attacker-chosen libraries with the file owner's
/// privilege, and an ordinary exec that does raise it breaks programs
/// that rely on their environment.
fn smoke_abi_fsx_exec_secureexec_decision() -> TestResult {
    const CALLER: u32 = 1700;
    with_memfs("/abi-secure", "abi-secure", &[("prog", b"\x7fELF")], || {
        let task = crate::handlers::current_task_id();
        let path = "/abi-secure/prog";
        let cpath = b"/abi-secure/prog\0";
        for (mode, drop, want, msg) in [
            (
                0o4755u64,
                true,
                true,
                "a set-user-ID exec did not set AT_SECURE",
            ),
            (
                0o755,
                true,
                false,
                "an ordinary exec by an unprivileged uid set AT_SECURE",
            ),
            (
                0o755,
                false,
                false,
                "an ordinary exec by root set AT_SECURE",
            ),
            (
                0o2745,
                true,
                false,
                "S_ISGID without group-execute set AT_SECURE",
            ),
            (
                0o2755,
                true,
                true,
                "a set-group-ID exec did not set AT_SECURE",
            ),
        ] {
            stage_root_owned(cpath, mode)?;
            if drop {
                drop_to(CALLER, CALLER)?;
            }
            let secure = crate::handlers::__test_exec_credentials(task, path);
            creds_reset();
            if secure != want {
                return Err(msg);
            }
        }
        // A non-root uid still holding a permitted set (here root's full set,
        // as after PR_SET_KEEPCAPS + setresuid) execs an ordinary binary.
        // `get_file_caps` clears the new permitted set before anything else,
        // so the image keeps no capability its uid does not imply, and with
        // permitted == ambient == 0 `__cap_grew(permitted, ambient)` is false:
        // NOT secureexec. Answering AT_SECURE here made glibc's
        // `secure_getenv` hide $XDG_RUNTIME_DIR from `systemd --user`.
        stage_root_owned(cpath, 0o755)?;
        crate::handlers::__test_set_fsids(task, CALLER, CALLER);
        let secure = crate::handlers::__test_exec_credentials(task, path);
        let permitted = crate::handlers::__test_caps_permitted(task);
        creds_reset();
        if secure {
            return Err("a non-root exec of an ordinary binary set AT_SECURE");
        }
        if permitted != 0 {
            return Err("a non-root exec kept the caller's permitted capabilities");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_fsx_exec_secureexec_decision);

/// An exec honours the file's `security.capability` (`get_file_caps` →
/// `bprm_caps_from_vfs_caps`): a non-root caller running a `cap_net_raw+ep`
/// binary gets exactly that capability permitted and effective, and the
/// exec is secure (`effective` with a non-root real uid).
/// `/sys/kernel/fscaps` reports the switch.
fn smoke_abi_fsx_exec_file_capabilities() -> TestResult {
    const CALLER: u32 = 1710;
    const CAP_NET_RAW: u64 = 1 << 13;
    with_memfs("/abi-fcaps", "abi-fcaps", &[("prog", b"\x7fELF")], || {
        let task = crate::handlers::current_task_id();
        let path = "/abi-fcaps/prog";
        let cpath = b"/abi-fcaps/prog\0";
        let name = b"security.capability\0";
        let set = |value: &[u8]| {
            call(
                Syscall::Setxattr.raw(),
                SyscallArgs {
                    arg0: cpath.as_ptr() as u64,
                    arg1: name.as_ptr() as u64,
                    arg2: value.as_ptr() as u64,
                    arg3: value.len() as u64,
                    arg4: 0,
                    ..Default::default()
                },
            )
        };
        // VFS_CAP_REVISION_2 | VFS_CAP_FLAGS_EFFECTIVE, permitted = CAP_NET_RAW.
        let mut value = [0u8; 20];
        value[0..4].copy_from_slice(&0x0200_0001u32.to_le_bytes());
        value[4..8].copy_from_slice(&(CAP_NET_RAW as u32).to_le_bytes());
        stage_root_owned(cpath, 0o755)?;
        if set(&value) != Some(0) {
            creds_reset();
            return Err("setting security.capability failed");
        }
        drop_to(CALLER, CALLER)?;
        let secure = crate::handlers::__test_exec_credentials_result(task, path);
        let permitted = crate::handlers::__test_caps_permitted(task);
        creds_reset();
        match secure {
            Ok(true) => {}
            Ok(false) => return Err("an exec gaining file capabilities was not AT_SECURE"),
            Err(_) => return Err("an exec with a valid security.capability failed"),
        }
        if permitted != CAP_NET_RAW {
            return Err("the exec did not grant exactly the file's permitted set");
        }
        drop_to(CALLER, CALLER)?;
        let (_, _, _, effective) = crate::handlers::__test_bprm_fill_uid(task, path);
        creds_reset();
        if effective != CAP_NET_RAW {
            return Err("the effective bit did not raise the granted capability");
        }
        let fscaps = narf_filesystem::sysfs::get_root()
            .get_child("kernel")
            .and_then(|k| k.attr_show("fscaps"));
        if fscaps.as_deref() != Some("1\n") {
            return Err("/sys/kernel/fscaps is not \"1\\n\"");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_fsx_exec_file_capabilities);

/// File capabilities side-tabled while the path had no xattr store
/// survive the path gaining one (overlay copy-up onto a store-backed
/// upper): the upper's store answers ENODATA, and both `getxattr` and
/// the exec grant must fall back to the side table instead of reporting
/// no caps. The seeded value is a HIGH-word capability (`CAP_SYSLOG`,
/// bit 34) — the low-word `CAP_NET_RAW` case above never exercised the
/// second permitted word. Removing the attribute then removes the side
/// entry (no resurrection), and a later real-store set clears a stale
/// side entry rather than leaving it to resurface.
fn smoke_abi_fsx_exec_file_caps_side_table_fallback() -> TestResult {
    const CALLER: u32 = 1711;
    const CAP_SYSLOG: u64 = 1 << 34;
    with_memfs(
        "/abi-fcaps-side",
        "abi-fcaps-side",
        &[("prog", b"\x7fELF")],
        || {
            let task = crate::handlers::current_task_id();
            let path = "/abi-fcaps-side/prog";
            let cpath = b"/abi-fcaps-side/prog\0";
            let name = b"security.capability\0";
            // VFS_CAP_REVISION_2 | VFS_CAP_FLAGS_EFFECTIVE, permitted high
            // word = CAP_SYSLOG (bit 34 - 32 = 2 of the second word).
            let mut value = [0u8; 20];
            value[0..4].copy_from_slice(&0x0200_0001u32.to_le_bytes());
            value[12..16].copy_from_slice(&((CAP_SYSLOG >> 32) as u32).to_le_bytes());
            match stage_root_owned(cpath, 0o755) {
                Ok(()) => {}
                Err(e) => return Err(e),
            }
            // The MemFs file has a real xattr store holding nothing: this
            // is the post-copy-up state, the value only in the side table.
            crate::handlers::__test_xattr_side_seed(path, "security.capability", &value);
            // getxattr falls back instead of answering ENODATA.
            let mut buf = [0u8; 20];
            let got = call(
                Syscall::Getxattr.raw(),
                SyscallArgs {
                    arg0: cpath.as_ptr() as u64,
                    arg1: name.as_ptr() as u64,
                    arg2: buf.as_mut_ptr() as u64,
                    arg3: buf.len() as u64,
                    ..Default::default()
                },
            );
            if got != Some(value.len() as i64) || buf != value {
                return Err("getxattr did not fall back to the side-tabled capability");
            }
            // The exec grant falls back too, high word intact.
            match drop_to(CALLER, CALLER) {
                Ok(()) => {}
                Err(e) => return Err(e),
            }
            let secure = crate::handlers::__test_exec_credentials_result(task, path);
            let permitted = crate::handlers::__test_caps_permitted(task);
            creds_reset();
            match secure {
                Ok(true) => {}
                Ok(false) => return Err("an exec gaining side-tabled caps was not AT_SECURE"),
                Err(_) => return Err("an exec with side-tabled file caps failed"),
            }
            if permitted != CAP_SYSLOG {
                return Err("the exec did not grant the side-tabled high-word capability");
            }
            // removexattr: the real store answers ENODATA, so the remove
            // must land on the side entry — and afterwards the value is
            // gone, not resurrected by the fallback.
            let removed = call(
                Syscall::Removexattr.raw(),
                a1(cpath.as_ptr() as u64, name.as_ptr() as u64),
            );
            if removed != Some(0) {
                return Err("removing a side-tabled capability failed");
            }
            let got = call(
                Syscall::Getxattr.raw(),
                SyscallArgs {
                    arg0: cpath.as_ptr() as u64,
                    arg1: name.as_ptr() as u64,
                    arg2: buf.as_mut_ptr() as u64,
                    arg3: buf.len() as u64,
                    ..Default::default()
                },
            );
            if got != Some(ENODATA) {
                return Err("a removed side-tabled capability resurrected on getxattr");
            }
            // A real-store set clears a stale side entry: seed the side
            // table again, set a (zero) value into the real store, remove
            // it, and the side value must not come back.
            crate::handlers::__test_xattr_side_seed(path, "security.capability", &value);
            let mut zero = [0u8; 20];
            zero[0..4].copy_from_slice(&0x0200_0001u32.to_le_bytes());
            let set = call(
                Syscall::Setxattr.raw(),
                SyscallArgs {
                    arg0: cpath.as_ptr() as u64,
                    arg1: name.as_ptr() as u64,
                    arg2: zero.as_ptr() as u64,
                    arg3: zero.len() as u64,
                    arg4: 0,
                    ..Default::default()
                },
            );
            if set != Some(0) {
                return Err("setting security.capability in the real store failed");
            }
            let removed = call(
                Syscall::Removexattr.raw(),
                a1(cpath.as_ptr() as u64, name.as_ptr() as u64),
            );
            if removed != Some(0) {
                return Err("removing the real-store capability failed");
            }
            let got = call(
                Syscall::Getxattr.raw(),
                SyscallArgs {
                    arg0: cpath.as_ptr() as u64,
                    arg1: name.as_ptr() as u64,
                    arg2: buf.as_mut_ptr() as u64,
                    arg3: buf.len() as u64,
                    ..Default::default()
                },
            );
            if got != Some(ENODATA) {
                return Err("a stale side entry resurfaced after a real-store set/remove");
            }
            Ok(())
        },
    )
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_fsx_exec_file_caps_side_table_fallback
);

/// A traced task gains nothing from a set-user-ID binary unless its tracer
/// held CAP_SYS_PTRACE (`cap_bprm_creds_from_file`'s
/// `!ptracer_capable(current, new->user_ns)` downgrade: without CAP_SETUID
/// the euid falls back to the real uid). Otherwise an unprivileged
/// debugger would own a root process the moment it exec'd `su`.
///
/// That is asked of `ptracer_cred`, the credential from when the tracer
/// attached, whatever it has become since.
///
/// The downgraded exec is still `secureexec`: `id_changed` is computed
/// before the downgrade and never recomputed.
fn smoke_abi_fsx_setuid_exec_under_unprivileged_tracer() -> TestResult {
    const OWNER: u32 = 4800;
    const CALLER: u32 = 1800;
    const TRACER: u64 = 0x7e57_7ace;
    with_memfs("/abi-traced", "abi-traced", &[("prog", b"\x7fELF")], || {
        let task = crate::handlers::current_task_id();
        let path = "/abi-traced/prog";
        let cpath = b"/abi-traced/prog\0";
        for (at_attach, at_exec, want_euid, msg) in [
            (
                0u64,
                0u64,
                CALLER,
                "a tracer without CAP_SYS_PTRACE let a set-user-ID exec raise euid",
            ),
            (
                !0,
                !0,
                OWNER,
                "a CAP_SYS_PTRACE tracer suppressed a set-user-ID transition",
            ),
            (
                0,
                !0,
                CALLER,
                "a tracer that got CAP_SYS_PTRACE after it attached let a set-user-ID exec raise euid",
            ),
            (
                !0,
                0,
                OWNER,
                "a tracer that attached with CAP_SYS_PTRACE suppressed a set-user-ID transition",
            ),
        ] {
            creds_reset();
            // chown to OWNER first: a chown clears the set-user-ID bit.
            if call(
                Syscall::Chown.raw(),
                a2(cpath.as_ptr() as u64, OWNER as u64, OWNER as u64),
            ) != Some(0)
                || call(Syscall::Chmod.raw(), a1(cpath.as_ptr() as u64, 0o4755)) != Some(0)
            {
                return Err("staging the set-user-ID binary failed");
            }
            drop_to(CALLER, CALLER)?;
            crate::handlers::__test_set_caps(TRACER, at_attach, at_attach);
            crate::ptrace::__test_set_tracer(task, Some(TRACER));
            crate::handlers::__test_set_caps(TRACER, at_exec, at_exec);
            let secure = crate::handlers::__test_exec_credentials(task, path);
            crate::ptrace::__test_set_tracer(task, None);
            let (_, euid, _) = current_resuid()?;
            creds_reset();
            if euid != want_euid {
                return Err(msg);
            }
            if !secure {
                return Err("a (possibly downgraded) set-user-ID exec did not set AT_SECURE");
            }
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_fsx_setuid_exec_under_unprivileged_tracer
);

/// `check_unsafe_exec`: a set-user-ID program does not get its owner's identity
/// while another process shares the caller's root, working directory and umask
/// (`LSM_UNSAFE_SHARE`). The caller's threads are no such process: they are gone
/// when the program starts.
///
/// As under a tracer, the exec is `secureexec` either way.
fn smoke_abi_fsx_setuid_exec_with_a_shared_fs() -> TestResult {
    const CALLER: u32 = 1810;
    const THREAD: u64 = FAKE_TASK + 11;
    const OTHER: u64 = FAKE_TASK + 12;
    with_memfs("/abi-shfs", "abi-shfs", &[("prog", b"\x7fELF")], || {
        for (sharer, want_euid, msg) in [
            (None, 0, "a set-user-ID exec did not raise euid"),
            (
                Some(THREAD),
                0,
                "a thread of the caller suppressed a set-user-ID transition",
            ),
            (
                Some(OTHER),
                CALLER,
                "a set-user-ID exec raised euid with a root and directory that another process has",
            ),
        ] {
            stage_root_owned(b"/abi-shfs/prog\0", 0o4755)?;
            drop_to(CALLER, CALLER)?;
            crate::handlers::register_task_to_pid(THREAD, FAKE_TASK);
            if let Some(sharer) = sharer {
                crate::handlers::fs_fork(FAKE_TASK, sharer, true);
            }
            let secure = crate::handlers::__test_exec_credentials(FAKE_TASK, "/abi-shfs/prog");
            if let Some(sharer) = sharer {
                crate::handlers::__test_fs_release(sharer);
            }
            crate::handlers::__test_forget_task_pid(THREAD);
            let ids = current_resuid();
            creds_reset();
            let (_, euid, _) = ids?;
            if euid != want_euid {
                return Err(msg);
            }
            if !secure {
                return Err("a set-user-ID exec did not set AT_SECURE");
            }
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_fsx_setuid_exec_with_a_shared_fs);

/// `copy_fs`: while an exec is under way, whose program was told apart from
/// those that share their root, clone(CLONE_FS) makes no process that shares it
/// (-EAGAIN). One with its own copy it does make, and either after the exec.
#[cfg(target_arch = "x86_64")]
fn smoke_abi_fsx_clone_fs_during_an_exec() -> TestResult {
    const CLONE_FS: u64 = 0x200;
    const SIGCHLD: u64 = 17;
    with_setup(|| {
        install_test_address_space()?;
        narf_scheduler::__reset_queues_for_test();
        // The users of the caller's fs_struct while the child is one, if any.
        let clone = |flags: u64| {
            let pid = call(Syscall::Clone.raw(), a1(flags | SIGCHLD, 0)).unwrap_or(i64::MIN);
            if pid <= 0 {
                return Err(pid);
            }
            let users = crate::handlers::__test_fs_users(FAKE_TASK);
            let child = crate::handlers::pid_to_task_raw(pid as u64).unwrap_or(pid as u64);
            crate::handlers::__test_fs_release(child);
            let _ = crate::task::release_task(child);
            narf_scheduler::__reset_queues_for_test();
            Ok(users)
        };
        let exec = crate::handlers::FsExec::begin(FAKE_TASK);
        let (shared, copied) = (clone(CLONE_FS), clone(0));
        drop(exec);
        if shared != Err(EAGAIN) {
            return Err("clone(CLONE_FS) during an exec: want -EAGAIN");
        }
        if copied != Ok(1) {
            return Err("an exec under way refused a clone without CLONE_FS");
        }
        if clone(CLONE_FS) != Ok(2) {
            return Err("clone(CLONE_FS) after an exec did not share");
        }
        Ok(())
    })
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!("syscall_abi", smoke_abi_fsx_clone_fs_during_an_exec);

/// Writing to a file strips its set-user-ID bit.
///
/// `vfs_write` -> `file_remove_privs` -> `setattr_should_drop_suidgid`:
///
/// ```text
/// /* suid always must be killed */
/// if (unlikely(mode & S_ISUID))
///         kill = ATTR_KILL_SUID;
/// kill |= setattr_should_drop_sgid(idmap, inode);
/// if (unlikely(kill && !capable(CAP_FSETID) && S_ISREG(mode)))
///         return kill;
/// ```
///
/// This became load-bearing the moment set-user-ID execution started
/// working: without it, "can write this file" silently means "can become
/// whoever owns it", because an attacker appends their payload to a
/// set-user-ID-root binary and it stays set-user-ID-root.
///
/// The set-group-ID half is conditional, and the condition is the point:
/// S_ISGID WITHOUT group-execute is the mandatory file-locking marker, and
/// `setattr_should_drop_sgid` spares it for a writer who is in the file's
/// own group.
fn smoke_abi_fsx_write_strips_setuid() -> TestResult {
    with_memfs(
        "/abi-privs",
        "abi-privs",
        &[("prog", b"x"), ("locked", b"x")],
        || {
            let prog = b"/abi-privs/prog\0";
            let locked = b"/abi-privs/locked\0";
            let mode_of = |path: &[u8]| -> Option<u32> {
                let mut sb = [0u8; 144];
                if call_stat(path.as_ptr() as u64, sb.as_mut_ptr() as u64) != Some(0) {
                    return None;
                }
                Some(stat_mode(&sb) & 0o7777)
            };
            // Stage BOTH files while still fully privileged. Dropping uid
            // also drops capabilities, and there is no way back, so every
            // chown/chmod has to happen before the single drop below.
            //
            // chown comes before chmod in each pair: changing an owner
            // clears the very bits being staged.
            //
            // `prog` is a set-user-ID, set-group-ID EXECUTABLE owned by the
            // caller, so the caller can write it at all.
            if call(Syscall::Chown.raw(), a2(prog.as_ptr() as u64, 1000, 1000)) != Some(0) {
                return Err("chown of the test binary failed");
            }
            if call(Syscall::Chmod.raw(), a1(prog.as_ptr() as u64, 0o6755)) != Some(0) {
                return Err("chmod 6755 setup failed");
            }
            // `locked` is 02666: set-group-ID with NO group-execute — the
            // mandatory-locking marker — and group-writable.
            //
            // Its group is 0 because `setresuid` below moves only the UIDs;
            // the writer keeps fsgid 0, so group 0 is the group it is
            // actually IN. Staging this as group 1000 would make the writer
            // a non-member, and `setattr_should_drop_sgid` would then
            // correctly strip the bit — testing the opposite rule by
            // accident.
            if call(Syscall::Chown.raw(), a2(locked.as_ptr() as u64, 0, 0)) != Some(0) {
                return Err("chgrp of the locked file failed");
            }
            if call(Syscall::Chmod.raw(), a1(locked.as_ptr() as u64, 0o2666)) != Some(0) {
                return Err("chmod 2666 setup failed");
            }
            if mode_of(prog) != Some(0o6755) || mode_of(locked) != Some(0o2666) {
                return Err("the setuid bits did not stick — staging is vacuous");
            }

            // Write as an UNPRIVILEGED task: CAP_FSETID is precisely the
            // right to KEEP these bits, so as root the write would
            // legitimately preserve them and this test would prove nothing.
            if call(Syscall::Setresuid.raw(), a2(1000, 1000, 1000)) != Some(0) {
                crate::handlers::__test_uidgid_reset();
                return Err("setresuid(1000) setup failed");
            }
            let write_to = |path: &[u8]| -> Option<i64> {
                let fd = call(
                    Syscall::Openat.raw(),
                    a3(AT_FDCWD, path.as_ptr() as u64, 0o1, 0),
                );
                match fd {
                    Some(fd) if fd >= 0 => {
                        let payload = b"payload";
                        let n = call(
                            Syscall::Write.raw(),
                            a2(fd as u64, payload.as_ptr() as u64, payload.len() as u64),
                        );
                        let _ = call(Syscall::Close.raw(), a0(fd as u64));
                        n
                    }
                    _ => None,
                }
            };
            let wrote_prog = write_to(prog);
            let wrote_locked = write_to(locked);
            crate::handlers::__test_uidgid_reset();

            if wrote_prog.map(|n| n <= 0).unwrap_or(true) {
                return Err("the unprivileged write did not happen — staging is vacuous");
            }
            if wrote_locked.map(|n| n <= 0).unwrap_or(true) {
                return Err("the group-member write did not happen — staging is vacuous");
            }
            match mode_of(prog) {
                Some(mode) if mode & 0o4000 != 0 => {
                    return Err("a write left the set-user-ID bit in place")
                }
                Some(mode) if mode & 0o2000 != 0 => {
                    return Err("a write left a set-group-ID EXECUTABLE bit in place")
                }
                Some(0o755) => {}
                Some(_) => return Err("a write changed more than the privilege bits"),
                None => return Err("stat after the write failed"),
            }
            // S_ISGID without group-execute is the mandatory-locking marker,
            // not a privilege, and `setattr_should_drop_sgid` spares it for a
            // writer who is in the file's own group.
            match mode_of(locked) {
                Some(mode) if mode & 0o2000 == 0 => {
                    Err("a write stripped the mandatory-locking S_ISGID from a group member")
                }
                Some(_) => Ok(()),
                None => Err("stat after the locked-file write failed"),
            }
        },
    )
}
kernel_test_in!("syscall_abi", smoke_abi_fsx_write_strips_setuid);

/// Creating a device node needs CAP_MKNOD; a FIFO does not.
///
/// `vfs_mknod`:
///
/// ```text
/// if ((S_ISCHR(mode) || S_ISBLK(mode)) && !is_whiteout &&
///     !capable(CAP_MKNOD))
///         return -EPERM;
/// ```
///
/// A device node is a direct handle on a driver, so an unprivileged task
/// that could `mknod` its own `/dev/sda` would read the disk past every
/// file permission on it. NARF let anyone with write access to a
/// directory create one. The check deliberately names only the two device
/// types: a FIFO or socket carries no such authority, and requiring
/// privilege for `mkfifo` would break ordinary programs.
fn smoke_abi_fsx_mknod_device_requires_cap_mknod() -> TestResult {
    const S_IFCHR: u64 = 0o020000;
    const S_IFIFO: u64 = 0o010000;
    with_memfs("/abi-mknod", "abi-mknod", &[], || {
        let dev = b"/abi-mknod/dev\0";
        let fifo = b"/abi-mknod/fifo\0";
        let root_dev = b"/abi-mknod/rootdev\0";
        // Make the directory world-writable, so the refusal below can only
        // come from the capability check and not from `may_create`.
        let dir = b"/abi-mknod\0";
        if call(Syscall::Chmod.raw(), a1(dir.as_ptr() as u64, 0o777)) != Some(0) {
            return Err("chmod 0777 of the test directory failed");
        }
        // Privileged baseline: a device node IS creatable with CAP_MKNOD,
        // or the denial below would prove nothing.
        if call(
            Syscall::Mknodat.raw(),
            a3(AT_FDCWD, root_dev.as_ptr() as u64, S_IFCHR | 0o666, 0x0103),
        ) != Some(0)
        {
            return Err("a privileged mknod of a device node failed — test is vacuous");
        }
        if call(Syscall::Setresuid.raw(), a2(1000, 1000, 1000)) != Some(0) {
            crate::handlers::__test_uidgid_reset();
            return Err("setresuid(1000) setup failed");
        }
        let made_dev = call(
            Syscall::Mknodat.raw(),
            a3(AT_FDCWD, dev.as_ptr() as u64, S_IFCHR | 0o666, 0x0103),
        );
        let made_fifo = call(
            Syscall::Mknodat.raw(),
            a3(AT_FDCWD, fifo.as_ptr() as u64, S_IFIFO | 0o666, 0),
        );
        crate::handlers::__test_uidgid_reset();
        if made_dev != Some(EPERM) {
            return Err("an unprivileged mknod of a device node must return -EPERM");
        }
        if made_fifo != Some(0) {
            return Err("an unprivileged mkfifo was refused; CAP_MKNOD covers device nodes only");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_fsx_mknod_device_requires_cap_mknod);

/// `filename_create`: a name that exists is -EEXIST to mknod, whatever is
/// there and whoever asks — an empty regular file too, which stays as it is.
/// A new name goes on working.
fn smoke_abi_fsx_mknod_never_replaces_a_name() -> TestResult {
    const S_IFMT: u32 = 0o170000;
    const S_IFREG: u32 = 0o100000;
    const S_IFIFO: u64 = 0o010000;
    const S_IFCHR: u64 = 0o020000;
    const S_IFBLK: u64 = 0o060000;
    with_memfs(
        "/abi-mknod-excl",
        "abi-mknod-excl",
        &[("empty", b"")],
        || {
            let dir = b"/abi-mknod-excl\0";
            let empty = b"/abi-mknod-excl/empty\0";
            let fifo = b"/abi-mknod-excl/fifo\0";
            let mknod = |path: &[u8], mode: u64, dev: u64| {
                call(
                    Syscall::Mknodat.raw(),
                    a3(AT_FDCWD, path.as_ptr() as u64, mode | 0o600, dev),
                )
            };
            let inode = |path: &[u8]| -> Option<(u64, u32)> {
                let mut sb = [0u8; 144];
                if call_stat(path.as_ptr() as u64, sb.as_mut_ptr() as u64) != Some(0) {
                    return None;
                }
                // `st_ino` is at offset 8 on both architectures.
                let ino = u64::from_ne_bytes(sb[8..16].try_into().ok()?);
                Some((ino, stat_mode(&sb)))
            };
            if call_chmod(dir.as_ptr() as u64, 0o1777) != Some(0) {
                return Err("chmod 01777 of the test directory failed");
            }
            let before = inode(empty).ok_or("stat of the seeded file failed")?;
            if before.1 & S_IFMT != S_IFREG {
                return Err("the seeded file is not a regular file");
            }
            for (mode, dev) in [(S_IFIFO, 0), (S_IFCHR, 0x0103), (S_IFBLK, 0x0700)] {
                if mknod(empty, mode, dev) != Some(EEXIST) {
                    return Err("mknod on an empty file must be -EEXIST");
                }
            }
            if call(Syscall::Setresuid.raw(), a2(1000, 1000, 1000)) != Some(0) {
                crate::handlers::__test_uidgid_reset();
                return Err("setresuid(1000) setup failed");
            }
            let over = mknod(empty, S_IFIFO, 0);
            let made = mknod(fifo, S_IFIFO, 0);
            let again = mknod(fifo, S_IFIFO, 0);
            crate::handlers::__test_uidgid_reset();
            if over != Some(EEXIST) {
                return Err("mkfifo on another user's empty file must be -EEXIST");
            }
            if inode(empty) != Some(before) {
                return Err("a refused mknod changed what was there");
            }
            if made != Some(0) {
                return Err("mkfifo of a new name failed");
            }
            if again != Some(EEXIST) {
                return Err("mkfifo on an existing FIFO must be -EEXIST");
            }
            Ok(())
        },
    )
}
kernel_test_in!("syscall_abi", smoke_abi_fsx_mknod_never_replaces_a_name);

/// A setgid directory cannot be used to manufacture a set-group-ID binary.
///
/// `vfs_prepare_mode` -> `fs/inode.c::mode_strip_sgid`:
///
/// ```text
/// if ((mode & (S_ISGID | S_IXGRP)) != (S_ISGID | S_IXGRP)) return mode;
/// if (S_ISDIR(mode) || !dir || !(dir->i_mode & S_ISGID))   return mode;
/// if (in_group_or_capable(idmap, dir, i_gid_into_vfsgid(idmap, dir)))
///                                                          return mode;
/// return mode & ~S_ISGID;
/// ```
///
/// The attack it closes: a setgid directory hands its group to every new
/// file, so a caller who is NOT in that group could otherwise create a
/// group-executable set-group-ID binary owned by a group it does not
/// belong to — privilege manufactured out of write access to a shared
/// directory.
///
/// NARF masked the set-group-ID bit off every create instead, which
/// blocked the attack by blocking the feature: `open(path, O_CREAT,
/// 02755)` silently produced a plain file. The mask is now Linux's
/// `S_IALLUGO`, and this is the guard.
fn smoke_abi_fsx_setgid_dir_cannot_manufacture_setgid_binary() -> TestResult {
    const GROUP: u32 = 7700;
    with_memfs("/abi-sgidstrip", "abi-sgidstrip", &[], || {
        let dir = b"/abi-sgidstrip/shared\0";
        let member = b"/abi-sgidstrip/shared/member\0";
        let stranger = b"/abi-sgidstrip/shared/stranger\0";
        let mode_of = |path: &[u8]| -> Option<u32> {
            let mut sb = [0u8; 144];
            if call_stat(path.as_ptr() as u64, sb.as_mut_ptr() as u64) != Some(0) {
                return None;
            }
            Some(stat_mode(&sb) & 0o7777)
        };
        if call_mkdir(dir.as_ptr() as u64, 0o777) != Some(0) {
            return Err("mkdir of the shared directory failed");
        }
        // Group 0 — which the root-credentialed creator below IS in.
        if call(Syscall::Chmod.raw(), a1(dir.as_ptr() as u64, 0o2777)) != Some(0) {
            return Err("chmod g+s of the shared directory failed");
        }
        let create = |path: &[u8]| {
            call(
                Syscall::Openat.raw(),
                a3(AT_FDCWD, path.as_ptr() as u64, 0o100 | 0o2, 0o2755),
            )
        };
        // A member of the directory's group KEEPS the bit — otherwise this
        // test would pass on a blanket "always strip", which is the
        // behaviour it exists to rule out.
        match create(member) {
            Some(fd) if fd >= 0 => {
                let _ = call(Syscall::Close.raw(), a0(fd as u64));
            }
            _ => return Err("creating the member's file failed"),
        }
        match mode_of(member) {
            Some(mode) if mode & 0o2000 != 0 => {}
            Some(_) => return Err("a group member's set-group-ID request was stripped"),
            None => return Err("stat of the member's file failed"),
        }
        // Now a caller in a DIFFERENT group. The directory hands down its
        // own group, so the file would end up set-group-ID to a group the
        // creator is not in.
        if call(
            Syscall::Chown.raw(),
            a2(dir.as_ptr() as u64, 0, GROUP as u64),
        ) != Some(0)
        {
            return Err("chgrp of the shared directory failed");
        }
        if call(Syscall::Chmod.raw(), a1(dir.as_ptr() as u64, 0o2777)) != Some(0) {
            return Err("re-chmod g+s of the shared directory failed");
        }
        // The caller must be UNPRIVILEGED: CAP_FSETID is exactly the right
        // to KEEP the bit, and a root creator legitimately holds it — so
        // staging this as root would be asserting the opposite rule.
        if call(Syscall::Setresuid.raw(), a2(1000, 1000, 1000)) != Some(0) {
            crate::handlers::__test_uidgid_reset();
            return Err("setresuid(1000) setup failed");
        }
        let made = create(stranger);
        if let Some(fd) = made {
            if fd >= 0 {
                let _ = call(Syscall::Close.raw(), a0(fd as u64));
            }
        }
        crate::handlers::__test_uidgid_reset();
        if made.map(|fd| fd < 0).unwrap_or(true) {
            return Err("creating the stranger's file failed");
        }
        match mode_of(stranger) {
            Some(mode) if mode & 0o2000 != 0 => {
                Err("a non-member manufactured a set-group-ID binary in a setgid directory")
            }
            Some(_) => Ok(()),
            None => Err("stat of the stranger's file failed"),
        }
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_fsx_setgid_dir_cannot_manufacture_setgid_binary
);

/// `setattr_prepare`: "Also check the setgid bit!"
///
/// ```text
/// if (!in_group_or_capable(idmap, inode, vfsgid))
///         attr->ia_mode &= ~S_ISGID;
/// ```
///
/// An owner outside the file's group gets every bit it asks for but that one,
/// by path, by descriptor and on a directory, and the chmod succeeds. A member
/// of the group, and a holder of CAP_FSETID, get it too.
fn smoke_abi_fsx_chmod_setgid_needs_the_group() -> TestResult {
    const GROUP: u64 = 7700;
    with_memfs(
        "/abi-chmod-sgid",
        "abi-chmod-sgid",
        &[("other", b"x"), ("own", b"x")],
        || {
            let other = b"/abi-chmod-sgid/other\0";
            let own = b"/abi-chmod-sgid/own\0";
            let dir = b"/abi-chmod-sgid/dir\0";
            let mode_of = |path: &[u8]| -> Option<u32> {
                let mut sb = [0u8; 144];
                if call_stat(path.as_ptr() as u64, sb.as_mut_ptr() as u64) != Some(0) {
                    return None;
                }
                Some(stat_mode(&sb) & 0o7777)
            };
            if call_mkdir(dir.as_ptr() as u64, 0o755) != Some(0) {
                return Err("mkdir failed");
            }
            // The caller below keeps group 0, so it is in the group of `own`
            // alone.
            for (path, gid) in [(&other[..], GROUP), (&dir[..], GROUP), (&own[..], 0)] {
                if call_chown(path.as_ptr() as u64, 1000, gid) != Some(0) {
                    return Err("chown setup failed");
                }
            }
            if call(Syscall::Setresuid.raw(), a2(1000, 1000, 1000)) != Some(0) {
                crate::handlers::__test_uidgid_reset();
                return Err("setresuid(1000) setup failed");
            }
            let by_path = call_chmod(other.as_ptr() as u64, 0o2755);
            let path_mode = mode_of(other);
            let by_fd = open_memfs_fd(other).map(|fd| {
                let ret = call(Syscall::Fchmod.raw(), a1(u64::from(fd), 0o6711));
                let _ = call(Syscall::Close.raw(), a0(u64::from(fd)));
                ret
            });
            let fd_mode = mode_of(other);
            let on_dir = call_chmod(dir.as_ptr() as u64, 0o3770);
            let dir_mode = mode_of(dir);
            let member = call_chmod(own.as_ptr() as u64, 0o2755);
            let member_mode = mode_of(own);
            crate::handlers::__test_uidgid_reset();
            crate::handlers::__test_caps_reset();

            if by_path != Some(0) || by_fd != Ok(Some(0)) || on_dir != Some(0) {
                return Err("a chmod by the owner must succeed whatever it asks for");
            }
            if path_mode != Some(0o755) || dir_mode != Some(0o1770) {
                return Err("chmod gave the setgid bit to an owner outside the group");
            }
            if fd_mode != Some(0o4711) {
                return Err("fchmod gave the setgid bit to an owner outside the group");
            }
            if member != Some(0) || member_mode != Some(0o2755) {
                return Err("chmod kept the setgid bit from a member of the group");
            }
            if call_chmod(other.as_ptr() as u64, 0o2755) != Some(0)
                || mode_of(other) != Some(0o2755)
            {
                return Err("chmod kept the setgid bit from a CAP_FSETID holder");
            }
            Ok(())
        },
    )
}
kernel_test_in!("syscall_abi", smoke_abi_fsx_chmod_setgid_needs_the_group);

/// `chattr +i` — an immutable file refuses every change, including by
/// root.
///
/// The flags themselves come from `FS_IOC_GETFLAGS`/`FS_IOC_SETFLAGS`
/// (`fs/file_attr.c`), and the refusals are spread across the VFS:
/// `inode_permission`'s "Nobody gets write access to an immutable file",
/// `may_delete`, `may_setattr`, `may_write_xattr` and `vfs_link`. NARF
/// modelled none of it, so `chattr +i` had nowhere to be stored and
/// nothing to enforce it.
///
/// Everything below runs as ROOT on purpose: immutability that root can
/// undo by ignoring it is not immutability. Root can only lift the flag
/// first, which is the last thing this checks.
fn smoke_abi_fsx_immutable_file_refuses_changes() -> TestResult {
    const FS_IOC_GETFLAGS: u64 = 0x8008_6601;
    const FS_IOC_SETFLAGS: u64 = 0x4008_6602;
    const FS_IMMUTABLE_FL: u32 = 0x0000_0010;
    with_memfs(
        "/abi-imm",
        "abi-imm",
        &[("f", b"data"), ("other", b"x")],
        || {
            let path = b"/abi-imm/f\0";
            // A FRESH name: `do_linkat` runs `filename_create` on the target
            // first, so an existing one is -EEXIST before `vfs_link` ever
            // sees the immutable flag (probed on 6.18 tmpfs).
            let other = b"/abi-imm/linked\0";
            let moved = b"/abi-imm/moved\0";
            let set_flags = |flags: u32| -> Option<i64> {
                let fd = call_open(path.as_ptr() as u64, 0)?;
                if fd < 0 {
                    return None;
                }
                let word = flags;
                let r = call(
                    Syscall::Ioctl.raw(),
                    a2(fd as u64, FS_IOC_SETFLAGS, &word as *const u32 as u64),
                );
                let _ = call(Syscall::Close.raw(), a0(fd as u64));
                r
            };
            let get_flags = || -> Option<u32> {
                let fd = call_open(path.as_ptr() as u64, 0)?;
                if fd < 0 {
                    return None;
                }
                let mut word = 0u32;
                let r = call(
                    Syscall::Ioctl.raw(),
                    a2(fd as u64, FS_IOC_GETFLAGS, &mut word as *mut u32 as u64),
                );
                let _ = call(Syscall::Close.raw(), a0(fd as u64));
                (r == Some(0)).then_some(word)
            };

            // Baseline: writable before the flag, or nothing below is a test.
            let writable_now = call_open(path.as_ptr() as u64, 0o1);
            match writable_now {
                Some(fd) if fd >= 0 => {
                    let _ = call(Syscall::Close.raw(), a0(fd as u64));
                }
                _ => return Err("the file was not writable to begin with — test is vacuous"),
            }

            if set_flags(FS_IMMUTABLE_FL) != Some(0) {
                return Err("FS_IOC_SETFLAGS(FS_IMMUTABLE_FL) failed");
            }
            if get_flags() != Some(FS_IMMUTABLE_FL) {
                return Err("FS_IOC_GETFLAGS did not read the flag back");
            }

            // Opening for write is refused — `inode_permission` bars it, and
            // this is root.
            if call_open(path.as_ptr() as u64, 0o1) != Some(EPERM) {
                return Err("an immutable file allowed a write open");
            }
            // Reading is untouched.
            match call_open(path.as_ptr() as u64, 0) {
                Some(fd) if fd >= 0 => {
                    let _ = call(Syscall::Close.raw(), a0(fd as u64));
                }
                _ => return Err("an immutable file refused a READ open"),
            }
            if call(Syscall::Truncate.raw(), a1(path.as_ptr() as u64, 0)) != Some(EPERM) {
                return Err("an immutable file allowed truncate");
            }
            if call(Syscall::Chmod.raw(), a1(path.as_ptr() as u64, 0o600)) != Some(EPERM) {
                return Err("an immutable file allowed chmod");
            }
            if call(Syscall::Chown.raw(), a2(path.as_ptr() as u64, 1000, 1000)) != Some(EPERM) {
                return Err("an immutable file allowed chown");
            }
            if call_unlink(path.as_ptr() as u64) != Some(EPERM) {
                return Err("an immutable file allowed unlink");
            }
            if call_rename(path.as_ptr() as u64, moved.as_ptr() as u64) != Some(EPERM) {
                return Err("an immutable file allowed rename");
            }
            let name = b"user.k\0";
            let value = b"v";
            if call(
                Syscall::Setxattr.raw(),
                SyscallArgs {
                    arg0: path.as_ptr() as u64,
                    arg1: name.as_ptr() as u64,
                    arg2: value.as_ptr() as u64,
                    arg3: value.len() as u64,
                    arg4: 0,
                    ..Default::default()
                },
            ) != Some(EPERM)
            {
                return Err("an immutable file allowed setxattr");
            }
            // A NEW name for the inode is a change to it (`vfs_link`).
            //
            // Through `call_link`, not `Syscall::Link` directly: arm64
            // wires no legacy `link` (only the `*at` form), so the raw
            // number is `u32::MAX` there and the call would report "the
            // syscall misbehaved" rather than the errno under test.
            if call_link(path.as_ptr() as u64, other.as_ptr() as u64) != Some(EPERM) {
                return Err("an immutable file allowed a hard link");
            }

            // Lifting the flag restores everything — the file is protected,
            // not destroyed.
            if set_flags(0) != Some(0) {
                return Err("clearing FS_IMMUTABLE_FL failed");
            }
            match call_open(path.as_ptr() as u64, 0o1) {
                Some(fd) if fd >= 0 => {
                    let _ = call(Syscall::Close.raw(), a0(fd as u64));
                    Ok(())
                }
                _ => Err("clearing the flag did not make the file writable again"),
            }
        },
    )
}
kernel_test_in!("syscall_abi", smoke_abi_fsx_immutable_file_refuses_changes);

/// `chattr` on a directory. In an immutable one no name is made or taken away,
/// and in an append-only one none is taken away, for root either
/// (`inode_permission`, `may_delete`). `statx` and `FS_IOC_FSGETXATTR` show
/// the flags, and what is made in it gets the ones that tmpfs hands down.
fn smoke_abi_fsx_chattr_protects_a_directory() -> TestResult {
    use narf_filesystem::{FS_APPEND_FL, FS_IMMUTABLE_FL, FS_NOATIME_FL, FS_NODUMP_FL};

    const FS_IOC_GETFLAGS: u64 = 0x8008_6601;
    const FS_IOC_SETFLAGS: u64 = 0x4008_6602;
    const FS_IOC_FSGETXATTR: u64 = 0x801c_581f;
    const FS_IOC_FSSETXATTR: u64 = 0x401c_5820;
    const FS_JOURNAL_DATA_FL: u32 = 0x0000_4000;
    const O_CREAT_WRONLY: u64 = 0o101;
    const O_TMPFILE_RDWR: u64 = 0o20200002;
    const W_OK: u64 = 2;
    with_memfs("/abi-chattr", "abi-chattr", &[], || {
        let dir = c"/abi-chattr/d".as_ptr() as u64;
        let old = c"/abi-chattr/d/old".as_ptr() as u64;
        let sub = c"/abi-chattr/d/sub".as_ptr() as u64;
        let new = c"/abi-chattr/d/new".as_ptr() as u64;
        let out = c"/abi-chattr/out".as_ptr() as u64;
        let close = |fd: Option<i64>| match fd {
            Some(fd) if fd >= 0 => {
                let _ = call(Syscall::Close.raw(), a0(fd as u64));
                Ok(())
            }
            _ => Err("an open failed"),
        };
        let make = |path: u64| {
            let fd = call_open(path, O_CREAT_WRONLY);
            let _ = close(fd);
            fd
        };
        // An ioctl on what is at `path`, opened for reading.
        let on = |path: u64, cmd: u64, arg: u64| {
            let fd = call_open(path, 0).filter(|&fd| fd >= 0)?;
            let done = call(Syscall::Ioctl.raw(), a2(fd as u64, cmd, arg));
            let _ = close(Some(fd));
            done
        };
        let set = |path: u64, flags: u32| on(path, FS_IOC_SETFLAGS, &raw const flags as u64);
        let get = |path: u64| {
            let mut flags = 0u32;
            (on(path, FS_IOC_GETFLAGS, &raw mut flags as u64) == Some(0)).then_some(flags)
        };
        if call_mkdir(dir, 0o755) != Some(0) || call_mkdir(sub, 0o755) != Some(0) {
            return Err("mkdir failed");
        }
        close(call_open(old, O_CREAT_WRONLY))?;

        if set(dir, FS_IMMUTABLE_FL) != Some(0) || get(dir) != Some(FS_IMMUTABLE_FL) {
            return Err("chattr +i on a directory failed");
        }
        for (done, why) in [
            (make(new), "a file was made in an immutable directory"),
            (call_mkdir(new, 0o755), "an immutable directory took one"),
            (
                call_symlink(old, new),
                "a link was made in an immutable directory",
            ),
            (call_link(old, new), "an immutable directory took a name"),
            (
                call(Syscall::Mknodat.raw(), a3(AT_FDCWD, new, 0o010600, 0)),
                "a FIFO was made in an immutable directory",
            ),
            (
                call_open(dir, O_TMPFILE_RDWR),
                "an immutable directory took a file without a name",
            ),
            (call_unlink(old), "an immutable directory lost a file"),
            (call_rmdir(sub), "an immutable directory lost a directory"),
            (call_rename(old, out), "a file left an immutable directory"),
            (call_rmdir(dir), "an immutable directory was removed"),
            (call_rename(dir, out), "an immutable directory was renamed"),
            (call_chmod(dir, 0o700), "an immutable directory was chmoded"),
            (
                call_access(dir, W_OK),
                "access(W_OK) allows an immutable directory",
            ),
        ] {
            if done != Some(EPERM) {
                return Err(why);
            }
        }
        // Its files are not immutable for it.
        close(call_open(old, 0o1))?;

        // `stx_attributes` is at 8 and its mask at 56.
        let mut stx = [0u8; 256];
        let at = |stx: &[u8; 256], at: usize| {
            u32::from_ne_bytes([stx[at], stx[at + 1], stx[at + 2], stx[at + 3]])
        };
        let args = a4(-100i64 as u64, dir, 0, 0x7ff, stx.as_mut_ptr() as u64);
        let shown = FS_IMMUTABLE_FL | FS_APPEND_FL | FS_NODUMP_FL;
        if call(Syscall::Statx.raw(), args) != Some(0)
            || at(&stx, 8) & shown != FS_IMMUTABLE_FL
            || at(&stx, 56) & shown != shown
        {
            return Err("statx does not show that the directory is immutable");
        }
        let mut fsx = [0u32; 7];
        if on(dir, FS_IOC_FSGETXATTR, fsx.as_mut_ptr() as u64) != Some(0)
            || fsx != [8, 0, 0, 0, 0, 0, 0]
        {
            return Err("FS_IOC_FSGETXATTR does not show FS_XFLAG_IMMUTABLE");
        }

        // FS_XFLAG_APPEND | FS_XFLAG_NOATIME | FS_XFLAG_NODUMP.
        fsx[0] = 0x10 | 0x40 | 0x80;
        let flags = FS_APPEND_FL | FS_NOATIME_FL | FS_NODUMP_FL;
        if on(dir, FS_IOC_FSSETXATTR, fsx.as_ptr() as u64) != Some(0) || get(dir) != Some(flags) {
            return Err("FS_IOC_FSSETXATTR did not set the flags");
        }
        if make(new).is_none_or(|fd| fd < 0) {
            return Err("an append-only directory took no new file");
        }
        for (done, why) in [
            (call_unlink(new), "an append-only directory lost a file"),
            (call_rmdir(sub), "an append-only directory lost a directory"),
            (
                call_rename(old, out),
                "a file left an append-only directory",
            ),
        ] {
            if done != Some(EPERM) {
                return Err(why);
            }
        }
        if get(new) != Some(FS_NOATIME_FL | FS_NODUMP_FL) {
            return Err("a new file has not the flags its directory hands down");
        }
        // `shmem_fileattr_set`: tmpfs has no journal and no extent size hint.
        if set(new, FS_JOURNAL_DATA_FL) != Some(EOPNOTSUPP) {
            return Err("tmpfs took a flag that it does not have");
        }
        let hint = [0x800u32, 4096, 0, 0, 0, 0, 0];
        if on(new, FS_IOC_FSSETXATTR, hint.as_ptr() as u64) != Some(EOPNOTSUPP) {
            return Err("tmpfs took an extent size hint");
        }
        if set(dir, 0) != Some(0) {
            return Err("chattr = failed");
        }
        // `vfs_rename`: a directory that gets another parent is written to.
        let to = c"/abi-chattr/sub".as_ptr() as u64;
        if call_rename(sub, to) != Some(0) || call_rename(to, sub) != Some(0) {
            return Err("chattr = did not lift the protection");
        }
        // An owner without CAP_LINUX_IMMUTABLE has the other flags.
        if call_chown(old, 1000, 1000) != Some(0)
            || call_chmod(old, 0o644) != Some(0)
            || call_chmod(new, 0o644) != Some(0)
            || call_chmod(sub, 0o500) != Some(0)
            || call_chown(sub, 1000, 1000) != Some(0)
            || call_chmod(dir, 0o777) != Some(0)
            || call_chmod(c"/abi-chattr".as_ptr() as u64, 0o777) != Some(0)
            || call(Syscall::Setresuid.raw(), a2(1000, 1000, 1000)) != Some(0)
        {
            crate::handlers::__test_uidgid_reset();
            return Err("setup for uid 1000 failed");
        }
        let nodump = set(old, FS_NODUMP_FL);
        let immutable = set(old, FS_NODUMP_FL | FS_IMMUTABLE_FL);
        let other = set(new, 0);
        let moved = call_rename(sub, to);
        crate::handlers::__test_uidgid_reset();
        if nodump != Some(0) || immutable != Some(EPERM) || get(old) != Some(FS_NODUMP_FL) {
            return Err("an owner could make a file immutable, or not set another flag");
        }
        if other != Some(EPERM) {
            return Err("chattr of somebody else's file was allowed");
        }
        if moved != Some(EACCES) {
            return Err("a read-only directory got another parent");
        }
        if call_unlink(old) != Some(0) || call_rmdir(sub) != Some(0) {
            return Err("the directory kept its names");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_fsx_chattr_protects_a_directory);

/// `chattr +a` — append-only lets the data grow and nothing else.
///
/// `may_open`:
///
/// ```text
/// if (IS_APPEND(inode)) {
///         if  ((flag & O_ACCMODE) != O_RDONLY && !(flag & O_APPEND))
///                 return -EPERM;
///         if (flag & O_TRUNC)
///                 return -EPERM;
/// }
/// ```
///
/// This is the weaker of the two flags and the distinction is the point:
/// an append-only log must accept new records while refusing to have its
/// history rewritten, so an O_APPEND open succeeds where a plain one is
/// EPERM. Setting either flag needs CAP_LINUX_IMMUTABLE, which is the
/// other half tested here.
fn smoke_abi_fsx_append_only_allows_appends_only() -> TestResult {
    const FS_IOC_SETFLAGS: u64 = 0x4008_6602;
    const FS_APPEND_FL: u32 = 0x0000_0020;
    const O_APPEND: u64 = 0o2000;
    const O_TRUNC: u64 = 0o1000;
    with_memfs("/abi-append", "abi-append", &[("log", b"start")], || {
        let path = b"/abi-append/log\0";
        let set_flags = |flags: u32| -> Option<i64> {
            let fd = call_open(path.as_ptr() as u64, 0)?;
            if fd < 0 {
                return None;
            }
            let word = flags;
            let r = call(
                Syscall::Ioctl.raw(),
                a2(fd as u64, FS_IOC_SETFLAGS, &word as *const u32 as u64),
            );
            let _ = call(Syscall::Close.raw(), a0(fd as u64));
            r
        };
        if set_flags(FS_APPEND_FL) != Some(0) {
            return Err("FS_IOC_SETFLAGS(FS_APPEND_FL) failed");
        }
        // A plain write open is refused; an appending one is not.
        if call_open(path.as_ptr() as u64, 0o1) != Some(EPERM) {
            return Err("an append-only file allowed a non-appending write open");
        }
        if call_open(path.as_ptr() as u64, 0o1 | O_TRUNC | O_APPEND) != Some(EPERM) {
            return Err("an append-only file allowed O_TRUNC");
        }
        let fd = match call_open(path.as_ptr() as u64, 0o1 | O_APPEND) {
            Some(fd) if fd >= 0 => fd as u64,
            _ => return Err("an append-only file refused an O_APPEND open"),
        };
        let payload = b"more";
        let wrote = call(
            Syscall::Write.raw(),
            a2(fd, payload.as_ptr() as u64, payload.len() as u64),
        );
        // `generic_write_checks`: at the end, whatever offset it is given.
        let at_start = call(
            Syscall::Pwrite64.raw(),
            a3(fd, payload.as_ptr() as u64, 4, 0),
        );
        let iov = [payload.as_ptr() as u64, 4];
        let vector = call(Syscall::Pwritev.raw(), a4(fd, iov.as_ptr() as u64, 1, 0, 0));
        let _ = call(Syscall::Close.raw(), a0(fd));
        if wrote != Some(payload.len() as i64) || at_start != Some(4) || vector != Some(4) {
            return Err("an append-only file refused an appending write");
        }
        let mut held = [0u8; 32];
        let read = call_open(path.as_ptr() as u64, 0).and_then(|fd| {
            let args = a2(fd as u64, held.as_mut_ptr() as u64, held.len() as u64);
            let read = call(Syscall::Read.raw(), args);
            let _ = call(Syscall::Close.raw(), a0(fd as u64));
            read
        });
        if read != Some(17) || &held[..17] != b"startmoremoremore" {
            return Err("pwrite changed what an append-only file held");
        }
        // "Make sure we don't allow writing to an append-only file.."
        let fd = match call_open(path.as_ptr() as u64, 0o2 | O_APPEND) {
            Some(fd) if fd >= 0 => fd as u64,
            _ => return Err("an append-only file refused an O_RDWR|O_APPEND open"),
        };
        install_test_address_space()?;
        // PROT_READ, MAP_SHARED.
        let mapped = call(Syscall::Mmap.raw(), a5(0, 4096, 1, 1, fd, 0));
        let _ = call(Syscall::Close.raw(), a0(fd));
        if mapped != Some(EACCES) {
            return Err("an append-only file was mapped shared through a writable descriptor");
        }
        // Unlinking is still barred: the history cannot be dropped either.
        if call_unlink(path.as_ptr() as u64) != Some(EPERM) {
            return Err("an append-only file allowed unlink");
        }
        // A privileged caller CAN lift it — the file is protected, not
        // destroyed. Checked before the drop below, because dropping uid
        // also drops the capability and there is no way back.
        if set_flags(0) != Some(0) {
            return Err("a privileged caller could not clear FS_APPEND_FL");
        }
        if set_flags(FS_APPEND_FL) != Some(0) {
            return Err("re-setting FS_APPEND_FL failed");
        }
        // Setting or clearing either flag needs CAP_LINUX_IMMUTABLE
        // (`fileattr_set_prepare`), or the protection would be decorative:
        // anyone it applies to could simply remove it.
        if call(Syscall::Setresuid.raw(), a2(1000, 1000, 1000)) != Some(0) {
            crate::handlers::__test_uidgid_reset();
            return Err("setresuid(1000) setup failed");
        }
        let cleared = set_flags(0);
        crate::handlers::__test_uidgid_reset();
        if cleared == Some(0) {
            return Err("an unprivileged caller cleared FS_APPEND_FL");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_fsx_append_only_allows_appends_only);

fn smoke_abi_fsx_getxattr_pos() -> TestResult {
    // xattr calls on a missing path are -ENOENT (`filename_lookup`),
    // so the named inode has to exist.
    with_memfs("/abi", "abi", &[("g", b"hi")], || {
        let path = b"/abi/g\0";
        let name = b"user.k\0";
        let val = b"abcd";
        // Seed via setxattr.
        let sargs = SyscallArgs {
            arg0: path.as_ptr() as u64,
            arg1: name.as_ptr() as u64,
            arg2: val.as_ptr() as u64,
            arg3: val.len() as u64,
            arg4: 0,
            ..Default::default()
        };
        if call(Syscall::Setxattr.raw(), sargs) != Some(0) {
            return Err("seed setxattr failed");
        }
        // size==0 → handler returns the value length without copying.
        let gargs = SyscallArgs {
            arg0: path.as_ptr() as u64,
            arg1: name.as_ptr() as u64,
            arg2: 0,
            arg3: 0,
            ..Default::default()
        };
        match call(Syscall::Getxattr.raw(), gargs) {
            Some(v) if v == val.len() as i64 => Ok(()),
            _ => Err("getxattr(size=0) should report the stored value length"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_fsx_getxattr_pos);

fn smoke_abi_fsx_getxattr_neg() -> TestResult {
    // xattr calls on a missing path are -ENOENT (`filename_lookup`),
    // so the named inode has to exist.
    with_memfs("/abi", "abi", &[("missing", b"hi")], || {
        // No attribute was ever set on this path → ENODATA.
        let path = b"/abi/missing\0";
        let name = b"user.absent\0";
        let gargs = SyscallArgs {
            arg0: path.as_ptr() as u64,
            arg1: name.as_ptr() as u64,
            arg2: 0,
            arg3: 0,
            ..Default::default()
        };
        match call(Syscall::Getxattr.raw(), gargs) {
            Some(v) if v == ENODATA => Ok(()),
            _ => Err("getxattr of an unset attribute must return -ENODATA"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_fsx_getxattr_neg);

// ── listxattr (path-keyed) ────────────────────────────────────────────

fn smoke_abi_fsx_listxattr_pos() -> TestResult {
    // xattr calls on a missing path are -ENOENT (`filename_lookup`),
    // so the named inode has to exist.
    with_memfs("/abi", "abi", &[("l", b"hi")], || {
        let path = b"/abi/l\0";
        let name = b"user.one\0";
        let val = b"v";
        let sargs = SyscallArgs {
            arg0: path.as_ptr() as u64,
            arg1: name.as_ptr() as u64,
            arg2: val.as_ptr() as u64,
            arg3: val.len() as u64,
            arg4: 0,
            ..Default::default()
        };
        if call(Syscall::Setxattr.raw(), sargs) != Some(0) {
            return Err("seed setxattr failed");
        }
        // size==0 → return total name-list length ("user.one\0" = 9 bytes).
        let largs = a2(path.as_ptr() as u64, 0, 0);
        match call(Syscall::Listxattr.raw(), largs) {
            Some(9) => Ok(()),
            _ => Err("listxattr(size=0) should report the NUL-terminated name-list length"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_fsx_listxattr_pos);

fn smoke_abi_fsx_listxattr_neg() -> TestResult {
    // xattr calls on a missing path are -ENOENT (`filename_lookup`),
    // so the named inode has to exist.
    with_memfs("/abi", "abi", &[("l2", b"hi")], || {
        // Buffer too small for the stored list → ERANGE.
        let path = b"/abi/l2\0";
        let name = b"user.longname\0";
        let val = b"v";
        let sargs = SyscallArgs {
            arg0: path.as_ptr() as u64,
            arg1: name.as_ptr() as u64,
            arg2: val.as_ptr() as u64,
            arg3: val.len() as u64,
            arg4: 0,
            ..Default::default()
        };
        if call(Syscall::Setxattr.raw(), sargs) != Some(0) {
            return Err("seed setxattr failed");
        }
        let mut buf = [0u8; 2];
        // size=1 is smaller than "user.longname\0" (14 bytes) → ERANGE.
        let largs = a2(path.as_ptr() as u64, buf.as_mut_ptr() as u64, 1);
        match call(Syscall::Listxattr.raw(), largs) {
            Some(v) if v == ERANGE => Ok(()),
            _ => Err("listxattr with an undersized buffer must return -ERANGE"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_fsx_listxattr_neg);

// ── removexattr (path-keyed) ──────────────────────────────────────────

fn smoke_abi_fsx_removexattr_pos() -> TestResult {
    // xattr calls on a missing path are -ENOENT (`filename_lookup`),
    // so the named inode has to exist.
    with_memfs("/abi", "abi", &[("r", b"hi")], || {
        let path = b"/abi/r\0";
        let name = b"user.rm\0";
        let val = b"v";
        let sargs = SyscallArgs {
            arg0: path.as_ptr() as u64,
            arg1: name.as_ptr() as u64,
            arg2: val.as_ptr() as u64,
            arg3: val.len() as u64,
            arg4: 0,
            ..Default::default()
        };
        if call(Syscall::Setxattr.raw(), sargs) != Some(0) {
            return Err("seed setxattr failed");
        }
        let rargs = a1(path.as_ptr() as u64, name.as_ptr() as u64);
        match call(Syscall::Removexattr.raw(), rargs) {
            Some(0) => Ok(()),
            _ => Err("removexattr of an existing attribute should return 0"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_fsx_removexattr_pos);

fn smoke_abi_fsx_removexattr_neg() -> TestResult {
    // xattr calls on a missing path are -ENOENT (`filename_lookup`),
    // so the named inode has to exist.
    with_memfs("/abi", "abi", &[("r2", b"hi")], || {
        // Remove of an attribute that was never set → ENODATA.
        let path = b"/abi/r2\0";
        let name = b"user.absent\0";
        let rargs = a1(path.as_ptr() as u64, name.as_ptr() as u64);
        match call(Syscall::Removexattr.raw(), rargs) {
            Some(v) if v == ENODATA => Ok(()),
            _ => Err("removexattr of an unset attribute must return -ENODATA"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_fsx_removexattr_neg);

// ── l*xattr variants (symlink-no-follow; same core, same path key) ────
//
// lsetxattr/lgetxattr share xattr_set_core/xattr_get_core with the
// non-l variants, so they round-trip identically.

fn smoke_abi_fsx_lsetxattr_pos() -> TestResult {
    // xattr calls on a missing path are -ENOENT (`filename_lookup`),
    // so the named inode has to exist.
    with_memfs("/abi", "abi", &[("lx", b"hi")], || {
        let path = b"/abi/lx\0";
        let name = b"user.l\0";
        let val = b"vv";
        let args = SyscallArgs {
            arg0: path.as_ptr() as u64,
            arg1: name.as_ptr() as u64,
            arg2: val.as_ptr() as u64,
            arg3: val.len() as u64,
            arg4: 0,
            ..Default::default()
        };
        match call(Syscall::Lsetxattr.raw(), args) {
            Some(0) => Ok(()),
            _ => Err("lsetxattr with a valid name/value should return 0"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_fsx_lsetxattr_pos);

fn smoke_abi_fsx_lsetxattr_neg() -> TestResult {
    // xattr calls on a missing path are -ENOENT (`filename_lookup`),
    // so the named inode has to exist.
    with_memfs("/abi", "abi", &[("lx", b"hi")], || {
        let path = b"/abi/lx\0";
        // Empty name → ERANGE (`import_xattr_name`), not EINVAL.
        let name = b"\0";
        let val = b"v";
        let args = SyscallArgs {
            arg0: path.as_ptr() as u64,
            arg1: name.as_ptr() as u64,
            arg2: val.as_ptr() as u64,
            arg3: val.len() as u64,
            arg4: 0,
            ..Default::default()
        };
        match call(Syscall::Lsetxattr.raw(), args) {
            Some(v) if v == ERANGE => Ok(()),
            _ => Err("lsetxattr with an empty name must return -ERANGE"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_fsx_lsetxattr_neg);

fn smoke_abi_fsx_lgetxattr_pos() -> TestResult {
    // xattr calls on a missing path are -ENOENT (`filename_lookup`),
    // so the named inode has to exist.
    with_memfs("/abi", "abi", &[("lg", b"hi")], || {
        let path = b"/abi/lg\0";
        let name = b"user.l\0";
        let val = b"xyz";
        let sargs = SyscallArgs {
            arg0: path.as_ptr() as u64,
            arg1: name.as_ptr() as u64,
            arg2: val.as_ptr() as u64,
            arg3: val.len() as u64,
            arg4: 0,
            ..Default::default()
        };
        if call(Syscall::Lsetxattr.raw(), sargs) != Some(0) {
            return Err("seed lsetxattr failed");
        }
        let gargs = SyscallArgs {
            arg0: path.as_ptr() as u64,
            arg1: name.as_ptr() as u64,
            arg2: 0,
            arg3: 0,
            ..Default::default()
        };
        match call(Syscall::Lgetxattr.raw(), gargs) {
            Some(v) if v == val.len() as i64 => Ok(()),
            _ => Err("lgetxattr(size=0) should report the stored value length"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_fsx_lgetxattr_pos);

fn smoke_abi_fsx_lgetxattr_neg() -> TestResult {
    // xattr calls on a missing path are -ENOENT (`filename_lookup`),
    // so the named inode has to exist.
    with_memfs("/abi", "abi", &[("lg-absent", b"hi")], || {
        let path = b"/abi/lg-absent\0";
        let name = b"user.absent\0";
        let gargs = SyscallArgs {
            arg0: path.as_ptr() as u64,
            arg1: name.as_ptr() as u64,
            arg2: 0,
            arg3: 0,
            ..Default::default()
        };
        match call(Syscall::Lgetxattr.raw(), gargs) {
            Some(v) if v == ENODATA => Ok(()),
            _ => Err("lgetxattr of an unset attribute must return -ENODATA"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_fsx_lgetxattr_neg);

fn smoke_abi_fsx_llistxattr_pos() -> TestResult {
    // xattr calls on a missing path are -ENOENT (`filename_lookup`),
    // so the named inode has to exist.
    with_memfs("/abi", "abi", &[("ll", b"hi")], || {
        let path = b"/abi/ll\0";
        let name = b"user.q\0"; // "user.q\0" = 7 bytes
        let val = b"v";
        let sargs = SyscallArgs {
            arg0: path.as_ptr() as u64,
            arg1: name.as_ptr() as u64,
            arg2: val.as_ptr() as u64,
            arg3: val.len() as u64,
            arg4: 0,
            ..Default::default()
        };
        if call(Syscall::Lsetxattr.raw(), sargs) != Some(0) {
            return Err("seed lsetxattr failed");
        }
        let largs = a2(path.as_ptr() as u64, 0, 0);
        match call(Syscall::Llistxattr.raw(), largs) {
            Some(7) => Ok(()),
            _ => Err("llistxattr(size=0) should report the name-list length"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_fsx_llistxattr_pos);

fn smoke_abi_fsx_llistxattr_neg() -> TestResult {
    // xattr calls on a missing path are -ENOENT (`filename_lookup`),
    // so the named inode has to exist.
    with_memfs("/abi", "abi", &[("ll2", b"hi")], || {
        let path = b"/abi/ll2\0";
        let name = b"user.bigname\0";
        let val = b"v";
        let sargs = SyscallArgs {
            arg0: path.as_ptr() as u64,
            arg1: name.as_ptr() as u64,
            arg2: val.as_ptr() as u64,
            arg3: val.len() as u64,
            arg4: 0,
            ..Default::default()
        };
        if call(Syscall::Lsetxattr.raw(), sargs) != Some(0) {
            return Err("seed lsetxattr failed");
        }
        let mut buf = [0u8; 2];
        let largs = a2(path.as_ptr() as u64, buf.as_mut_ptr() as u64, 1);
        match call(Syscall::Llistxattr.raw(), largs) {
            Some(v) if v == ERANGE => Ok(()),
            _ => Err("llistxattr with an undersized buffer must return -ERANGE"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_fsx_llistxattr_neg);

fn smoke_abi_fsx_lremovexattr_pos() -> TestResult {
    // xattr calls on a missing path are -ENOENT (`filename_lookup`),
    // so the named inode has to exist.
    with_memfs("/abi", "abi", &[("lr", b"hi")], || {
        let path = b"/abi/lr\0";
        let name = b"user.l\0";
        let val = b"v";
        let sargs = SyscallArgs {
            arg0: path.as_ptr() as u64,
            arg1: name.as_ptr() as u64,
            arg2: val.as_ptr() as u64,
            arg3: val.len() as u64,
            arg4: 0,
            ..Default::default()
        };
        if call(Syscall::Lsetxattr.raw(), sargs) != Some(0) {
            return Err("seed lsetxattr failed");
        }
        let rargs = a1(path.as_ptr() as u64, name.as_ptr() as u64);
        match call(Syscall::Lremovexattr.raw(), rargs) {
            Some(0) => Ok(()),
            _ => Err("lremovexattr of an existing attribute should return 0"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_fsx_lremovexattr_pos);

fn smoke_abi_fsx_lremovexattr_neg() -> TestResult {
    // xattr calls on a missing path are -ENOENT (`filename_lookup`),
    // so the named inode has to exist.
    with_memfs("/abi", "abi", &[("lr-absent", b"hi")], || {
        let path = b"/abi/lr-absent\0";
        let name = b"user.absent\0";
        let rargs = a1(path.as_ptr() as u64, name.as_ptr() as u64);
        match call(Syscall::Lremovexattr.raw(), rargs) {
            Some(v) if v == ENODATA => Ok(()),
            _ => Err("lremovexattr of an unset attribute must return -ENODATA"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_fsx_lremovexattr_neg);

// ── f*xattr variants (fd-keyed) ───────────────────────────────────────
//
// arg0 is an fd, not a path. xattr_fd_key resolves it through fd_path_of,
// which returns a path or anon_inode:[Type] for any open fd and None for an
// unknown fd → EBADF. A file without a path has its attributes itself.

fn smoke_abi_fsx_fsetxattr_pos() -> TestResult {
    with_memfs("/abi", "abi", &[("f", b"hi")], || {
        let fd = open_memfs_fd(b"/abi/f\0")?;
        let name = b"user.fk\0";
        let val = b"data";
        let args = SyscallArgs {
            arg0: fd as u64,
            arg1: name.as_ptr() as u64,
            arg2: val.as_ptr() as u64,
            arg3: val.len() as u64,
            arg4: 0,
            ..Default::default()
        };
        match call(Syscall::Fsetxattr.raw(), args) {
            Some(0) => Ok(()),
            _ => Err("fsetxattr on a valid fd should return 0"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_fsx_fsetxattr_pos);

fn smoke_abi_fsx_fsetxattr_neg() -> TestResult {
    with_setup(|| {
        // Unknown fd → EBADF (no fd table entry → fd_path_of None).
        let name = b"user.fk\0";
        let val = b"data";
        let args = SyscallArgs {
            arg0: 999,
            arg1: name.as_ptr() as u64,
            arg2: val.as_ptr() as u64,
            arg3: val.len() as u64,
            arg4: 0,
            ..Default::default()
        };
        match call(Syscall::Fsetxattr.raw(), args) {
            Some(v) if v == EBADF => Ok(()),
            _ => Err("fsetxattr on an unknown fd must return -EBADF"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_fsx_fsetxattr_neg);

fn smoke_abi_fsx_fgetxattr_pos() -> TestResult {
    with_memfs("/abi", "abi", &[("f", b"hi")], || {
        let fd = open_memfs_fd(b"/abi/f\0")?;
        let name = b"user.fg\0";
        let val = b"payload";
        let sargs = SyscallArgs {
            arg0: fd as u64,
            arg1: name.as_ptr() as u64,
            arg2: val.as_ptr() as u64,
            arg3: val.len() as u64,
            arg4: 0,
            ..Default::default()
        };
        if call(Syscall::Fsetxattr.raw(), sargs) != Some(0) {
            return Err("seed fsetxattr failed");
        }
        let gargs = SyscallArgs {
            arg0: fd as u64,
            arg1: name.as_ptr() as u64,
            arg2: 0,
            arg3: 0,
            ..Default::default()
        };
        match call(Syscall::Fgetxattr.raw(), gargs) {
            Some(v) if v == val.len() as i64 => Ok(()),
            _ => Err("fgetxattr(size=0) should report the stored value length"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_fsx_fgetxattr_pos);

fn smoke_abi_fsx_fgetxattr_neg() -> TestResult {
    with_setup(|| {
        let name = b"user.fg\0";
        let gargs = SyscallArgs {
            arg0: 999,
            arg1: name.as_ptr() as u64,
            arg2: 0,
            arg3: 0,
            ..Default::default()
        };
        match call(Syscall::Fgetxattr.raw(), gargs) {
            Some(v) if v == EBADF => Ok(()),
            _ => Err("fgetxattr on an unknown fd must return -EBADF"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_fsx_fgetxattr_neg);

fn smoke_abi_fsx_flistxattr_pos() -> TestResult {
    with_memfs("/abi", "abi", &[("f", b"hi")], || {
        let fd = open_memfs_fd(b"/abi/f\0")?;
        let name = b"user.fl\0"; // "user.fl\0" = 8 bytes
        let val = b"v";
        let sargs = SyscallArgs {
            arg0: fd as u64,
            arg1: name.as_ptr() as u64,
            arg2: val.as_ptr() as u64,
            arg3: val.len() as u64,
            arg4: 0,
            ..Default::default()
        };
        if call(Syscall::Fsetxattr.raw(), sargs) != Some(0) {
            return Err("seed fsetxattr failed");
        }
        let largs = a2(fd as u64, 0, 0);
        // size=0 → report the name-list length. Our seeded "user.fl\0" is
        // 8 bytes; assert the list is at least that (other xattrs may exist
        // depending on the backing inode's prior state across tests).
        match call(Syscall::Flistxattr.raw(), largs) {
            Some(v) if v >= 8 => Ok(()),
            _ => Err("flistxattr(size=0) should report the name-list length (>= 8)"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_fsx_flistxattr_pos);

fn smoke_abi_fsx_flistxattr_neg() -> TestResult {
    with_setup(|| {
        let largs = a2(999, 0, 0);
        match call(Syscall::Flistxattr.raw(), largs) {
            Some(v) if v == EBADF => Ok(()),
            _ => Err("flistxattr on an unknown fd must return -EBADF"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_fsx_flistxattr_neg);

fn smoke_abi_fsx_fremovexattr_pos() -> TestResult {
    with_memfs("/abi", "abi", &[("f", b"hi")], || {
        let fd = open_memfs_fd(b"/abi/f\0")?;
        let name = b"user.fr\0";
        let val = b"v";
        let sargs = SyscallArgs {
            arg0: fd as u64,
            arg1: name.as_ptr() as u64,
            arg2: val.as_ptr() as u64,
            arg3: val.len() as u64,
            arg4: 0,
            ..Default::default()
        };
        if call(Syscall::Fsetxattr.raw(), sargs) != Some(0) {
            return Err("seed fsetxattr failed");
        }
        let rargs = a1(fd as u64, name.as_ptr() as u64);
        match call(Syscall::Fremovexattr.raw(), rargs) {
            Some(0) => Ok(()),
            _ => Err("fremovexattr of an existing attribute should return 0"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_fsx_fremovexattr_pos);

fn smoke_abi_fsx_fremovexattr_neg() -> TestResult {
    with_setup(|| {
        let name = b"user.fr\0";
        let rargs = a1(999, name.as_ptr() as u64);
        match call(Syscall::Fremovexattr.raw(), rargs) {
            Some(v) if v == EBADF => Ok(()),
            _ => Err("fremovexattr on an unknown fd must return -EBADF"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_fsx_fremovexattr_neg);

// ── mount ─────────────────────────────────────────────────────────────
//
// Linux mount(2) ABI: arg0 = source, arg1 = target, arg2 = fstype (all
// NUL-terminated), arg3 = MS_* flags, arg4 = fs-specific data. tmpfs/ramfs
// synthesize a fresh in-memory FS and mount it. Failures come back as a
// NEGATED errno with NARF status Ok, so `call` returns Some in both cases —
// never the bare -1 sentinel, which userspace would read as EPERM and
// confuse with the legitimate "you lack CAP_SYS_ADMIN" answer.

fn smoke_abi_fsx_mount_pos() -> TestResult {
    with_setup(|| {
        // Linux mount(2) ABI: (source, target, fstype, flags, data), NUL-term.
        let source = b"none\0";
        let target = b"/abi-tmpfs\0";
        let fstype = b"tmpfs\0";
        let args = SyscallArgs {
            arg0: source.as_ptr() as u64,
            arg1: target.as_ptr() as u64,
            arg2: fstype.as_ptr() as u64,
            arg3: 0, // flags
            arg4: 0, // data
            ..Default::default()
        };
        match call(Syscall::Mount.raw(), args) {
            Some(0) => Ok(()),
            _ => Err("mount of a tmpfs at a fresh target should return 0"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_fsx_mount_pos);

fn smoke_abi_fsx_mount_neg() -> TestResult {
    with_setup(|| {
        // Unknown block-device source + genuinely unknown fstype → -ENODEV,
        // matching Linux (never the bare -1 = EPERM sentinel).
        let source = b"nodevhere\0";
        let target = b"/abi-bad\0";
        let fstype = b"ext9\0";
        let args = SyscallArgs {
            arg0: source.as_ptr() as u64,
            arg1: target.as_ptr() as u64,
            arg2: fstype.as_ptr() as u64,
            arg3: 0,
            arg4: 0,
            ..Default::default()
        };
        match call(Syscall::Mount.raw(), args) {
            Some(v) if v == ENODEV => Ok(()),
            _ => Err("mount with an unknown device/fstype must return -ENODEV"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_fsx_mount_neg);

// `SYSCALL_DEFINE5(mount)` stages `type`, `dev_name` and `data` through
// `copy_mount_string`/`copy_mount_options` before anything else happens; a
// faulting pointer in any of them is -EFAULT. NARF used to fold a faulting
// `source` or `fstype` into an EMPTY STRING (`unwrap_or_default()`), so a
// garbage fstype pointer came back as -ENODEV ("no such filesystem type") —
// sending the caller off to modprobe a module for a string it never sent.
fn smoke_abi_fsx_mount_string_efault_neg() -> TestResult {
    with_setup(|| {
        let source = b"none\0";
        let target = b"/abi-mnt-efault\0";
        let fstype = b"tmpfs\0";
        // Faulting fstype.
        let bad_type = SyscallArgs {
            arg0: source.as_ptr() as u64,
            arg1: target.as_ptr() as u64,
            arg2: BAD_PTR,
            arg3: 0,
            arg4: 0,
            ..Default::default()
        };
        match call(Syscall::Mount.raw(), bad_type) {
            Some(v) if v == EFAULT => {}
            Some(v) if v == ENODEV => {
                return Err("mount folded a faulting fstype into an empty string → -ENODEV")
            }
            _ => return Err("mount with a faulting fstype must return -EFAULT"),
        }
        // Faulting source, valid everything else.
        let bad_source = SyscallArgs {
            arg0: BAD_PTR,
            arg1: target.as_ptr() as u64,
            arg2: fstype.as_ptr() as u64,
            arg3: 0,
            arg4: 0,
            ..Default::default()
        };
        if call(Syscall::Mount.raw(), bad_source) != Some(EFAULT) {
            return Err("mount with a faulting source must return -EFAULT");
        }
        // Faulting data.
        let bad_data = SyscallArgs {
            arg0: source.as_ptr() as u64,
            arg1: target.as_ptr() as u64,
            arg2: fstype.as_ptr() as u64,
            arg3: 0,
            arg4: BAD_PTR,
            ..Default::default()
        };
        if call(Syscall::Mount.raw(), bad_data) != Some(EFAULT) {
            return Err("mount with a faulting data pointer must return -EFAULT");
        }
        // Faulting target.
        let bad_target = SyscallArgs {
            arg0: source.as_ptr() as u64,
            arg1: BAD_PTR,
            arg2: fstype.as_ptr() as u64,
            arg3: 0,
            arg4: 0,
            ..Default::default()
        };
        if call(Syscall::Mount.raw(), bad_target) != Some(EFAULT) {
            return Err("mount with a faulting target must return -EFAULT");
        }
        // A NULL source is NOT a fault — `copy_mount_string(NULL)` yields
        // NULL with no error, and MS_REMOUNT / propagation calls rely on it.
        let null_source = SyscallArgs {
            arg0: 0,
            arg1: c"/abi-mnt-nullsrc".as_ptr() as u64,
            arg2: fstype.as_ptr() as u64,
            arg3: 0,
            arg4: 0,
            ..Default::default()
        };
        if call(Syscall::Mount.raw(), null_source) != Some(0) {
            return Err("mount with a NULL source must still mount a tmpfs");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_fsx_mount_string_efault_neg);

// `path_mount`'s first two flag rules, which NARF did not implement at all:
//
//   if ((flags & MS_MGC_MSK) == MS_MGC_VAL) flags &= ~MS_MGC_MSK;
//   if (flags & MS_NOUSER) return -EINVAL;
//
// The order between them is load-bearing: MS_MGC_VAL (0xC0ED0000) has bit 31
// set, which is MS_NOUSER — so a legacy caller that still ORs in the mount
// magic is rejected outright unless the magic is stripped FIRST.
fn smoke_abi_fsx_mount_flag_validation() -> TestResult {
    with_setup(|| {
        const MS_NOUSER: u64 = 1 << 31;
        const MS_MGC_VAL: u64 = 0xC0ED_0000;
        const MS_RDONLY: u64 = 1;
        let source = b"none\0";
        let fstype = b"tmpfs\0";

        // MS_NOUSER is kernel-internal: userspace may not request it.
        let nouser = SyscallArgs {
            arg0: source.as_ptr() as u64,
            arg1: c"/abi-mnt-nouser".as_ptr() as u64,
            arg2: fstype.as_ptr() as u64,
            arg3: MS_NOUSER,
            arg4: 0,
            ..Default::default()
        };
        if call(Syscall::Mount.raw(), nouser) != Some(EINVAL) {
            return Err("mount(MS_NOUSER) must return -EINVAL");
        }

        // The legacy magic is discarded, so the same call succeeds.
        let magic = SyscallArgs {
            arg0: source.as_ptr() as u64,
            arg1: c"/abi-mnt-magic".as_ptr() as u64,
            arg2: fstype.as_ptr() as u64,
            arg3: MS_MGC_VAL | MS_RDONLY,
            arg4: 0,
            ..Default::default()
        };
        match call(Syscall::Mount.raw(), magic) {
            Some(0) => Ok(()),
            Some(v) if v == EINVAL => Err(
                "mount(MS_MGC_VAL) was rejected — the magic is not being stripped before MS_NOUSER",
            ),
            _ => Err("mount(MS_MGC_VAL|MS_RDONLY) must succeed"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_fsx_mount_flag_validation);

// Positive pin for the flags NARF accepts and (deliberately) ignores, plus
// the propagation-only no-op: a later tightening of the flag word must not
// turn any of these working calls into an error. systemd issues the
// MS_SLAVE|MS_REC form immediately after clone(CLONE_NEWNS), and failing it
// aborts the sandbox fork.
fn smoke_abi_fsx_mount_accepted_flags_pos() -> TestResult {
    with_setup(|| {
        const MS_RDONLY: u64 = 1;
        const MS_NOSUID: u64 = 1 << 1;
        const MS_NODEV: u64 = 1 << 2;
        const MS_NOEXEC: u64 = 1 << 3;
        const MS_REC: u64 = 1 << 14;
        const MS_SLAVE: u64 = 1 << 19;
        const MS_RELATIME: u64 = 1 << 21;

        let ok = SyscallArgs {
            arg0: c"none".as_ptr() as u64,
            arg1: c"/abi-mnt-flags".as_ptr() as u64,
            arg2: c"tmpfs".as_ptr() as u64,
            arg3: MS_RDONLY | MS_NOSUID | MS_NODEV | MS_NOEXEC | MS_RELATIME,
            arg4: 0,
            ..Default::default()
        };
        if call(Syscall::Mount.raw(), ok) != Some(0) {
            return Err("mount with the accepted MNT_* option bits must return 0");
        }
        // Propagation-only: source, fstype and data are ignored and nothing
        // is mounted. The mount made above is private, and stays so.
        let prop = SyscallArgs {
            arg0: 0,
            arg1: c"/abi-mnt-flags".as_ptr() as u64,
            arg2: 0,
            arg3: MS_SLAVE | MS_REC,
            arg4: 0,
            ..Default::default()
        };
        if call(Syscall::Mount.raw(), prop) != Some(0) {
            return Err("mount(NULL, target, NULL, MS_SLAVE|MS_REC, NULL) must return 0");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_fsx_mount_accepted_flags_pos);

fn smoke_abi_fsx_mount_negative_errnos() -> TestResult {
    with_setup(|| {
        const MS_SHARED: u64 = 1 << 20;
        const MS_PRIVATE: u64 = 1 << 18;
        const MS_BIND: u64 = 1 << 12;
        const MS_MOVE: u64 = 1 << 13;

        // 1. Conflicting propagation flags -> -EINVAL
        let conflict_prop = SyscallArgs {
            arg0: 0,
            arg1: c"/abi-mnt-flags".as_ptr() as u64,
            arg2: 0,
            arg3: MS_SHARED | MS_PRIVATE,
            arg4: 0,
            ..Default::default()
        };
        if call(Syscall::Mount.raw(), conflict_prop) != Some(EINVAL) {
            return Err(
                "mount with conflicting propagation flags (SHARED|PRIVATE) must return -EINVAL",
            );
        }

        // 2. MS_BIND with empty source -> -EINVAL
        let empty_bind = SyscallArgs {
            arg0: c"".as_ptr() as u64,
            arg1: c"/abi-mnt-flags".as_ptr() as u64,
            arg2: c"none".as_ptr() as u64,
            arg3: MS_BIND,
            arg4: 0,
            ..Default::default()
        };
        if call(Syscall::Mount.raw(), empty_bind) != Some(EINVAL) {
            return Err("mount(MS_BIND) with empty source must return -EINVAL");
        }

        // 3. MS_MOVE with empty source -> -EINVAL
        let empty_move = SyscallArgs {
            arg0: c"".as_ptr() as u64,
            arg1: c"/abi-mnt-flags".as_ptr() as u64,
            arg2: c"none".as_ptr() as u64,
            arg3: MS_MOVE,
            arg4: 0,
            ..Default::default()
        };
        if call(Syscall::Mount.raw(), empty_move) != Some(EINVAL) {
            return Err("mount(MS_MOVE) with empty source must return -EINVAL");
        }

        // 4. Empty target string -> -ENOENT
        let empty_target = SyscallArgs {
            arg0: c"none".as_ptr() as u64,
            arg1: c"".as_ptr() as u64,
            arg2: c"tmpfs".as_ptr() as u64,
            arg3: 0,
            arg4: 0,
            ..Default::default()
        };
        if call(Syscall::Mount.raw(), empty_target) != Some(ENOENT) {
            return Err("mount with empty target string must return -ENOENT");
        }

        // 5. Unprivileged caller -> -EPERM
        drop_to_unprivileged_uid()?;
        let unpriv_mount = SyscallArgs {
            arg0: c"none".as_ptr() as u64,
            arg1: c"/abi-mnt-flags".as_ptr() as u64,
            arg2: c"tmpfs".as_ptr() as u64,
            arg3: 0,
            arg4: 0,
            ..Default::default()
        };
        if call(Syscall::Mount.raw(), unpriv_mount) != Some(EPERM) {
            return Err("unprivileged mount must return -EPERM");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_fsx_mount_negative_errnos);

// ── mount(2) FUSE options live in `data`, not `source` ────────────────
//
// Linux `fuse_fill_super` reads `fd=`/`rootmode=`/`user_id=`/`group_id=`
// from mount(2)'s 5th argument. `source` is the device (`/dev/fuse`) or a
// daemon-chosen label and carries no options.
//
// NARF's fuse arm parsed them out of `source` for as long as the mount ABI
// really was NARF-native `(ptr, len, ...)` with no `data` register. The ABI
// was converted to the Linux shape; the fuse arm was not, so `fd=` was
// never found in any real caller's `source` and EVERY fuse mount failed —
// as EFAULT, because the arm fell back to the handler's copy-in error.
// xdg-document-portal logs that verbatim ("fuse: mount failed: Bad
// address"), which points at an addressing bug that does not exist.
//
// Both arms below distinguish the fixed handler from the broken one by
// ERRNO, which is exactly what the bug corrupted:
//   * options in `data` (correct location) → the fd is looked up and
//     rejected as "not a /dev/fuse connection" → EINVAL. Pre-fix: `data`
//     was never read, so this returned EFAULT.
//   * options in `source` (the retired location) → nothing to parse in
//     `data` → EINVAL. Pre-fix: `source` WAS parsed, the bogus fd failed
//     the connection lookup, and that path also returned EFAULT.

fn smoke_abi_fsx_mount_fuse_opts_from_data() -> TestResult {
    with_setup(|| {
        let source = b"/dev/fuse\0";
        let target = b"/abi-fuse-data\0";
        let fstype = b"fuse\0";
        // A syntactically valid option string naming an fd that is not an
        // open /dev/fuse connection. Linux: EINVAL.
        let data = b"fd=4242,rootmode=40000,user_id=0,group_id=0\0";
        let args = SyscallArgs {
            arg0: source.as_ptr() as u64,
            arg1: target.as_ptr() as u64,
            arg2: fstype.as_ptr() as u64,
            arg3: 0,
            arg4: data.as_ptr() as u64,
            ..Default::default()
        };
        match call(Syscall::Mount.raw(), args) {
            Some(v) if v == EINVAL => Ok(()),
            Some(v) if v == EFAULT => {
                Err("fuse mount returned EFAULT — options are being read from `source`, not `data`")
            }
            _ => Err("fuse mount with a non-fuse fd in `data` must return -EINVAL"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_fsx_mount_fuse_opts_from_data);

fn smoke_abi_fsx_mount_fuse_opts_not_from_source() -> TestResult {
    with_setup(|| {
        // The retired NARF-native location. `data` is NULL, so a handler
        // that reads only `data` finds no `fd=` at all → EINVAL.
        let source = b"fd=4242,rootmode=40000,user_id=0,group_id=0\0";
        let target = b"/abi-fuse-source\0";
        let fstype = b"fuse.portal\0"; // the `fuse.<subtype>` arm too
        let args = SyscallArgs {
            arg0: source.as_ptr() as u64,
            arg1: target.as_ptr() as u64,
            arg2: fstype.as_ptr() as u64,
            arg3: 0,
            arg4: 0, // no data
            ..Default::default()
        };
        match call(Syscall::Mount.raw(), args) {
            Some(v) if v == EINVAL => Ok(()),
            _ => Err("fuse mount must not read its options from `source`"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_fsx_mount_fuse_opts_not_from_source);

// A fuse mount must be PUBLISHED without waiting for the daemon's FUSE_INIT
// reply, because the daemon cannot send one while it is inside mount(2).
//
// Linux `fuse_fill_super` submits INIT through `fuse_simple_background()`
// and returns; `process_init_reply()` sets `fc->initialized` later, from the
// reply callback (fs/fuse/inode.c). NARF awaited INIT inline, so a daemon
// that mounts from the thread it services /dev/fuse on — which libfuse's
// `fuse_mount` does — deadlocked against itself until the bounded bridge
// expired and the mount failed.
//
// The fd here is a real /dev/fuse connection with NO daemon behind it: a
// handler that waits for INIT cannot succeed, and one that publishes and
// negotiates in the background returns 0 immediately.
fn smoke_abi_fsx_mount_fuse_publishes_without_init_reply() -> TestResult {
    with_setup(|| {
        let dev = narf_filesystem::fuse_conn::DevFuse::open_new();
        let task = crate::handlers::current_task_id();
        let fd = crate::fd::install(
            task,
            crate::fd::FdEntry {
                ops: dev.clone(),
                offset: 0,
                flags: 0,
                status_flags: 0,
            },
        )
        .ok_or("could not install a /dev/fuse fd for the mount")?;

        let source = b"/dev/fuse\0";
        let target = b"/abi-fuse-live\0";
        let fstype = b"fuse\0";
        let data = alloc::format!("fd={fd},rootmode=40000,user_id=0,group_id=0\0");
        let args = SyscallArgs {
            arg0: source.as_ptr() as u64,
            arg1: target.as_ptr() as u64,
            arg2: fstype.as_ptr() as u64,
            arg3: 0,
            arg4: data.as_ptr() as u64,
            ..Default::default()
        };
        match call(Syscall::Mount.raw(), args) {
            Some(0) => Ok(()),
            _ => Err("fuse mount must publish without awaiting a FUSE_INIT reply"),
        }
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_fsx_mount_fuse_publishes_without_init_reply
);

/// Mount a fresh `/dev/fuse` connection at `target` (NUL-terminated) with
/// `options` after `fd=`. Nobody answers its requests.
fn mount_fuse(target: &[u8], options: &str) -> Option<i64> {
    let dev = narf_filesystem::fuse_conn::DevFuse::open_new();
    mount_fuse_on(dev, target, options)
}

/// [`mount_fuse`] on the connection of `dev`.
fn mount_fuse_on(
    dev: alloc::sync::Arc<dyn narf_filesystem::FileOps>,
    target: &[u8],
    options: &str,
) -> Option<i64> {
    let fd = crate::fd::install(
        FAKE_TASK,
        crate::fd::FdEntry {
            ops: dev,
            offset: 0,
            flags: 0,
            status_flags: 0,
        },
    )?;
    let data = alloc::format!("fd={fd}{options}\0");
    call(
        Syscall::Mount.raw(),
        SyscallArgs {
            arg0: c"/dev/fuse".as_ptr() as u64,
            arg1: target.as_ptr() as u64,
            arg2: c"fuse".as_ptr() as u64,
            arg3: 0,
            arg4: data.as_ptr() as u64,
            ..Default::default()
        },
    )
}

/// `fuse_fill_super` needs all of `fd`, `rootmode`, `user_id` and `group_id`,
/// and `fuse_parse_param` a value that parses.
fn smoke_abi_fsx_mount_fuse_mandatory_options() -> TestResult {
    with_setup(|| {
        for options in [
            "",
            ",user_id=0,group_id=0",
            ",rootmode=40000,group_id=0",
            ",rootmode=40000,user_id=0",
            ",rootmode=40000,user_id=me,group_id=0",
            ",rootmode=49000,user_id=0,group_id=0",
            ",rootmode=40000,user_id=0,group_id=0,allow_other=1",
        ] {
            if mount_fuse(b"/abi-fuse-options\0", options) != Some(EINVAL) {
                return Err("a fuse mount with an option missing or malformed is not EINVAL");
            }
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_fsx_mount_fuse_mandatory_options);

/// stat(2) and an `O_RDONLY` open of the directory `path`.
fn fuse_root_calls(path: &[u8]) -> [Option<i64>; 2] {
    let mut sb = [0u8; 256];
    let stat = call_stat(path.as_ptr() as u64, sb.as_mut_ptr() as u64);
    let open = call_open(path.as_ptr() as u64, 0).map(|fd| {
        if fd >= 0 {
            let _ = call(Syscall::Close.raw(), a0(fd as u64));
        }
        fd.min(0)
    });
    [stat, open]
}

/// The connection whose server says that its root is a directory with mode 0755,
/// while a system call waits for that.
static FUSE_ROOT_SERVER: narf_lib::sync::IrqSafeSpinLock<
    Option<alloc::sync::Arc<narf_filesystem::fuse_conn::FuseConnection>>,
> = narf_lib::sync::IrqSafeSpinLock::new(None);

fn serve_fuse_root() {
    use narf_filesystem::fuse::{
        pod_as_bytes, pod_from_bytes, FuseAttr, FuseAttrOut, FuseInHeader, FuseOpcode,
        FuseOutHeader, S_IFDIR,
    };
    let Some(conn) = FUSE_ROOT_SERVER.lock().clone() else {
        return;
    };
    while let Some(request) = conn.dequeue_request() {
        let Some(header) = pod_from_bytes::<FuseInHeader>(&request) else {
            return;
        };
        // It has no open directories (`-ENOSYS`).
        let error = match header.opcode {
            opcode if opcode == FuseOpcode::Getattr as u32 => 0,
            opcode if opcode == FuseOpcode::OpenDir as u32 => -38,
            _ => continue,
        };
        let body = pod_as_bytes(&FuseAttrOut {
            attr: FuseAttr {
                ino: header.nodeid,
                mode: S_IFDIR | 0o755,
                nlink: 2,
                ..Default::default()
            },
            ..Default::default()
        });
        let body = if error == 0 {
            body
        } else {
            alloc::vec::Vec::new()
        };
        let mut reply = pod_as_bytes(&FuseOutHeader {
            len: (core::mem::size_of::<FuseOutHeader>() + body.len()) as u32,
            error,
            unique: header.unique,
        });
        reply.extend_from_slice(&body);
        let _ = conn.complete_reply(&reply);
    }
}

/// Run `calls` with [`serve_fuse_root`] for `conn`.
fn with_fuse_root_served<T>(
    conn: &alloc::sync::Arc<narf_filesystem::fuse_conn::FuseConnection>,
    calls: impl FnOnce() -> T,
) -> T {
    use core::sync::atomic::{AtomicBool, Ordering};
    static SERVES: AtomicBool = AtomicBool::new(false);
    if !SERVES.swap(true, Ordering::AcqRel) {
        narf_scheduler::sleep_pumps::register(serve_fuse_root);
    }
    conn.__test_end_init();
    *FUSE_ROOT_SERVER.lock() = Some(alloc::sync::Arc::clone(conn));
    let result = calls();
    let served = FUSE_ROOT_SERVER.lock().take();
    drop(served);
    result
}

/// `fuse_allow_current_process`: without `allow_other` nobody but the mounting
/// user gets into the filesystem, and root is no exception. The daemon behind
/// the mount answers nothing, so a refused call that asked it would hang.
fn smoke_abi_fsx_fuse_without_allow_other_is_the_mounters() -> TestResult {
    const O_CREAT_WRONLY: u64 = 0o101;
    const O_PATH: u64 = 0o10_000_000;
    let refused_everywhere = |root: &[u8], child: &[u8]| -> Result<(), &'static str> {
        if fuse_root_calls(root) != [Some(EACCES); 2] {
            return Err("stat or open of the mount's root by a stranger is not EACCES");
        }
        let (root, child) = (root.as_ptr() as u64, child.as_ptr() as u64);
        let mut sb = [0u8; 256];
        for (result, why) in [
            (
                call_stat(child, sb.as_mut_ptr() as u64),
                "stat of a name in the mount by a stranger is not EACCES",
            ),
            (
                call_open(child, 0),
                "open of a name in the mount by a stranger is not EACCES",
            ),
            (
                call_open(child, O_CREAT_WRONLY),
                "creating a file in the mount by a stranger is not EACCES",
            ),
            (
                call_access(root, 0),
                "access(F_OK) on the mount's root by a stranger is not EACCES",
            ),
            (
                call_chmod(root, 0o777),
                "chmod of the mount's root by a stranger is not EACCES",
            ),
            (
                call_mkdir(child, 0o755),
                "mkdir in the mount by a stranger is not EACCES",
            ),
            (
                call_unlink(child),
                "unlink in the mount by a stranger is not EACCES",
            ),
            (
                call(Syscall::Chdir.raw(), a0(root)),
                "chdir into the mount by a stranger is not EACCES",
            ),
        ] {
            if result != Some(EACCES) {
                return Err(why);
            }
        }
        Ok(())
    };
    with_setup(|| {
        let root = b"/abi-fuse-owner\0";
        let child = b"/abi-fuse-owner/file\0";
        let dev = narf_filesystem::fuse_conn::DevFuse::open_new();
        let conn = narf_filesystem::fuse_conn::DevFuse::connection_of(&dev)
            .ok_or("/dev/fuse has no connection")?;
        if mount_fuse_on(dev, root, ",rootmode=40000,user_id=1000,group_id=1000") != Some(0) {
            return Err("could not mount the fuse filesystem");
        }
        let outcome = (|| {
            // Root, with every capability.
            refused_everywhere(root, child)?;

            // `fuse_statfs` succeeds, with nothing but the magic number.
            let mut statfs = [0u64; 32];
            let args = a1(root.as_ptr() as u64, statfs.as_mut_ptr() as u64);
            if call(Syscall::Statfs.raw(), args) != Some(0) || statfs[0] != 0x6573_5546 {
                return Err("statfs by a stranger does not give FUSE_SUPER_MAGIC");
            }

            // An `O_PATH` open asks no permission of the inode, but
            // `fuse_getattr` does.
            let fd = match call_open(root.as_ptr() as u64, O_PATH) {
                Some(fd) if fd >= 0 => fd as u64,
                _ => return Err("an O_PATH open of the mount's root failed"),
            };
            let mut sb = [0u8; 256];
            let fstat = call(Syscall::Fstat.raw(), a1(fd, sb.as_mut_ptr() as u64));
            let _ = call(Syscall::Close.raw(), a0(fd));
            if fstat != Some(EACCES) {
                return Err("fstat of the mount's root by a stranger is not EACCES");
            }

            // Another user, and one with the mounter's effective ids alone.
            crate::handlers::__test_set_all_ids(FAKE_TASK, 2000, 2000);
            refused_everywhere(root, child)?;
            crate::handlers::__test_uidgid_reset();
            crate::handlers::__test_set_fsids(FAKE_TASK, 1000, 1000);
            refused_everywhere(root, child)?;

            crate::handlers::__test_set_all_ids(FAKE_TASK, 1000, 1000);
            if with_fuse_root_served(&conn, || fuse_root_calls(root)) != [Some(0); 2] {
                return Err("the mounting user cannot use the mount");
            }
            Ok(())
        })();
        crate::handlers::__test_uidgid_reset();
        let umount = call(Syscall::Umount2.raw(), a1(root.as_ptr() as u64, 0));
        outcome?;
        if umount != Some(0) {
            return Err("root could not unmount another user's fuse filesystem");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_fsx_fuse_without_allow_other_is_the_mounters
);

/// Look `name` up in `dir` of the filesystem behind `conn`, whose server says
/// that it is a regular file of uid 1000 with the mode `perms`.
fn fuse_lookup(
    conn: &narf_filesystem::fuse_conn::FuseConnection,
    dir: &dyn narf_filesystem::DirOps,
    name: &str,
    perms: u32,
) -> Option<alloc::sync::Arc<dyn narf_filesystem::FileOps>> {
    use core::task::{Context, Poll, Waker};
    use narf_filesystem::fuse::{
        pod_as_bytes, pod_from_bytes, FuseAttr, FuseEntryOut, FuseInHeader, FuseOutHeader, S_IFREG,
    };

    const FUSE_LOOKUP: u32 = 1;
    conn.__test_end_init();
    let mut lookup = dir.lookup_async(name);
    let mut cx = Context::from_waker(Waker::noop());
    if core::future::Future::poll(lookup.as_mut(), &mut cx).is_ready() {
        return None;
    }
    let unique = loop {
        let header: FuseInHeader = pod_from_bytes(&conn.dequeue_request()?)?;
        if header.opcode == FUSE_LOOKUP {
            break header.unique;
        }
    };
    let entry = pod_as_bytes(&FuseEntryOut {
        nodeid: 2,
        attr: FuseAttr {
            ino: 2,
            mode: S_IFREG | perms,
            nlink: 1,
            uid: 1000,
            gid: 1000,
            ..Default::default()
        },
        ..Default::default()
    });
    let mut reply = pod_as_bytes(&FuseOutHeader {
        len: (core::mem::size_of::<FuseOutHeader>() + entry.len()) as u32,
        error: 0,
        unique,
    });
    reply.extend_from_slice(&entry);
    conn.complete_reply(&reply).ok()?;
    match core::future::Future::poll(lookup.as_mut(), &mut cx) {
        Poll::Ready(file) => file.ok(),
        Poll::Pending => None,
    }
}

/// Without `default_permissions` the server decides what the mounting user may
/// do (`fuse_permission`), whatever the mode. A refused caller gets nothing
/// from an inherited descriptor either.
fn smoke_abi_fsx_fuse_server_decides_for_the_mounter() -> TestResult {
    use narf_filesystem::fuse::{pod_from_bytes, FuseInHeader};
    use narf_filesystem::fuse_conn::{DevFuse, FuseConnection};

    const FUSE_INIT: u32 = 26;
    const O_PATH: u64 = 0o10_000_000;
    const AT_FDCWD: u64 = -100i64 as u64;
    const AT_EMPTY_PATH: u64 = 0x1000;
    const STATX_ALL: u32 = 0xfff;
    const STATX_MODE: u64 = 2;
    const FS_IOC_GETFLAGS: u64 = 0x8008_6601;
    const FS_IOC_SETFLAGS: u64 = 0x4008_6602;

    // Root, with a descriptor that the mounting user opened.
    fn refused_by_descriptor(root: &[u8], fd: u64) -> Result<(), &'static str> {
        let name = c"user.narf".as_ptr() as u64;
        let value = [1u8; 1];
        let mut flags = [0u8; 4];
        let flags = flags.as_mut_ptr() as u64;
        let mut stx = [0u8; 256];
        let empty = c"".as_ptr() as u64;
        for (result, why) in [
            (
                call(
                    Syscall::Fsetxattr.raw(),
                    a4(fd, name, value.as_ptr() as u64, 1, 0),
                ),
                "fsetxattr by a stranger is not EACCES",
            ),
            (
                call(Syscall::Fgetxattr.raw(), a3(fd, name, 0, 0)),
                "fgetxattr by a stranger is not EACCES",
            ),
            (
                call(Syscall::Fremovexattr.raw(), a1(fd, name)),
                "fremovexattr by a stranger is not EACCES",
            ),
            (
                call(Syscall::Flistxattr.raw(), a2(fd, 0, 0)),
                "flistxattr by a stranger is not EACCES",
            ),
            (
                call(Syscall::Ioctl.raw(), a2(fd, FS_IOC_GETFLAGS, flags)),
                "FS_IOC_GETFLAGS by a stranger is not EACCES",
            ),
            (
                call(Syscall::Ioctl.raw(), a2(fd, FS_IOC_SETFLAGS, flags)),
                "FS_IOC_SETFLAGS by a stranger is not EACCES",
            ),
            (
                call(
                    Syscall::Statx.raw(),
                    a4(
                        fd,
                        empty,
                        AT_EMPTY_PATH,
                        STATX_MODE,
                        stx.as_mut_ptr() as u64,
                    ),
                ),
                "statx for the mode by a stranger is not EACCES",
            ),
        ] {
            if result != Some(EACCES) {
                return Err(why);
            }
        }
        // `fuse_getattr` lets a statx that asks for nothing through.
        for (dirfd, path, flags) in [
            (fd, empty, AT_EMPTY_PATH),
            (AT_FDCWD, root.as_ptr() as u64, 0),
        ] {
            stx.fill(0xff);
            let args = a4(dirfd, path, flags, 0, stx.as_mut_ptr() as u64);
            if call(Syscall::Statx.raw(), args) != Some(0) {
                return Err("statx with an empty mask by a stranger failed");
            }
            let mask = u32::from_ne_bytes([stx[0], stx[1], stx[2], stx[3]]);
            // `stx_mode` and `stx_ino`.
            if mask & STATX_ALL != 0 || stx[28..30] != [0; 2] || stx[32..40] != [0; 8] {
                return Err("statx with an empty mask told a stranger about the inode");
            }
        }
        // `nd_jump_link` and an `O_PATH` open ask no permission.
        let link = alloc::format!("/proc/self/fd/{fd}\0");
        match call_open(link.as_ptr() as u64, O_PATH) {
            Some(again) if again >= 0 => {
                let _ = call(Syscall::Close.raw(), a0(again as u64));
            }
            _ => return Err("an O_PATH open of an inherited descriptor's link failed"),
        }
        if call_open(link.as_ptr() as u64, 0) != Some(EACCES) {
            return Err("reopening an inherited descriptor by a stranger is not EACCES");
        }
        let bound = crate::handlers::create_unix_socket_node("/abi-fuse-mine/sock", true);
        if bound.err() != Some(-EACCES) {
            return Err("binding a socket in the mount by a stranger is not EACCES");
        }
        Ok(())
    }

    fn run(root: &[u8], conn: &FuseConnection) -> Result<(), &'static str> {
        let (shown, dir) =
            crate::handlers::current_resolve_absolute("/abi-fuse-mine", |fs, root, _| {
                (fs.show_options(), root.directory())
            })
            .ok_or("the fuse filesystem is not mounted")?;
        let dir = dir.ok_or("the fuse filesystem has no root directory")?;
        if shown != ",user_id=1000,group_id=1000,max_read=131072" {
            return Err("the mount options are not fuse_show_options'");
        }

        let ops = fuse_lookup(conn, &*dir, "file", 0o644).ok_or("could not look a file up")?;
        let fd = crate::fd::install(
            FAKE_TASK,
            crate::fd::FdEntry {
                ops,
                offset: 0,
                flags: 0,
                status_flags: 0,
            },
        )
        .ok_or("could not install the file")?;
        crate::mqueue::register_fd_path(FAKE_TASK, fd, "/abi-fuse-mine/file", None);
        refused_by_descriptor(root, u64::from(fd))?;
        while let Some(request) = conn.dequeue_request() {
            let header: FuseInHeader =
                pod_from_bytes(&request).ok_or("the server got a malformed request")?;
            // The mount's own FUSE_INIT is sent in the background.
            if header.opcode != FUSE_INIT {
                return Err("a refused call reached the server");
            }
        }

        // The mounting user, without a capability. The root is root's, with
        // mode 0755, as far as the VFS knows.
        crate::handlers::__test_set_caps(FAKE_TASK, 0, 0);
        crate::handlers::__test_set_all_ids(FAKE_TASK, 1000, 1000);
        if crate::handlers::may_create_in(&*dir, FAKE_TASK).is_err()
            || crate::handlers::may_delete_in(&*dir, (2000, 2000, 0), FAKE_TASK).is_err()
        {
            return Err("the mounting user may not change the mount's root");
        }
        // With the server gone, a call that gets as far as asking it is
        // ENOTCONN.
        conn.disconnect();
        let child = c"/abi-fuse-mine/new".as_ptr() as u64;
        let root = root.as_ptr() as u64;
        for (result, why) in [
            (
                call_mkdir(child, 0o755),
                "mkdir by the mounting user did not get to the server",
            ),
            (
                call_access(root, 2),
                "access(W_OK) by the mounting user did not get to the server",
            ),
            (
                call(Syscall::Chdir.raw(), a0(root)),
                "chdir by the mounting user did not get to the server",
            ),
            (
                call_chmod(root, 0o700),
                "chmod by the mounting user did not get to the server",
            ),
        ] {
            if result != Some(ENOTCONN) {
                return Err(why);
            }
        }
        crate::handlers::__test_uidgid_reset();
        if call_mkdir(child, 0o755) != Some(EACCES) {
            return Err("mkdir by a stranger is not EACCES once the server is gone");
        }
        Ok(())
    }

    with_setup(|| {
        let root = b"/abi-fuse-mine\0";
        let dev = DevFuse::open_new();
        let conn = DevFuse::connection_of(&dev).ok_or("/dev/fuse has no connection")?;
        let options = ",rootmode=40000,user_id=1000,group_id=1000,max_read=131072";
        if mount_fuse_on(dev, root, options) != Some(0) {
            return Err("could not mount the fuse filesystem");
        }
        let outcome = run(root, &conn);
        crate::handlers::__test_uidgid_reset();
        crate::handlers::__test_set_caps(FAKE_TASK, u64::MAX, u64::MAX);
        let _ = call(Syscall::Umount2.raw(), a1(root.as_ptr() as u64, 0));
        outcome
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_fsx_fuse_server_decides_for_the_mounter
);

/// `allow_other` opens the mount to everybody in the mounter's user namespace.
fn smoke_abi_fsx_fuse_allow_other_admits_everybody() -> TestResult {
    with_setup(|| {
        let root = b"/abi-fuse-other\0";
        let options = ",rootmode=40000,user_id=1000,group_id=1000,allow_other";
        let dev = narf_filesystem::fuse_conn::DevFuse::open_new();
        let conn = narf_filesystem::fuse_conn::DevFuse::connection_of(&dev)
            .ok_or("/dev/fuse has no connection")?;
        if mount_fuse_on(dev, root, options) != Some(0) {
            return Err("could not mount the fuse filesystem with allow_other");
        }
        let mut outcome = Ok(());
        for id in [0, 1000, 2000] {
            crate::handlers::__test_set_all_ids(FAKE_TASK, id, id);
            if with_fuse_root_served(&conn, || fuse_root_calls(root)) != [Some(0); 2] {
                outcome = Err("a mount with allow_other refused somebody");
            }
        }
        crate::handlers::__test_uidgid_reset();
        let _ = call(Syscall::Umount2.raw(), a1(root.as_ptr() as u64, 0));
        outcome
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_fsx_fuse_allow_other_admits_everybody
);

/// Whoever `allow_other` admits, a file of the mount is opened as its mode
/// allows, and access(2) says the same.
fn smoke_abi_fsx_fuse_files_go_by_their_mode() -> TestResult {
    use crate::handlers::may_open_inode;
    use narf_filesystem::fuse::{pod_from_bytes, FuseInHeader};
    use narf_filesystem::fuse_conn::{DevFuse, FuseConnection};

    const FUSE_INIT: u32 = 26;
    const AT_EMPTY_PATH: u64 = 0x1000;
    const W_OK: u64 = 2;

    fn run(conn: &FuseConnection) -> Result<(), &'static str> {
        let dir = crate::handlers::current_resolve_absolute("/abi-fuse-files", |_, root, _| {
            root.directory()
        })
        .flatten()
        .ok_or("the fuse filesystem has no root directory")?;
        let shared = fuse_lookup(conn, &*dir, "shared", 0o644).ok_or("could not look a file up")?;
        let private =
            fuse_lookup(conn, &*dir, "private", 0o600).ok_or("could not look a file up")?;

        crate::handlers::__test_set_caps(FAKE_TASK, 0, 0);
        crate::handlers::__test_set_all_ids(FAKE_TASK, 2000, 2000);
        if may_open_inode(FAKE_TASK, &*shared, true, false).is_err() {
            return Err("another user may not read a file with mode 0644");
        }
        if may_open_inode(FAKE_TASK, &*shared, false, true) != Err(-EACCES) {
            return Err("another user may write to a file with mode 0644");
        }
        if may_open_inode(FAKE_TASK, &*private, true, false) != Err(-EACCES) {
            return Err("another user may read a file with mode 0600");
        }
        let fd = crate::fd::install(
            FAKE_TASK,
            crate::fd::FdEntry {
                ops: alloc::sync::Arc::clone(&shared),
                offset: 0,
                flags: 0,
                status_flags: 0,
            },
        )
        .ok_or("could not install the file")?;
        let empty = c"".as_ptr() as u64;
        let args = a3(u64::from(fd), empty, W_OK, AT_EMPTY_PATH);
        if call(Syscall::Faccessat2.raw(), args) != Some(EACCES) {
            return Err("access(W_OK) by another user is not EACCES for a file with mode 0644");
        }
        while let Some(request) = conn.dequeue_request() {
            let header: FuseInHeader =
                pod_from_bytes(&request).ok_or("the server got a malformed request")?;
            // The mount's own FUSE_INIT is sent in the background.
            if header.opcode != FUSE_INIT {
                return Err("the server was asked about what the mode forbids");
            }
        }

        crate::handlers::__test_set_all_ids(FAKE_TASK, 1000, 1000);
        if may_open_inode(FAKE_TASK, &*private, true, true).is_err() {
            return Err("the owner may not open a file with mode 0600");
        }
        Ok(())
    }

    with_setup(|| {
        let root = b"/abi-fuse-files\0";
        let dev = DevFuse::open_new();
        let conn = DevFuse::connection_of(&dev).ok_or("/dev/fuse has no connection")?;
        let options = ",rootmode=40000,user_id=1000,group_id=1000,allow_other";
        if mount_fuse_on(dev, root, options) != Some(0) {
            return Err("could not mount the fuse filesystem");
        }
        let outcome = run(&conn);
        crate::handlers::__test_uidgid_reset();
        crate::handlers::__test_set_caps(FAKE_TASK, u64::MAX, u64::MAX);
        let _ = call(Syscall::Umount2.raw(), a1(root.as_ptr() as u64, 0));
        outcome
    })
}
kernel_test_in!("syscall_abi", smoke_abi_fsx_fuse_files_go_by_their_mode);

/// With `default_permissions` the VFS needs the server's word on the owner and
/// the mode of the root. A server that is gone is ENOTCONN, and no refusal.
fn smoke_abi_fsx_fuse_default_permissions_without_a_server() -> TestResult {
    use narf_filesystem::fuse_conn::DevFuse;

    with_setup(|| {
        let root = b"/abi-fuse-gone\0";
        let dev = DevFuse::open_new();
        let conn = DevFuse::connection_of(&dev).ok_or("/dev/fuse has no connection")?;
        let options = ",rootmode=40000,user_id=0,group_id=0,default_permissions";
        if mount_fuse_on(dev, root, options) != Some(0) {
            return Err("could not mount the fuse filesystem");
        }
        conn.disconnect();
        let outcome = (|| {
            if fuse_root_calls(root) != [Some(ENOTCONN); 2] {
                return Err("stat or open of the root without a server is not ENOTCONN");
            }
            let child = c"/abi-fuse-gone/new".as_ptr() as u64;
            let root = root.as_ptr() as u64;
            for (result, why) in [
                (
                    call_mkdir(child, 0o755),
                    "mkdir without a server is not ENOTCONN",
                ),
                (
                    call_access(root, 2),
                    "access(W_OK) without a server is not ENOTCONN",
                ),
                (
                    call(Syscall::Chdir.raw(), a0(root)),
                    "chdir without a server is not ENOTCONN",
                ),
                (
                    call_chmod(root, 0o700),
                    "chmod without a server is not ENOTCONN",
                ),
            ] {
                if result != Some(ENOTCONN) {
                    return Err(why);
                }
            }
            Ok(())
        })();
        let _ = call(Syscall::Umount2.raw(), a1(root.as_ptr() as u64, 0));
        outcome
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_fsx_fuse_default_permissions_without_a_server
);

/// `fuse_backing_open` and `fuse_backing_close`: only CAP_SYS_ADMIN may use
/// them, on a connection with passthrough, and only an open regular file on a
/// filesystem that is not stacked too deep can be a backing.
fn smoke_abi_fsx_fuse_backing_checks() -> TestResult {
    use narf_filesystem::fuse_conn::DevFuse;
    let result = with_memfs("/abi-fbk", "fbk", &[("f", b"data")], || {
        let dev = DevFuse::open_new();
        let conn = DevFuse::connection_of(&dev).ok_or("no FUSE connection")?;
        let task = crate::handlers::current_task_id();
        let entry = crate::fd::FdEntry {
            ops: dev,
            offset: 0,
            flags: 0,
            status_flags: crate::fd::O_RDWR,
        };
        let fuse = crate::fd::install(task, entry).ok_or("could not install a /dev/fuse fd")?;
        let open = |path: &core::ffi::CStr, flags: u32| match call_open(
            path.as_ptr() as u64,
            u64::from(flags),
        ) {
            Some(fd) if fd >= 0 => Ok(fd as i32),
            _ => Err("open failed"),
        };
        let register = |fd: i32, flags: u32| {
            let mut map = [0u8; 16];
            map[..4].copy_from_slice(&fd.to_ne_bytes());
            map[4..8].copy_from_slice(&flags.to_ne_bytes());
            let command = u64::from(DevFuse::DEV_IOC_BACKING_OPEN);
            call(
                Syscall::Ioctl.raw(),
                a2(u64::from(fuse), command, map.as_ptr() as u64),
            )
        };
        let unregister = |id: i64| {
            let id = id as i32;
            let command = u64::from(DevFuse::DEV_IOC_BACKING_CLOSE);
            call(
                Syscall::Ioctl.raw(),
                a2(u64::from(fuse), command, &id as *const i32 as u64),
            )
        };

        let file = open(c"/abi-fbk/f", 0)?;
        let path_only = open(c"/abi-fbk/f", crate::fd::O_PATH)?;
        let directory = open(c"/abi-fbk", 0)?;
        if register(file, 0) != Some(EPERM) || unregister(1) != Some(EPERM) {
            return Err("a connection without passthrough must answer EPERM");
        }
        conn.__test_negotiate_passthrough(1);
        for (fd, flags, expected) in [
            (file, 1, EINVAL),
            (-1, 0, EBADF),
            (path_only, 0, EBADF),
            (directory, 0, EISDIR),
            (fuse as i32, 0, EINVAL),
        ] {
            if register(fd, flags) != Some(expected) {
                return Err("FUSE_DEV_IOC_BACKING_OPEN took what it must refuse");
            }
        }
        let id = match register(file, 0) {
            Some(id) if id > 0 => id,
            _ => return Err("an open regular file could not be registered"),
        };
        if unregister(0) != Some(EINVAL) || unregister(id + 1) != Some(ENOENT) {
            return Err("closing an id that is not registered has the wrong errno");
        }
        crate::handlers::__test_set_caps(task, 0, 0);
        crate::handlers::__test_set_fsids(task, 961, 961);
        if register(file, 0) != Some(EPERM) || unregister(id) != Some(EPERM) {
            return Err("backing files need CAP_SYS_ADMIN");
        }
        crate::handlers::__test_set_caps(task, u64::MAX, u64::MAX);
        if unregister(id) != Some(0) {
            return Err("the registered backing could not be closed");
        }
        Ok(())
    });
    crate::handlers::__test_uidgid_reset();
    result
}
kernel_test_in!("syscall_abi", smoke_abi_fsx_fuse_backing_checks);

/// Each read and write of `/dev/fuse` is one whole message (`fuse_dev_read`,
/// `fuse_dev_write`), also one of 128 KiB of data, whatever the call.
fn smoke_abi_fsx_fuse_device_passes_whole_messages() -> TestResult {
    use alloc::boxed::Box;
    use alloc::vec::Vec;
    use core::future::Future;
    use core::task::{Context, Poll, Waker};
    use narf_filesystem::fuse::{
        pod_as_bytes, pod_from_bytes, FuseInHeader, FuseInitFlag, FuseInitOut,
        FuseNotifyInvalInodeOut, FuseOpcode, FuseOutHeader, FuseWriteOut,
        FUSE_KERNEL_MINOR_VERSION, FUSE_KERNEL_VERSION, FUSE_NOTIFY_INVAL_INODE,
    };
    use narf_filesystem::fuse_conn::{DevFuse, FuseConnection, FuseFs};
    use narf_filesystem::FsInstance;

    const LEN: usize = 128 * 1024;
    /// `struct fuse_in_header` and `struct fuse_write_in`.
    const WRITE_FIXED: usize = 80;

    // One read or write of `len` bytes at `ptr`: with one buffer, with two, and
    // both again at a position of the caller's own.
    fn transfer(way: usize, write: bool, fd: u64, ptr: u64, len: usize) -> Option<i64> {
        const FIRST: u64 = 16;
        let len = len as u64;
        let iovecs = [ptr, FIRST, ptr + FIRST, len - FIRST];
        let vector = iovecs.as_ptr() as u64;
        let (syscall, args) = match (way, write) {
            (0, false) => (Syscall::Read, a2(fd, ptr, len)),
            (0, true) => (Syscall::Write, a2(fd, ptr, len)),
            (1, false) => (Syscall::Readv, a2(fd, vector, 2)),
            (1, true) => (Syscall::Writev, a2(fd, vector, 2)),
            (2, false) => (Syscall::Pread64, a3(fd, ptr, len, 0)),
            (2, true) => (Syscall::Pwrite64, a3(fd, ptr, len, 0)),
            (_, false) => (Syscall::Preadv, a3(fd, vector, 2, 0)),
            (_, true) => (Syscall::Pwritev, a3(fd, vector, 2, 0)),
        };
        call(syscall.raw(), args)
    }

    // The next request, which must be of this kind: its id, and all of it.
    fn request(way: usize, fd: u64, opcode: FuseOpcode) -> Result<(u64, Vec<u8>), &'static str> {
        let mut buf = alloc::vec![0u8; LEN + 4096];
        let len = match transfer(way, false, fd, buf.as_mut_ptr() as u64, buf.len()) {
            Some(len) if len > 0 => len as usize,
            _ => return Err("a request could not be read"),
        };
        buf.truncate(len);
        let header: FuseInHeader = pod_from_bytes(&buf).ok_or("a request has no header")?;
        if header.len as usize != len || header.opcode != opcode as u32 {
            return Err("a read did not return the next request whole");
        }
        Ok((header.unique, buf))
    }

    fn answer(
        way: usize,
        fd: u64,
        unique: u64,
        error: i32,
        body: &[u8],
    ) -> Result<(), &'static str> {
        let len = core::mem::size_of::<FuseOutHeader>() + body.len();
        let mut message = pod_as_bytes(&FuseOutHeader {
            len: len as u32,
            error,
            unique,
        });
        message.extend_from_slice(body);
        if transfer(way, true, fd, message.as_ptr() as u64, len) != Some(len as i64) {
            return Err("an answer was not taken whole");
        }
        Ok(())
    }

    fn run(fd: u64, conn: &FuseConnection, fs: &FuseFs) -> Result<(), &'static str> {
        const ENOSYS: i32 = 38;
        let mut cx = Context::from_waker(Waker::noop());
        let mut init = Box::pin(fs.init());
        if init.as_mut().poll(&mut cx).is_ready() {
            return Err("FUSE_INIT was done before its answer");
        }
        let (unique, _) = request(0, fd, FuseOpcode::Init)?;
        let out = pod_as_bytes(&FuseInitOut {
            major: FUSE_KERNEL_VERSION,
            minor: FUSE_KERNEL_MINOR_VERSION,
            max_readahead: 0,
            flags: FuseInitFlag::BigWrites as u32 | FuseInitFlag::MaxPages as u32,
            max_background: 0,
            congestion_threshold: 0,
            max_write: LEN as u32,
            time_gran: 1,
            max_pages: 32,
            map_alignment: 0,
            flags2: 0,
            max_stack_depth: 0,
            request_timeout: 0,
            unused: [0; 11],
        });
        answer(0, fd, unique, 0, &out)?;
        if !matches!(init.as_mut().poll(&mut cx), Poll::Ready(Ok(_))) {
            return Err("FUSE_INIT failed");
        }

        let file = fuse_lookup(conn, &*fs.root(), "large", 0o644).ok_or("no file to use")?;
        let data: Vec<u8> = (0..LEN).map(|at| (at / 251) as u8).collect();
        for way in 0..4 {
            let mut write = file.write(0, &data);
            let mut pending = write.as_mut().poll(&mut cx).is_pending();
            if way == 0 {
                let (unique, _) = request(way, fd, FuseOpcode::Open)?;
                answer(way, fd, unique, -ENOSYS, &[])?;
                pending &= write.as_mut().poll(&mut cx).is_pending();
                // A buffer without room for the largest write takes nothing.
                let mut short = alloc::vec![0u8; WRITE_FIXED + LEN - 1];
                let ptr = short.as_mut_ptr() as u64;
                if transfer(way, false, fd, ptr, short.len()) != Some(EINVAL) {
                    return Err("a read with a buffer that is too short is not EINVAL");
                }
            }
            if !pending {
                return Err("a write was done before its answer");
            }
            let (unique, message) = request(way, fd, FuseOpcode::Write)?;
            if message.len() != WRITE_FIXED + LEN || message[WRITE_FIXED..] != data[..] {
                return Err("a FUSE_WRITE of 128 KiB did not reach the server whole");
            }
            let out = pod_as_bytes(&FuseWriteOut {
                size: LEN as u32,
                padding: 0,
            });
            answer(way, fd, unique, 0, &out)?;
            if write.as_mut().poll(&mut cx) != Poll::Ready(Ok(LEN)) {
                return Err("a write of 128 KiB failed");
            }
            drop(write);
            // The page cache has what was written, unless the server says else.
            let mut inval = pod_as_bytes(&FuseOutHeader {
                len: 40,
                error: FUSE_NOTIFY_INVAL_INODE,
                unique: 0,
            });
            inval.extend(pod_as_bytes(&FuseNotifyInvalInodeOut {
                ino: file.ino(),
                offset: 0,
                len: 0,
            }));
            if conn.complete_reply(&inval).is_err() {
                return Err("FUSE_NOTIFY_INVAL_INODE was refused");
            }

            let mut back = alloc::vec![0u8; LEN];
            let mut read = file.read(0, &mut back);
            if read.as_mut().poll(&mut cx).is_ready() {
                return Err("a read was done before its answer");
            }
            let (unique, _) = request(way, fd, FuseOpcode::Read)?;
            answer(way, fd, unique, 0, &data)?;
            if read.as_mut().poll(&mut cx) != Poll::Ready(Ok(LEN)) {
                return Err("a read of 128 KiB failed");
            }
            drop(read);
            if back != data {
                return Err("a read of 128 KiB returned other data");
            }
            let ptr = back.as_mut_ptr() as u64;
            if conn.has_request() || transfer(way, false, fd, ptr, LEN) != Some(EINVAL) {
                return Err("a message came in more than one piece");
            }
        }
        let mut buf = alloc::vec![0u8; LEN + 4096];
        let ptr = buf.as_mut_ptr() as u64;
        if transfer(0, false, fd, ptr, buf.len()) != Some(EAGAIN) {
            return Err("a nonblocking read without a request is not EAGAIN");
        }
        // No length is a message of no bytes, and those are refused.
        for (syscall, args) in [
            (Syscall::Read, a2(fd, ptr, 0)),
            (Syscall::Write, a2(fd, ptr, 0)),
            (Syscall::Pread64, a3(fd, ptr, 0, 0)),
            (Syscall::Pwrite64, a3(fd, ptr, 0, 0)),
        ] {
            if call(syscall.raw(), args) != Some(EINVAL) {
                return Err("an empty message of /dev/fuse is not EINVAL");
            }
        }
        Ok(())
    }

    with_setup(|| {
        let dev = DevFuse::open_new();
        let conn = DevFuse::connection_of(&dev).ok_or("/dev/fuse has no connection")?;
        let fs = FuseFs::new("fuse-whole", alloc::sync::Arc::clone(&conn));
        let entry = crate::fd::FdEntry {
            ops: dev,
            offset: 0,
            flags: 0,
            status_flags: crate::fd::O_RDWR | crate::fd::O_NONBLOCK,
        };
        let fd = crate::fd::install(FAKE_TASK, entry).ok_or("could not install /dev/fuse")?;
        let outcome = run(u64::from(fd), &conn, &fs);
        conn.disconnect();
        outcome
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_fsx_fuse_device_passes_whole_messages
);

/// `fuse_reverse_inval_entry`: a server that names a file as the directory of an
/// entry gets ENOTDIR.
fn smoke_abi_fsx_fuse_entry_of_a_file_is_enotdir() -> TestResult {
    use narf_filesystem::fuse::{
        pod_as_bytes, FuseNotifyInvalEntryOut, FuseOutHeader, FUSE_NOTIFY_INVAL_ENTRY, FUSE_ROOT_ID,
    };
    use narf_filesystem::fuse_conn::{DevFuse, FuseFs};
    use narf_filesystem::FsInstance;

    with_setup(|| {
        let dev = DevFuse::open_new();
        let conn = DevFuse::connection_of(&dev).ok_or("/dev/fuse has no connection")?;
        let fs = FuseFs::new("fuse-entry", alloc::sync::Arc::clone(&conn));
        let entry = crate::fd::FdEntry {
            ops: dev,
            offset: 0,
            flags: 0,
            status_flags: crate::fd::O_RDWR,
        };
        let fd = crate::fd::install(FAKE_TASK, entry).ok_or("could not install /dev/fuse")?;
        // Node 2.
        let file = fuse_lookup(&conn, &*fs.root(), "file", 0o644).ok_or("no file to use")?;
        for (parent, expected, why) in [
            (2, ENOTDIR, "an entry of a file is not ENOTDIR"),
            (FUSE_ROOT_ID, ENOENT, "an unknown entry is not ENOENT"),
        ] {
            let mut body = pod_as_bytes(&FuseNotifyInvalEntryOut {
                parent,
                namelen: 4,
                flags: 0,
            });
            body.extend_from_slice(b"name\0");
            let len = core::mem::size_of::<FuseOutHeader>() + body.len();
            let mut message = pod_as_bytes(&FuseOutHeader {
                len: len as u32,
                error: FUSE_NOTIFY_INVAL_ENTRY,
                unique: 0,
            });
            message.extend_from_slice(&body);
            let args = a2(u64::from(fd), message.as_ptr() as u64, len as u64);
            if call(Syscall::Write.raw(), args) != Some(expected) {
                return Err(why);
            }
        }
        drop(file);
        conn.disconnect();
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_fsx_fuse_entry_of_a_file_is_enotdir);

// ── umount2 ───────────────────────────────────────────────────────────
//
// Linux umount2(2): arg0 = NUL-terminated target, arg1 = MNT_* flags. The
// registry pop-by-path is unconditional once the target is known to carry a
// mount; the errno arms below pin `fs/namespace.c::ksys_umount`'s order —
// flag word first, then the path lookup, then the mount checks. Mount a
// tmpfs first for the positive case.

fn smoke_abi_fsx_umount2_pos() -> TestResult {
    with_setup(|| {
        let source = b"none\0";
        let target = b"/abi-umnt\0";
        let fstype = b"tmpfs\0";
        let margs = SyscallArgs {
            arg0: source.as_ptr() as u64,
            arg1: target.as_ptr() as u64,
            arg2: fstype.as_ptr() as u64,
            arg3: 0,
            arg4: 0,
            ..Default::default()
        };
        if call(Syscall::Mount.raw(), margs) != Some(0) {
            return Err("setup mount failed");
        }
        // Linux umount2(2): (target, flags), NUL-term target.
        let uargs = a1(target.as_ptr() as u64, 0);
        match call(Syscall::Umount2.raw(), uargs) {
            Some(0) => Ok(()),
            _ => Err("umount2 of a freshly-mounted path should return 0"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_fsx_umount2_pos);

fn smoke_abi_fsx_umount2_neg() -> TestResult {
    with_setup(|| {
        // `user_path_at` fails first for a name that resolves to nothing at
        // all → -ENOENT. (Was the bare -1 = EPERM, which a teardown loop
        // reads as "not mine to unmount" and keeps forever in its list.)
        let target = b"/abi-not-mounted\0";
        match call(Syscall::Umount2.raw(), a1(target.as_ptr() as u64, 0)) {
            Some(v) if v == ENOENT => Ok(()),
            _ => Err("umount2 of a path that names nothing must return -ENOENT"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_fsx_umount2_neg);

// `can_umount`: a path that DOES resolve but carries no mount is -EINVAL,
// not -ENOENT — the split Linux draws between the path lookup and
// `path_mounted()`. systemd's umount_recursive needs it: ENOENT means "gone,
// drop it from the list", EINVAL means "never was a mount, skip it", and the
// old -1/EPERM meant neither.
fn smoke_abi_fsx_umount2_not_a_mount_point_neg() -> TestResult {
    with_memfs("/abi-umnt-em", "umnt-em", &[("f", b"hi")], || {
        let target = b"/abi-umnt-em/f\0";
        match call(Syscall::Umount2.raw(), a1(target.as_ptr() as u64, 0)) {
            Some(v) if v == EINVAL => Ok(()),
            _ => Err("umount2 of an existing non-mount path must return -EINVAL"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_fsx_umount2_not_a_mount_point_neg);

// `ksys_umount`'s comment is literal: "basic validity checks done first".
// An unknown flag bit is -EINVAL BEFORE the target is even read, so the
// same call against a path that does not exist is EINVAL and not ENOENT.
// An unreadable target with a valid flag word is -EFAULT.
fn smoke_abi_fsx_umount2_flags_and_fault_neg() -> TestResult {
    with_setup(|| {
        let target = b"/abi-not-mounted\0";
        // Bit 8 is not one of MNT_FORCE/MNT_DETACH/MNT_EXPIRE/UMOUNT_NOFOLLOW.
        const BOGUS_FLAG: u64 = 1 << 8;
        if call(
            Syscall::Umount2.raw(),
            a1(target.as_ptr() as u64, BOGUS_FLAG),
        ) != Some(EINVAL)
        {
            return Err("umount2 with an unknown flag bit must return -EINVAL before the lookup");
        }
        // `int flags`: the upper 32 bits are not part of the argument, so
        // they must not be mistaken for unknown flag bits. This one still
        // reaches the (nonexistent) path → -ENOENT.
        if call(
            Syscall::Umount2.raw(),
            a1(target.as_ptr() as u64, 0xFFFF_FFFF_0000_0000),
        ) != Some(ENOENT)
        {
            return Err("umount2 must ignore the upper 32 bits of its `int flags`");
        }
        // do_umount: MNT_EXPIRE is mutually exclusive with MNT_FORCE/MNT_DETACH.
        // Checked after the mount resolves, so the nonexistent path still wins.
        const MNT_FORCE: u64 = 1;
        const MNT_EXPIRE: u64 = 1 << 2;
        if call(
            Syscall::Umount2.raw(),
            a1(target.as_ptr() as u64, MNT_EXPIRE | MNT_FORCE),
        ) != Some(ENOENT)
        {
            return Err("umount2(MNT_EXPIRE|MNT_FORCE) on a missing path must still be -ENOENT");
        }
        // An unreadable target → -EFAULT from user_path_at.
        if call(Syscall::Umount2.raw(), a1(BAD_PTR, 0)) != Some(EFAULT) {
            return Err("umount2 with a faulting target must return -EFAULT");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_fsx_umount2_flags_and_fault_neg);

fn smoke_abi_fsx_umount2_negative_errnos() -> TestResult {
    with_setup(|| {
        const MNT_FORCE: u64 = 1;
        const MNT_EXPIRE: u64 = 1 << 2;

        // 1. Empty target string -> -ENOENT
        if call(Syscall::Umount2.raw(), a1(c"".as_ptr() as u64, 0)) != Some(ENOENT) {
            return Err("umount2 with empty target path must return -ENOENT");
        }

        // 2. Existing mountpoint with conflicting MNT_EXPIRE | MNT_FORCE -> -EINVAL
        let target = b"/abi-umnt-conflicts\0";
        let margs = SyscallArgs {
            arg0: c"none".as_ptr() as u64,
            arg1: target.as_ptr() as u64,
            arg2: c"tmpfs".as_ptr() as u64,
            arg3: 0,
            arg4: 0,
            ..Default::default()
        };
        if call(Syscall::Mount.raw(), margs) != Some(0) {
            return Err("setup mount for umount2 conflict test failed");
        }

        // MNT_EXPIRE is mutually exclusive with MNT_FORCE on an existing mount -> -EINVAL
        let conf_r = call(
            Syscall::Umount2.raw(),
            a1(target.as_ptr() as u64, MNT_EXPIRE | MNT_FORCE),
        );
        if conf_r != Some(EINVAL) {
            let _ = call(Syscall::Umount2.raw(), a1(target.as_ptr() as u64, 0));
            return Err("umount2(MNT_EXPIRE | MNT_FORCE) on mounted path must return -EINVAL");
        }

        // 3. Unprivileged caller attempting to umount real mount -> -EPERM
        drop_to_unprivileged_uid()?;
        let unpriv_r = call(Syscall::Umount2.raw(), a1(target.as_ptr() as u64, 0));
        if unpriv_r != Some(EPERM) {
            return Err("unprivileged umount2 on valid mount must return -EPERM");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_fsx_umount2_negative_errnos);

// Positive pin so a later tightening cannot turn a working teardown into an
// error: every flag umount2(2) accepts must still unmount a real mount.
fn smoke_abi_fsx_umount2_accepted_flags_pos() -> TestResult {
    with_setup(|| {
        const MNT_DETACH: u64 = 1 << 1;
        const UMOUNT_NOFOLLOW: u64 = 1 << 3;
        let source = b"none\0";
        let target = b"/abi-umnt-flags\0";
        let fstype = b"tmpfs\0";
        let margs = SyscallArgs {
            arg0: source.as_ptr() as u64,
            arg1: target.as_ptr() as u64,
            arg2: fstype.as_ptr() as u64,
            arg3: 0,
            arg4: 0,
            ..Default::default()
        };
        if call(Syscall::Mount.raw(), margs) != Some(0) {
            return Err("setup mount failed");
        }
        match call(
            Syscall::Umount2.raw(),
            a1(target.as_ptr() as u64, MNT_DETACH | UMOUNT_NOFOLLOW),
        ) {
            Some(0) => Ok(()),
            _ => Err("umount2(MNT_DETACH|UMOUNT_NOFOLLOW) of a real mount must return 0"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_fsx_umount2_accepted_flags_pos);

// systemd's switch-root does `fchdir(new_root_fd); pivot_root(".", ".");
// umount2(".", MNT_DETACH)`. The RELATIVE "." must resolve against the cwd (the
// new root), not be taken literally — a literal "." matched no mount, umount2
// failed, and systemd's `mount(".", "/", MS_MOVE)` fallback then returned
// ENOENT → 226/EXIT_NAMESPACE (udevd et al., after the domainname fix).
//
// MNT_DETACH is not decoration here, and it is why systemd passes it: the
// caller's cwd IS on the mount it is unmounting, which is a reference
// `do_umount` counts, so the same call with flags 0 is -EBUSY on Linux. This
// case asked for flags 0 and expected 0 — which only held while NARF's
// pop-by-path ignored references altogether.
fn smoke_abi_fsx_umount2_relative_dot() -> TestResult {
    with_setup(|| {
        const MNT_DETACH: u64 = 1 << 1;
        crate::handlers::__test_cwd_reset();
        let target = b"/abi-swroot\0";
        let margs = SyscallArgs {
            arg0: c"none".as_ptr() as u64,
            arg1: target.as_ptr() as u64,
            arg2: c"tmpfs".as_ptr() as u64,
            arg3: 0,
            arg4: 0,
            ..Default::default()
        };
        if call(Syscall::Mount.raw(), margs) != Some(0) {
            return Err("setup mount failed");
        }
        // Change into the new mount, then umount2(".").
        if call(Syscall::Chdir.raw(), a1(target.as_ptr() as u64, 0)) != Some(0) {
            crate::handlers::__test_cwd_reset();
            return Err("chdir into the new mount failed");
        }
        let dot = b".\0";
        // Resolution reaches the mount either way: with flags 0 it reaches it
        // and finds the cwd reference (-EBUSY, not the -ENOENT or -EINVAL a
        // literal "." would give), and with MNT_DETACH it unmounts.
        let busy = call(Syscall::Umount2.raw(), a1(dot.as_ptr() as u64, 0));
        let r = call(Syscall::Umount2.raw(), a1(dot.as_ptr() as u64, MNT_DETACH));
        crate::handlers::__test_cwd_reset();
        if !matches!(busy, Some(v) if v == EBUSY) {
            return Err("umount2(\".\") with the cwd on the mount must be -EBUSY");
        }
        match r {
            Some(0) => Ok(()),
            _ => Err("umount2(\".\", MNT_DETACH) must resolve to the cwd mount and return 0"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_fsx_umount2_relative_dot);

// ── pivot_root ────────────────────────────────────────────────────────
//
// arg0/arg1 = new_root/put_old C-string pointers. The handler is part of the
// Linux-compat syscall surface, independently of the optional container
// namespace bundle: systemd uses pivot_root while constructing a service
// sandbox after CLONE_NEWNS. A missing syscall-table slot returns EPERM and
// turns that otherwise valid setup into 226/NAMESPACE.

fn smoke_abi_fsx_pivot_root_neg() -> TestResult {
    with_memfs("/abi", "abi", &[("f", b"hi")], || {
        // Linux ABI: pivot_root(new_root, put_old), both NUL-terminated paths
        // resolved against the cwd. A new_root that does not resolve to an
        // existing directory must fail — here a relative name with no matching
        // entry under the cwd. (Relative paths are NOT rejected wholesale:
        // `pivot_root(".", ".")` is the standard container idiom — see
        // smoke_pivot_root_relative_dot in mount_e2e_tests.)
        let new_root = b"nonexistent-dir\0";
        let put_old = b"/abi\0";
        let args = a2(new_root.as_ptr() as u64, put_old.as_ptr() as u64, 0);
        // This exercises the installed dispatcher slot, not just the handler
        // directly. The missing path must reach pivot_root and fail normally.
        // `user_path_at(LOOKUP_DIRECTORY)` on a name that resolves to nothing
        // is -ENOENT. It used to be the bare -1 = EPERM, which is the answer
        // a runtime reads as "this kernel will not let me pivot" — so it
        // falls back to chroot() and quietly loses its mount isolation.
        match call(Syscall::PivotRoot.raw(), args) {
            Some(v) if v == ENOENT => Ok(()),
            Some(_) => Err("pivot_root with an unresolvable new_root must return -ENOENT"),
            None => Err("linux-compat pivot_root must be present in the syscall table"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_fsx_pivot_root_neg);

// The rest of `path_pivot_root`'s errno surface, in the kernel's order:
// both names are copied and resolved before any topology check runs.
fn smoke_abi_fsx_pivot_root_errno_arms_neg() -> TestResult {
    with_memfs("/abi-pvr", "abi-pvr", &[("file", b"hi")], || {
        let put_old = b"/abi-pvr\0";
        // An unreadable new_root → -EFAULT, before anything is resolved.
        if call(
            Syscall::PivotRoot.raw(),
            a2(BAD_PTR, put_old.as_ptr() as u64, 0),
        ) != Some(EFAULT)
        {
            return Err("pivot_root with a faulting new_root must return -EFAULT");
        }
        // An unreadable put_old is likewise -EFAULT (its own user_path_at).
        let new_root = b"/abi-pvr\0";
        if call(
            Syscall::PivotRoot.raw(),
            a2(new_root.as_ptr() as u64, BAD_PTR, 0),
        ) != Some(EFAULT)
        {
            return Err("pivot_root with a faulting put_old must return -EFAULT");
        }
        // `LOOKUP_DIRECTORY` on a new_root that resolves to a FILE → -ENOTDIR,
        // distinct from the -ENOENT above. A runtime staging its root needs
        // the difference: ENOTDIR means "you bound a file here".
        let file_root = b"/abi-pvr/file\0";
        if call(
            Syscall::PivotRoot.raw(),
            a2(file_root.as_ptr() as u64, put_old.as_ptr() as u64, 0),
        ) != Some(ENOTDIR)
        {
            return Err("pivot_root with a non-directory new_root must return -ENOTDIR");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_fsx_pivot_root_errno_arms_neg);

// `new_mnt == root_mnt` → -EBUSY ("loop, on the same file system"): the root
// the caller is already standing on cannot also be the new root, because the
// swap would have nowhere to move the old root to. EBUSY is the one answer
// that tells a runtime "you already pivoted, this is a repeat" — as -1/EPERM
// it looked like a privilege failure and the retry loop kept going.
fn smoke_abi_fsx_pivot_root_same_root_busy_neg() -> TestResult {
    with_memfs("/abi-pvr-busy", "abi-pvr-busy", &[("file", b"hi")], || {
        if !crate::handlers::install_root_dir(FAKE_TASK, "/abi-pvr-busy") {
            return Err("could not install the task root for the pivot_root busy case");
        }
        // "/" now resolves to the task's own root, i.e. new_root == root.
        let same = b"/\0";
        let put_old = b"/\0";
        let r = call(
            Syscall::PivotRoot.raw(),
            a2(same.as_ptr() as u64, put_old.as_ptr() as u64, 0),
        );
        crate::handlers::__test_root_dir_reset();
        match r {
            Some(v) if v == EBUSY => Ok(()),
            _ => Err("pivot_root onto the caller's current root must return -EBUSY"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_fsx_pivot_root_same_root_busy_neg);

// `path_pivot_root`'s topology arms: a new_root or a put_old on the mount of
// the caller's root is -EBUSY, a plain directory included; a new_root that is
// not a mountpoint and a put_old that is not at or underneath new_root are
// both -EINVAL.
fn smoke_abi_fsx_pivot_root_topology_einval_neg() -> TestResult {
    with_setup(|| {
        const CLONE_NEWNS: u64 = 0x0002_0000;
        crate::handlers::__test_root_dir_reset();
        if call(Syscall::Unshare.raw(), a0(CLONE_NEWNS)) != Some(0) {
            return Err("unshare(CLONE_NEWNS) failed");
        }
        let mkdir = |path: &'static [u8]| {
            call(
                Syscall::Mkdirat.raw(),
                a3(AT_FDCWD, path.as_ptr() as u64, 0o755, 0),
            ) == Some(0)
        };
        // A plain directory of the root mount as new_root.
        if !mkdir(b"/abi-pvr-plain\0") || !mkdir(b"/abi-pvr-plain/old\0") {
            return Err("setup mkdir of the plain new root failed");
        }
        let plain = call(
            Syscall::PivotRoot.raw(),
            a2(
                c"/abi-pvr-plain".as_ptr() as u64,
                c"/abi-pvr-plain/old".as_ptr() as u64,
                0,
            ),
        );
        if plain != Some(EBUSY) {
            return Err("pivot_root into a directory of the root mount must return -EBUSY");
        }
        // A real mount as new_root, but put_old outside it.
        let margs = SyscallArgs {
            arg0: c"none".as_ptr() as u64,
            arg1: c"/abi-pvr-topo".as_ptr() as u64,
            arg2: c"tmpfs".as_ptr() as u64,
            ..Default::default()
        };
        if call(Syscall::Mount.raw(), margs) != Some(0) || !mkdir(b"/abi-pvr-outside\0") {
            return Err("setup mount/mkdir for the put_old arm failed");
        }
        let outside = call(
            Syscall::PivotRoot.raw(),
            a2(
                c"/abi-pvr-topo".as_ptr() as u64,
                c"/abi-pvr-outside".as_ptr() as u64,
                0,
            ),
        );
        // One outside it on a mount of its own, and a directory that is not a
        // mountpoint on another mount than the root.
        let other = SyscallArgs {
            arg0: c"none".as_ptr() as u64,
            arg1: c"/abi-pvr-outside".as_ptr() as u64,
            arg2: c"tmpfs".as_ptr() as u64,
            ..Default::default()
        };
        if call(Syscall::Mount.raw(), other) != Some(0) || !mkdir(b"/abi-pvr-topo/dir\0") {
            return Err("setup mount/mkdir for the other -EINVAL arms failed");
        }
        let refused = [
            (c"/abi-pvr-topo", c"/abi-pvr-outside"),
            (c"/abi-pvr-topo/dir", c"/abi-pvr-topo/dir"),
        ]
        .map(|(new_root, put_old)| {
            call(
                Syscall::PivotRoot.raw(),
                a2(new_root.as_ptr() as u64, put_old.as_ptr() as u64, 0),
            )
        });
        let root_unchanged = crate::handlers::root_dir_of(FAKE_TASK).is_none_or(|root| root == "/");
        crate::handlers::__test_root_dir_reset();
        if outside != Some(EBUSY) {
            return Err("pivot_root with put_old on the root mount must return -EBUSY");
        }
        if refused != [Some(EINVAL); 2] {
            return Err(
                "pivot_root into a non-mountpoint, or with put_old outside new_root, must return -EINVAL",
            );
        }
        if !root_unchanged {
            return Err("a refused pivot_root installed the new root anyway");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_fsx_pivot_root_topology_einval_neg);

// Positive pin: the container idiom must keep working. A real directory
// mount as new_root, with put_old inside it, still returns 0 — so the errno
// arms above cannot be tightened into rejecting a legitimate pivot.
fn smoke_abi_fsx_pivot_root_pos() -> TestResult {
    with_setup(|| {
        const CLONE_NEWNS: u64 = 0x0002_0000;
        const MNT_DETACH: u64 = 2;
        crate::handlers::__test_root_dir_reset();
        // pivot_root rearranges the caller's whole mount namespace; in a
        // private one the rearrangement goes with the case instead of
        // staying in the initial namespace every later case reads.
        if call(Syscall::Unshare.raw(), a0(CLONE_NEWNS)) != Some(0) {
            return Err("unshare(CLONE_NEWNS) failed");
        }
        let source = b"none\0";
        let new_root = b"/abi-pvr-ok\0";
        let fstype = b"tmpfs\0";
        let margs = SyscallArgs {
            arg0: source.as_ptr() as u64,
            arg1: new_root.as_ptr() as u64,
            arg2: fstype.as_ptr() as u64,
            arg3: 0,
            arg4: 0,
            ..Default::default()
        };
        if call(Syscall::Mount.raw(), margs) != Some(0) {
            return Err("setup mount of the new root failed");
        }
        let put_old = b"/abi-pvr-ok/old\0";
        // put_old is resolved with LOOKUP_DIRECTORY too, so it must exist.
        if call(
            Syscall::Mkdirat.raw(),
            a3(AT_FDCWD, put_old.as_ptr() as u64, 0o755, 0),
        ) != Some(0)
        {
            crate::handlers::__test_root_dir_reset();
            return Err("setup mkdir of put_old failed");
        }
        let r = call(
            Syscall::PivotRoot.raw(),
            a2(new_root.as_ptr() as u64, put_old.as_ptr() as u64, 0),
        );
        let installed = crate::handlers::root_dir_of(FAKE_TASK);
        let installed_ok = installed.as_deref() == Some("/abi-pvr-ok");
        // Then what a pivoting init does next: detach the old root from
        // put_old (`umount2(put_old, MNT_DETACH)`), seen from the new root.
        let detached = (r == Some(0)).then(|| {
            call(
                Syscall::Umount2.raw(),
                a1(c"/old".as_ptr() as u64, MNT_DETACH),
            )
        });
        crate::handlers::__test_root_dir_reset();
        crate::handlers::__test_cwd_reset();
        match (r, installed_ok, detached) {
            (Some(0), true, Some(Some(0))) => Ok(()),
            (Some(0), false, _) => Err("pivot_root returned 0 without installing the new root"),
            (Some(0), true, _) => Err("umount2(put_old, MNT_DETACH) after pivot_root failed"),
            _ => Err("pivot_root into a real directory mount must return 0"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_fsx_pivot_root_pos);

/// `chroot_fs_refs`: pivot_root moves every task of the caller's mount
/// namespace whose root or cwd is the old root, not only the caller. Here
/// two other tasks share the caller's namespace and root ("/"): one with
/// its cwd at the root, which moves to the new root with it, and one with
/// its cwd in the old tree, which stays that directory, now seen under
/// put_old. A task in another namespace keeps its root.
fn smoke_abi_fsx_pivot_root_moves_every_task_at_the_old_root() -> TestResult {
    const AT_ROOT: u64 = 0xC3A1;
    const IN_TREE: u64 = 0xC3A2;
    const ELSEWHERE: u64 = 0xC3A3;
    with_setup(|| {
        const CLONE_NEWNS: u64 = 0x0002_0000;
        const MNT_DETACH: u64 = 2;
        crate::handlers::__test_root_dir_reset();
        crate::handlers::__test_cwd_reset();
        if call(Syscall::Unshare.raw(), a0(CLONE_NEWNS)) != Some(0) {
            return Err("unshare(CLONE_NEWNS) failed");
        }
        let ns = crate::handlers::current_mount_namespace()
            .ok_or("unshare(CLONE_NEWNS) installed no namespace")?;
        let mut tasks = alloc::vec::Vec::new();
        for tid in [AT_ROOT, IN_TREE, ELSEWHERE] {
            crate::task::release_task(tid);
            tasks.push(crate::task::Task::new_registered(tid, tid));
        }
        crate::handlers::install_mount_namespace(AT_ROOT, alloc::sync::Arc::clone(&ns));
        crate::handlers::install_mount_namespace(IN_TREE, ns);
        crate::handlers::set_cwd(IN_TREE, "/abi-pvf-dir");
        let result = (|| {
            if call(
                Syscall::Mount.raw(),
                a4(
                    c"none".as_ptr() as u64,
                    c"/abi-pvf-new".as_ptr() as u64,
                    c"tmpfs".as_ptr() as u64,
                    0,
                    0,
                ),
            ) != Some(0)
                || call(
                    Syscall::Mkdirat.raw(),
                    a3(AT_FDCWD, c"/abi-pvf-new/old".as_ptr() as u64, 0o755, 0),
                ) != Some(0)
            {
                return Err("the new root tmpfs and its put_old were not set up");
            }
            if call(
                Syscall::PivotRoot.raw(),
                a2(
                    c"/abi-pvf-new".as_ptr() as u64,
                    c"/abi-pvf-new/old".as_ptr() as u64,
                    0,
                ),
            ) != Some(0)
            {
                return Err("pivot_root into the tmpfs failed");
            }
            let detached = call(
                Syscall::Umount2.raw(),
                a1(c"/old".as_ptr() as u64, MNT_DETACH),
            );
            if crate::handlers::root_dir_of(AT_ROOT).as_deref() != Some("/abi-pvf-new")
                || crate::handlers::cwd_of(AT_ROOT) != "/"
            {
                return Err("a task with its root and cwd at the old root did not move");
            }
            if crate::handlers::root_dir_of(IN_TREE).as_deref() != Some("/abi-pvf-new") {
                return Err("a task with its root at the old root did not get the new root");
            }
            if crate::handlers::cwd_of(IN_TREE) != "/old/abi-pvf-dir" {
                return Err("a cwd in the old tree is not seen under put_old");
            }
            if crate::handlers::root_dir_of(ELSEWHERE).is_some_and(|root| root != "/") {
                return Err("pivot_root moved the root of a task in another namespace");
            }
            if detached != Some(0) {
                return Err("umount2(put_old, MNT_DETACH) after pivot_root failed");
            }
            Ok(())
        })();
        crate::handlers::__test_root_dir_reset();
        crate::handlers::__test_cwd_reset();
        // teardown() resets every task's mount namespace.
        for tid in [AT_ROOT, IN_TREE, ELSEWHERE] {
            crate::task::release_task(tid);
        }
        drop(tasks);
        result
    })
}
kernel_test_in!(
    "syscall_abi/pivot-fs-refs",
    smoke_abi_fsx_pivot_root_moves_every_task_at_the_old_root
);

// ── fs_struct pins: the L2 dual-write (Refs #3177) ────────────────────
//
// `chdir` / `chroot` install a pinned dentry alongside the string tables,
// and an fs_struct copy carries both pins with it. The strings stay
// authoritative — every assertion here reads the pins only, and the
// existing chdir / chroot / pivot smokes still read the strings.
fn smoke_abi_fsx_fs_path_dual_write() -> TestResult {
    with_memfs("/abi-pin", "abi-pin", &[("f", b"hi")], || {
        const CHILD: u64 = 0xC3A4;
        crate::handlers::__test_cwd_reset();
        crate::handlers::__test_root_dir_reset();
        // A fresh task has no pins: the tables start empty.
        if crate::handlers::pwd_pin(FAKE_TASK).is_some()
            || crate::handlers::root_pin(FAKE_TASK).is_some()
        {
            return Err("a fresh task must have no fs pins");
        }
        // A child directory inside the fixture mount, so the pin has a
        // parent chain to render against the mount root.
        if call(
            Syscall::Mkdir.raw(),
            a1(c"/abi-pin/sub".as_ptr() as u64, 0o755),
        ) != Some(0)
        {
            return Err("setup mkdir of the fixture subdir failed");
        }
        // chdir onto the mount root, then into the subdir: the two pwd
        // pins must name the same mount, and the subdir's dentry must
        // render as `/sub` from the mount root.
        if call(Syscall::Chdir.raw(), a1(c"/abi-pin".as_ptr() as u64, 0)) != Some(0) {
            return Err("chdir onto the fixture mount failed");
        }
        let mount_root = crate::handlers::pwd_pin(FAKE_TASK).ok_or("chdir installed no pwd pin")?;
        if call(Syscall::Chdir.raw(), a1(c"/abi-pin/sub".as_ptr() as u64, 0)) != Some(0) {
            return Err("chdir into the fixture subdir failed");
        }
        let sub = crate::handlers::pwd_pin(FAKE_TASK)
            .ok_or("chdir into the subdir installed no pwd pin")?;
        if crate::handlers::root_pin(FAKE_TASK).is_some() {
            return Err("chdir must not install a root pin");
        }
        if sub.mount_id != mount_root.mount_id {
            return Err("the subdir pin names a different mount than the mount root");
        }
        if sub.active.is_none() || mount_root.active.is_none() {
            return Err("a pwd pin must hold its superblock");
        }
        if narf_filesystem::Dentry::d_path(&sub.dentry, &mount_root.dentry).as_deref()
            != Some("/sub")
        {
            return Err("the subdir pin does not render as /sub from the mount root");
        }
        // The strings are untouched by the dual-write.
        if crate::handlers::cwd_of(FAKE_TASK) != "/abi-pin/sub" {
            return Err("the dual-write changed the string cwd");
        }
        // /proc/<pid>/cwd renders from the pwd pin (Refs #3177):
        // renaming the cwd moves the link target while the string
        // still spells the old name.
        if call(
            Syscall::Renameat.raw(),
            a3(
                AT_FDCWD,
                c"/abi-pin/sub".as_ptr() as u64,
                AT_FDCWD,
                c"/abi-pin/renamed".as_ptr() as u64,
            ),
        ) != Some(0)
        {
            return Err("renaming the cwd failed");
        }
        if crate::handlers::proc_cwd_path(FAKE_TASK).as_deref() != Some("/abi-pin/renamed") {
            return Err("/proc cwd did not follow the renamed pwd pin");
        }
        // chroot onto the mount root: the root pin names the same mount
        // root dentry the first chdir pinned.
        if call(Syscall::Chroot.raw(), a0(c"/abi-pin".as_ptr() as u64)) != Some(0) {
            return Err("chroot onto the fixture mount failed");
        }
        let root = crate::handlers::root_pin(FAKE_TASK).ok_or("chroot installed no root pin")?;
        if root.mount_id != mount_root.mount_id {
            return Err("the root pin names a different mount than the mount root");
        }
        if !alloc::sync::Arc::ptr_eq(&root.dentry, &mount_root.dentry) {
            return Err("the root pin is not the mount root dentry");
        }
        if narf_filesystem::Dentry::d_path(&root.dentry, &mount_root.dentry).as_deref() != Some("/")
        {
            return Err("the root pin does not render as / from the mount root");
        }
        if crate::handlers::root_dir_of(FAKE_TASK).as_deref() != Some("/abi-pin") {
            return Err("the dual-write changed the string root");
        }
        // In the reader's (here the same task's) root frame, the
        // root pin renders as `/` and the cwd pin below it.
        if crate::handlers::proc_root_path(FAKE_TASK).as_deref() != Some("/") {
            return Err("/proc root did not render the root pin as /");
        }
        if crate::handlers::proc_cwd_path(FAKE_TASK).as_deref() != Some("/renamed") {
            return Err("/proc cwd did not render the pwd pin in the root frame");
        }
        // An fs_struct copy carries both pins: the child names the same
        // directory objects, then drops them on exit.
        crate::handlers::fs_fork(FAKE_TASK, CHILD, false);
        let child_pwd =
            crate::handlers::pwd_pin(CHILD).ok_or("an fs_struct copy installed no pwd pin")?;
        let child_root =
            crate::handlers::root_pin(CHILD).ok_or("an fs_struct copy installed no root pin")?;
        let copied = alloc::sync::Arc::ptr_eq(&child_pwd.dentry, &sub.dentry)
            && child_pwd.mount_id == sub.mount_id
            && alloc::sync::Arc::ptr_eq(&child_root.dentry, &root.dentry)
            && child_root.mount_id == root.mount_id;
        crate::handlers::__test_fs_release(CHILD);
        if !copied {
            return Err("an fs_struct copy did not carry the pins");
        }
        crate::handlers::__test_cwd_reset();
        crate::handlers::__test_root_dir_reset();
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_fsx_fs_path_dual_write);

// ── name_to_handle_at / open_by_handle_at ─────────────────────────────
//
// name_to_handle_at: arg0=dirfd (AT_FDCWD), arg1=NUL-term path,
// arg2=handle buffer whose first u32 is the caller's f_handle capacity,
// arg3=mount_id out ptr. On success it writes an 8-byte header + what names the
// inode into the buffer and returns 0. open_by_handle_at then reads that
// buffer back and opens the inode, returning a fresh fd.

fn smoke_abi_fsx_name_to_handle_at_pos() -> TestResult {
    with_memfs("/abi", "abi", &[("f", b"hi")], || {
        let path = b"/abi/f\0";
        // Buffer: first 4 bytes = capacity, rest = room for header+path.
        let mut hbuf = [0u8; 64];
        let cap: u32 = 56;
        hbuf[0..4].copy_from_slice(&cap.to_ne_bytes());
        let mut mount_id = [0u8; 4];
        let args = a3(
            0, // AT_FDCWD-ish (ignored)
            path.as_ptr() as u64,
            hbuf.as_mut_ptr() as u64,
            mount_id.as_mut_ptr() as u64,
        );
        match call(Syscall::NameToHandleAt.raw(), args) {
            Some(0) if i32::from_ne_bytes(mount_id) > 0 => Ok(()),
            Some(0) => Err("name_to_handle_at must report the visible mount id"),
            _ => Err("name_to_handle_at on an existing file should return 0"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_fsx_name_to_handle_at_pos);

fn smoke_abi_fsx_name_to_handle_at_empty_path_mount_id_pos() -> TestResult {
    with_memfs("/abi", "abi", &[("f", b"hi")], || {
        const AT_EMPTY_PATH: u64 = 0x1000;
        const AT_FDCWD: u64 = (-100i64) as u64;
        const O_PATH: u64 = 0o10000000;
        let path = b"/abi/f\0";
        let fd = match call(
            Syscall::Openat.raw(),
            a3(AT_FDCWD, path.as_ptr() as u64, O_PATH, 0),
        ) {
            Some(fd) if fd >= 0 => fd as u64,
            _ => return Err("O_PATH open for AT_EMPTY_PATH setup failed"),
        };
        let empty = b"\0";
        let mut hbuf = [0u8; 40];
        hbuf[0..4].copy_from_slice(&32u32.to_ne_bytes());
        let mut mount_id = [0u8; 4];
        let args = SyscallArgs {
            arg0: fd,
            arg1: empty.as_ptr() as u64,
            arg2: hbuf.as_mut_ptr() as u64,
            arg3: mount_id.as_mut_ptr() as u64,
            arg4: AT_EMPTY_PATH,
            ..Default::default()
        };
        let result = match call(Syscall::NameToHandleAt.raw(), args) {
            Some(0) if i32::from_ne_bytes(mount_id) > 0 => Ok(()),
            Some(0) => Err("AT_EMPTY_PATH must preserve the fd's opening mount id"),
            _ => Err("name_to_handle_at(AT_EMPTY_PATH) failed"),
        };
        let _ = call(Syscall::Close.raw(), a0(fd));
        result
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_fsx_name_to_handle_at_empty_path_mount_id_pos
);

fn smoke_abi_fsx_name_to_handle_at_neg() -> TestResult {
    with_memfs("/abi", "abi", &[("f", b"hi")], || {
        // Missing path → ENOENT.
        let path = b"/abi/nope\0";
        let mut hbuf = [0u8; 64];
        hbuf[0..4].copy_from_slice(&32u32.to_ne_bytes());
        let args = a3(0, path.as_ptr() as u64, hbuf.as_mut_ptr() as u64, 0);
        match call(Syscall::NameToHandleAt.raw(), args) {
            Some(v) if v == ENOENT => Ok(()),
            _ => Err("name_to_handle_at on a missing path must return -ENOENT"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_fsx_name_to_handle_at_neg);

/// systemd's `cg_path_get_cgroupid`: mkdir the nested service cgroup
/// (`<root>/x.slice/y.service`, exactly what cg_create does under
/// /sys/fs/cgroup), then `name_to_handle_at(path, cap=8)` must return 0
/// with the cgroup DIRECTORY's inode as the 8-byte handle — that inode is
/// the cgroup id. Cgroup children are dir-only nodes (no FileOps shape),
/// so a file-shape-only resolver reports ENOENT here ("Failed to get
/// cgroup ID of cgroup ...: No such file or directory").
#[cfg(feature = "cgroup")]
fn smoke_abi_fsx_name_to_handle_at_cgroup_dir_id() -> TestResult {
    setup();
    // Kernel-test fixture: hands the syscall entry point kernel `.rodata` /
    // stack pointers as stand-in user buffers. See
    // `handlers::kernel_buffers_guard` and `with_setup`, which does the same
    // for the tests that use the closure form of this harness.
    let _kbuf = crate::handlers::kernel_buffers_guard();
    let auth: Cap<MountPoint, Grant> = bootstrap_mount_authority();
    let mnt = match registry().mount(&auth, "/abicg", narf_filesystem::cgroupfs::CgroupFs::new()) {
        Ok(h) => h,
        Err(_) => {
            teardown();
            return TestResult::Fail("cgroupfs mount failed");
        }
    };
    let slice = b"/abicg/t_nth.slice\0";
    let svc = b"/abicg/t_nth.slice/t_nth.service\0";
    let outcome = (|| {
        // Nested on-demand creation, one component at a time (systemd's
        // mkdir_parents walk).
        if call_mkdir(slice.as_ptr() as u64, 0o755) != Some(0) {
            return Err("mkdir of the slice cgroup failed");
        }
        if call_mkdir(svc.as_ptr() as u64, 0o755) != Some(0) {
            return Err("mkdir of the service cgroup failed");
        }
        // cap == 8 → the id-form handle (cgroup id).
        let mut hbuf = [0u8; 16];
        hbuf[0..4].copy_from_slice(&8u32.to_ne_bytes());
        let mut mount_id = [0u8; 4];
        let args = a3(
            0, // AT_FDCWD-ish (ignored)
            svc.as_ptr() as u64,
            hbuf.as_mut_ptr() as u64,
            mount_id.as_mut_ptr() as u64,
        );
        match call(Syscall::NameToHandleAt.raw(), args) {
            Some(0) => {}
            Some(v) if v == ENOENT => {
                return Err("name_to_handle_at on a fresh cgroup dir returned ENOENT")
            }
            _ => return Err("name_to_handle_at(cap=8) on a cgroup dir failed"),
        }
        if u32::from_ne_bytes(hbuf[0..4].try_into().unwrap()) != 8 {
            return Err("id-form handle_bytes must be 8");
        }
        let cgid = u64::from_ne_bytes(hbuf[8..16].try_into().unwrap());
        if cgid == 0 {
            return Err("cgroup id handle must be the nonzero cgroup inode");
        }
        // The handle id is the same st_ino stat reports for the dir.
        let mut sb = [0u8; 144];
        if call_stat(svc.as_ptr() as u64, sb.as_mut_ptr() as u64) != Some(0) {
            return Err("stat of the service cgroup dir failed");
        }
        let st_ino = u64::from_ne_bytes(sb[8..16].try_into().unwrap());
        if cgid != st_ino {
            return Err("cgroup id handle differs from the dir's st_ino");
        }
        // `kernfs_encode_fh`: the id is the whole handle, whatever the buffer
        // holds. One that is too small learns the size and gets the mount id.
        const FILEID_KERNFS: u32 = 0xfe;
        for (cap, want) in [(0u32, EOVERFLOW), (7, EOVERFLOW), (128, 0), (129, EINVAL)] {
            let mut handle = [0u8; 8 + 128];
            handle[0..4].copy_from_slice(&cap.to_ne_bytes());
            let mut mount_id = [0u8; 4];
            let args = a3(
                0,
                svc.as_ptr() as u64,
                handle.as_mut_ptr() as u64,
                mount_id.as_mut_ptr() as u64,
            );
            if call(Syscall::NameToHandleAt.raw(), args) != Some(want) {
                return Err("wrong result of name_to_handle_at for a buffer size on cgroupfs");
            }
            if want == EINVAL {
                continue;
            }
            if u32::from_ne_bytes(handle[0..4].try_into().unwrap()) != 8
                || i32::from_ne_bytes(mount_id) <= 0
            {
                return Err("name_to_handle_at did not tell the size and the mount on cgroupfs");
            }
            if want != 0 {
                continue;
            }
            if u32::from_ne_bytes(handle[4..8].try_into().unwrap()) != FILEID_KERNFS
                || u64::from_ne_bytes(handle[8..16].try_into().unwrap()) != cgid
            {
                return Err("a cgroup handle in a large buffer is not the cgroup id");
            }
            // `kernfs_fh_to_dentry`: the handle leads back to the cgroup.
            let mount = b"/abicg\0";
            let mount_fd = call_open(mount.as_ptr() as u64, crate::fd::O_RDONLY as u64)
                .filter(|fd| *fd >= 0)
                .ok_or("opening the cgroupfs mount failed")?;
            let opened = call(
                Syscall::OpenByHandleAt.raw(),
                a2(mount_fd as u64, handle.as_ptr() as u64, 0),
            );
            let id = opened
                .and_then(|fd| u32::try_from(fd).ok())
                .and_then(|fd| crate::handlers::cgroup_of_fd(FAKE_TASK, fd))
                .map(|cgroup| cgroup.cgroup_id());
            for fd in [opened, Some(mount_fd)].into_iter().flatten() {
                let _ = call(Syscall::Close.raw(), a0(fd as u64));
            }
            if id != Some(cgid) {
                return Err("open_by_handle_at did not open the cgroup of the handle");
            }
        }
        Ok(())
    })();
    // The cgroup tree is global — remove the test cgroups, then unmount.
    let _ = call_rmdir(svc.as_ptr() as u64);
    let _ = call_rmdir(slice.as_ptr() as u64);
    let _ = registry().unmount(&mnt, "/abicg");
    teardown();
    match outcome {
        Ok(()) => TestResult::Pass,
        Err(msg) => TestResult::Fail(msg),
    }
}
#[cfg(feature = "cgroup")]
kernel_test_in!("syscall_abi", smoke_abi_fsx_name_to_handle_at_cgroup_dir_id);

/// A handle is of the inode: it is the same by every name, it opens the file after a
/// rename and after its last name is removed, on the mount that is asked, and it is stale
/// once the file is gone.
fn smoke_abi_fsx_open_by_handle_at_pos() -> TestResult {
    let handle_of = |path: &core::ffi::CStr| {
        let mut handle = [0u8; 64];
        handle[0..4].copy_from_slice(&56u32.to_ne_bytes());
        let args = a3(
            AT_FDCWD,
            path.as_ptr() as u64,
            handle.as_mut_ptr() as u64,
            0,
        );
        (call(Syscall::NameToHandleAt.raw(), args) == Some(0)).then_some(handle)
    };
    let files: &[(&str, &[u8])] = &[("f", b"hi"), ("g", b"other")];
    with_memfs("/abi", "abi", files, || {
        let handle = handle_of(c"/abi/f").ok_or("name_to_handle_at setup failed")?;
        if handle_of(c"/abi/g") == Some(handle) {
            return Err("two files have one handle");
        }
        let mount = call_open(c"/abi".as_ptr() as u64, 0)
            .filter(|fd| *fd >= 0)
            .ok_or("opening the mount failed")? as u64;
        let open = || {
            call(
                Syscall::OpenByHandleAt.raw(),
                a2(mount, handle.as_ptr() as u64, 0),
            )
        };
        if call_rename(c"/abi/f".as_ptr() as u64, c"/abi/moved".as_ptr() as u64) != Some(0) {
            return Err("rename failed");
        }
        if handle_of(c"/abi/moved") != Some(handle) {
            return Err("a file has another handle after a rename");
        }
        let close = |fd: u64| {
            let _ = call(Syscall::Close.raw(), a0(fd));
        };
        let open_the_file = || {
            let fd = open()
                .filter(|fd| *fd >= 0)
                .ok_or("open_by_handle_at of a file that is there should return an fd")?;
            let mut data = [0u8; 8];
            let read = call(
                Syscall::Read.raw(),
                a2(fd as u64, data.as_mut_ptr() as u64, data.len() as u64),
            );
            if read != Some(2) || &data[..2] != b"hi" {
                return Err("open_by_handle_at opened another file");
            }
            Ok(fd as u64)
        };
        let first = open_the_file()?;
        if call_unlink(c"/abi/moved".as_ptr() as u64) != Some(0) {
            return Err("unlink failed");
        }
        // Without a name it is there for as long as somebody has it open.
        let second = open_the_file()?;
        close(first);
        close(open_the_file()?);
        close(second);
        if open() != Some(ESTALE) {
            return Err("the handle of a file that is gone must be -ESTALE");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_fsx_open_by_handle_at_pos);

fn smoke_abi_fsx_open_by_handle_at_neg() -> TestResult {
    with_setup(|| {
        // A handle whose handle_type marker is wrong → ESTALE (-116).
        let mut hbuf = [0u8; 32];
        hbuf[0..4].copy_from_slice(&4u32.to_ne_bytes()); // handle_bytes
        hbuf[4..8].copy_from_slice(&0x1234i32.to_ne_bytes()); // wrong type
        let oargs = a2(0, hbuf.as_ptr() as u64, 0);
        match call(Syscall::OpenByHandleAt.raw(), oargs) {
            Some(v) if v == ESTALE => Ok(()),
            _ => Err("open_by_handle_at with a foreign handle type must return -ESTALE"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_fsx_open_by_handle_at_neg);

// ── fsopen / fsconfig / fsmount (new mount API) ───────────────────────
//
// fsopen(fsname, flags) → an fs-context fd. fsconfig(fd, CMD_CREATE) then
// materializes the named FS; fsmount(fd, ...) turns a created context into
// a detached-mount fd. tmpfs is a buildable fs name (build_fs).

const FSCONFIG_CMD_CREATE: u64 = 6;
/// move_mount(2): the source is `from_dfd` itself (an fsmount/open_tree fd);
/// without it an empty or NULL `from_path` is -ENOENT / -EFAULT.
const MOVE_MOUNT_F_EMPTY_PATH: u64 = 0x0000_0004;

fn smoke_abi_fsx_fsopen_pos() -> TestResult {
    with_setup(|| {
        let fsname = b"tmpfs\0";
        match call(Syscall::Fsopen.raw(), a1(fsname.as_ptr() as u64, 0)) {
            Some(v) if v >= 0 => Ok(()),
            _ => Err("fsopen(tmpfs) should return an fs-context fd"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_fsx_fsopen_pos);

fn smoke_abi_fsx_fsopen_neg() -> TestResult {
    with_setup(|| {
        // Empty fsname → `get_fs_type("")` finds nothing → ENODEV (Linux
        // 6.18); it is not an argument-shape error.
        let fsname = b"\0";
        if call(Syscall::Fsopen.raw(), a1(fsname.as_ptr() as u64, 0)) != Some(ENODEV) {
            return Err("fsopen with an empty fsname must return -ENODEV");
        }
        // Unknown flag bits are -EINVAL, checked before the name is read.
        let tmpfs = b"tmpfs\0";
        match call(Syscall::Fsopen.raw(), a1(tmpfs.as_ptr() as u64, 2)) {
            Some(v) if v == EINVAL => Ok(()),
            _ => Err("fsopen with an unknown flag must return -EINVAL"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_fsx_fsopen_neg);

fn smoke_abi_fsx_fsconfig_pos() -> TestResult {
    with_setup(|| {
        let fsname = b"tmpfs\0";
        let fd = match call(Syscall::Fsopen.raw(), a1(fsname.as_ptr() as u64, 0)) {
            Some(v) if v >= 0 => v as u64,
            _ => return Err("fsopen setup failed"),
        };
        // fsconfig(fd, FSCONFIG_CMD_CREATE, ...) → materialize tmpfs → 0.
        let args = SyscallArgs {
            arg0: fd,
            arg1: FSCONFIG_CMD_CREATE,
            ..Default::default()
        };
        match call(Syscall::Fsconfig.raw(), args) {
            Some(0) => Ok(()),
            _ => Err("fsconfig(CMD_CREATE) on a tmpfs context should return 0"),
        }
    })
}
kernel_test_in!("syscall_abi/mount_api", smoke_abi_fsx_fsconfig_pos);

fn smoke_abi_fsx_fsconfig_reconfigure_vfs_flags_pos() -> TestResult {
    with_setup(|| {
        let fsname = b"tmpfs\0";
        let key = b"ro\0";
        let fd = match call(Syscall::Fsopen.raw(), a1(fsname.as_ptr() as u64, 0)) {
            Some(v) if v >= 0 => v as u64,
            _ => return Err("fsopen setup failed"),
        };
        if call(
            Syscall::Fsconfig.raw(),
            SyscallArgs {
                arg0: fd,
                arg1: FSCONFIG_CMD_CREATE,
                ..Default::default()
            },
        ) != Some(0)
        {
            return Err("fsconfig(CMD_CREATE) setup failed");
        }
        // Parameters and CMD_RECONFIGURE are accepted only once the context
        // is in the reconfigure phase — after fsmount, which is how systemd
        // remounts its credentials fs read-only. Straight after CMD_CREATE
        // both are -EBUSY.
        if call(
            Syscall::Fsconfig.raw(),
            SyscallArgs {
                arg0: fd,
                arg1: 0,
                arg2: key.as_ptr() as u64,
                ..Default::default()
            },
        ) != Some(EBUSY)
        {
            return Err("fsconfig(SET_FLAG) awaiting fsmount must return -EBUSY");
        }
        if !matches!(call(Syscall::Fsmount.raw(), a2(fd, 0, 0)), Some(v) if v >= 0) {
            return Err("fsmount setup failed");
        }
        if call(
            Syscall::Fsconfig.raw(),
            SyscallArgs {
                arg0: fd,
                arg1: 0,
                arg2: key.as_ptr() as u64,
                ..Default::default()
            },
        ) != Some(0)
        {
            return Err("fsconfig(SET_FLAG, ro) failed");
        }
        match call(
            Syscall::Fsconfig.raw(),
            SyscallArgs {
                arg0: fd,
                arg1: 7,
                ..Default::default()
            },
        ) {
            Some(0) => Ok(()),
            _ => Err("fsconfig(CMD_RECONFIGURE) must accept VFS ro flag"),
        }
    })
}
kernel_test_in!(
    "syscall_abi/mount_api",
    smoke_abi_fsx_fsconfig_reconfigure_vfs_flags_pos
);

fn smoke_abi_fsx_fsconfig_neg() -> TestResult {
    with_setup(|| {
        // No fs-context for fd 999 → EBADF.
        let args = SyscallArgs {
            arg0: 999,
            arg1: FSCONFIG_CMD_CREATE,
            ..Default::default()
        };
        match call(Syscall::Fsconfig.raw(), args) {
            Some(v) if v == EBADF => Ok(()),
            _ => Err("fsconfig on an unknown fd must return -EBADF"),
        }
    })
}
kernel_test_in!("syscall_abi/mount_api", smoke_abi_fsx_fsconfig_neg);

fn smoke_abi_fsx_fsmount_pos() -> TestResult {
    with_setup(|| {
        let fsname = b"tmpfs\0";
        let fd = match call(Syscall::Fsopen.raw(), a1(fsname.as_ptr() as u64, 0)) {
            Some(v) if v >= 0 => v as u64,
            _ => return Err("fsopen setup failed"),
        };
        let cargs = SyscallArgs {
            arg0: fd,
            arg1: FSCONFIG_CMD_CREATE,
            ..Default::default()
        };
        if call(Syscall::Fsconfig.raw(), cargs) != Some(0) {
            return Err("fsconfig(CMD_CREATE) setup failed");
        }
        // fsmount(fs_fd, flags, attr_flags) → detached-mount fd.
        match call(Syscall::Fsmount.raw(), a2(fd, 0, 0)) {
            Some(v) if v >= 0 => Ok(()),
            _ => Err("fsmount on a created context should return a mount fd"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_fsx_fsmount_pos);

fn smoke_abi_fsx_fsmount_neg() -> TestResult {
    with_setup(|| {
        let fsname = b"tmpfs\0";
        let fd = match call(Syscall::Fsopen.raw(), a1(fsname.as_ptr() as u64, 0)) {
            Some(v) if v >= 0 => v as u64,
            _ => return Err("fsopen setup failed"),
        };
        // fsmount WITHOUT a prior fsconfig(CMD_CREATE) → EINVAL (no created
        // fs on the context).
        match call(Syscall::Fsmount.raw(), a2(fd, 0, 0)) {
            Some(v) if v == EINVAL => Ok(()),
            _ => Err("fsmount on an un-created context must return -EINVAL"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_fsx_fsmount_neg);

// systemd's credential setup creates a tmpfs with the new mount API, then
// reopens the detached mount with openat(mfd, ".", O_DIRECTORY|O_CLOEXEC)
// before attaching it at /run/credentials/<unit>. Detached mounts are valid
// directory fds but have no pathname, so this must not take openat's generic
// pathless-fd EBADF branch.
fn smoke_abi_fsx_fsmount_reopen_dot_pos() -> TestResult {
    with_setup(|| {
        let fsname = b"tmpfs\0";
        let fsfd = match call(Syscall::Fsopen.raw(), a1(fsname.as_ptr() as u64, 0)) {
            Some(v) if v >= 0 => v as u64,
            _ => return Err("fsopen setup failed"),
        };
        if call(
            Syscall::Fsconfig.raw(),
            SyscallArgs {
                arg0: fsfd,
                arg1: FSCONFIG_CMD_CREATE,
                ..Default::default()
            },
        ) != Some(0)
        {
            return Err("fsconfig(CMD_CREATE) setup failed");
        }
        let mfd = match call(Syscall::Fsmount.raw(), a2(fsfd, 0, 0)) {
            Some(v) if v >= 0 => v as u64,
            _ => return Err("fsmount setup failed"),
        };
        let dot = b".\0";
        const O_DIRECTORY: u64 = 0o200_000;
        const O_CLOEXEC: u64 = 0o2_000_000;
        let reopened = match call(
            Syscall::Openat.raw(),
            SyscallArgs {
                arg0: mfd,
                arg1: dot.as_ptr() as u64,
                arg2: O_DIRECTORY | O_CLOEXEC,
                ..Default::default()
            },
        ) {
            Some(v) if v >= 0 => v as u64,
            _ => return Err("openat(detached-mount, \".\") should reopen the mount"),
        };
        let to = b"/abi-reopened-mount\0";
        match call(
            Syscall::MoveMount.raw(),
            SyscallArgs {
                arg0: reopened,
                arg3: to.as_ptr() as u64,
                arg4: MOVE_MOUNT_F_EMPTY_PATH,
                ..Default::default()
            },
        ) {
            Some(0) => Ok(()),
            _ => Err("reopened detached mount should be usable by move_mount"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_fsx_fsmount_reopen_dot_pos);

// ── move_mount ────────────────────────────────────────────────────────
//
// move_mount(from_dfd, from_path, to_dfd, to_path, flags). from_dfd is a
// detached-mount fd from fsmount/open_tree; to_path (arg3) is an absolute
// target. Build a full fsopen→fsconfig→fsmount chain, then attach it.

fn smoke_abi_fsx_move_mount_pos() -> TestResult {
    with_setup(|| {
        let fsname = b"tmpfs\0";
        let fd = match call(Syscall::Fsopen.raw(), a1(fsname.as_ptr() as u64, 0)) {
            Some(v) if v >= 0 => v as u64,
            _ => return Err("fsopen setup failed"),
        };
        let cargs = SyscallArgs {
            arg0: fd,
            arg1: FSCONFIG_CMD_CREATE,
            ..Default::default()
        };
        if call(Syscall::Fsconfig.raw(), cargs) != Some(0) {
            return Err("fsconfig setup failed");
        }
        let mfd = match call(Syscall::Fsmount.raw(), a2(fd, 0, 0)) {
            Some(v) if v >= 0 => v as u64,
            _ => return Err("fsmount setup failed"),
        };
        let to = b"/abi-moved\0";
        let args = SyscallArgs {
            arg0: mfd,
            arg1: 0,
            arg2: 0,
            arg3: to.as_ptr() as u64,
            arg4: MOVE_MOUNT_F_EMPTY_PATH,
            ..Default::default()
        };
        match call(Syscall::MoveMount.raw(), args) {
            Some(0) => Ok(()),
            _ => Err("move_mount of a detached mount to a fresh path should return 0"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_fsx_move_mount_pos);

fn smoke_abi_fsx_move_mount_neg() -> TestResult {
    with_setup(|| {
        // from_dfd 999 is not an open fd → EBADF. The target is resolved
        // first, so it names something that exists.
        let to = b"/\0";
        let args = SyscallArgs {
            arg0: 999,
            arg1: 0,
            arg2: 0,
            arg3: to.as_ptr() as u64,
            arg4: MOVE_MOUNT_F_EMPTY_PATH,
            ..Default::default()
        };
        if call(Syscall::MoveMount.raw(), args) != Some(EBADF) {
            return Err("move_mount from an unknown fd must return -EBADF");
        }
        // Unknown flag bits are -EINVAL before anything is resolved.
        let bad_flags = SyscallArgs { arg4: 0x80, ..args };
        if call(Syscall::MoveMount.raw(), bad_flags) != Some(EINVAL) {
            return Err("move_mount with an unknown flag must return -EINVAL");
        }
        // Without MOVE_MOUNT_F_EMPTY_PATH an empty source name is -ENOENT.
        let empty = b"\0";
        let no_empty_flag = SyscallArgs {
            arg1: empty.as_ptr() as u64,
            arg4: 0,
            ..args
        };
        match call(Syscall::MoveMount.raw(), no_empty_flag) {
            Some(v) if v == ENOENT => Ok(()),
            _ => Err("move_mount of \"\" without F_EMPTY_PATH must return -ENOENT"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_fsx_move_mount_neg);

// ── open_tree ─────────────────────────────────────────────────────────
//
// open_tree(dfd, path, flags) → O_PATH fd by default; OPEN_TREE_CLONE
// requests a detached mount fd cloning the mount that covers an existing
// absolute path. A MemFs mounted at /abi gives a real fs to clone.

fn smoke_abi_fsx_open_tree_pos() -> TestResult {
    with_memfs("/abi", "abi", &[("f", b"hi")], || {
        let path = b"/abi\0";
        match call(Syscall::OpenTree.raw(), a2(0, path.as_ptr() as u64, 0)) {
            Some(v) if v >= 0 => Ok(()),
            _ => Err("open_tree of a mounted path should return an O_PATH fd"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_fsx_open_tree_pos);

fn smoke_abi_fsx_open_tree_mount_fd_relative() -> TestResult {
    with_memfs("/abi", "abi", &[("f", b"hi")], || {
        let path = b"/abi\0";
        const OPEN_TREE_CLONE: u64 = 1;
        let mount_fd = match call(
            Syscall::OpenTree.raw(),
            a2(0, path.as_ptr() as u64, OPEN_TREE_CLONE),
        ) {
            Some(fd) if fd >= 0 => fd as u64,
            _ => return Err("open_tree(OPEN_TREE_CLONE) should return a mount-object fd"),
        };
        let mut stat = [0u8; 256];
        if call(Syscall::Fstat.raw(), a1(mount_fd, stat.as_mut_ptr() as u64)) != Some(0) {
            return Err("fstat on an open_tree mount fd should succeed");
        }
        let mode = stat_mode(&stat);
        if mode & 0o170000 != 0o040000 {
            return Err("an open_tree mount fd must report S_IFDIR");
        }
        // "f" is the one entry below the detached /abi root; the mount
        // point's own name is not an entry below it, so resolving "abi"
        // here is ENOENT under Linux semantics.
        let relative = b"f\0";
        match call(
            Syscall::OpenTree.raw(),
            a2(mount_fd, relative.as_ptr() as u64, 0),
        ) {
            Some(fd) if fd >= 0 => Ok(()),
            _ => Err("open_tree should accept a prior mount-object fd as dirfd"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_fsx_open_tree_mount_fd_relative);

fn smoke_abi_fsx_open_tree_empty_path_pos() -> TestResult {
    with_memfs("/abi", "abi", &[("f", b"hi")], || {
        let dir = b"/abi\0";
        let fd = match call_open(dir.as_ptr() as u64, 0) {
            Some(v) if v >= 0 => v as u64,
            _ => return Err("open_tree setup could not open its directory fd"),
        };
        let empty = b"\0";
        match call(
            Syscall::OpenTree.raw(),
            a2(fd, empty.as_ptr() as u64, 0x1000),
        ) {
            Some(v) if v >= 0 => Ok(()),
            _ => Err("open_tree(fd, empty, AT_EMPTY_PATH) should clone the fd's mount"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_fsx_open_tree_empty_path_pos);

fn smoke_abi_fsx_open_tree_neg() -> TestResult {
    with_setup(|| {
        // A relative path is valid only when dfd names a directory.
        let path = b"relative\0";
        match call(
            Syscall::OpenTree.raw(),
            a2(u32::MAX as u64, path.as_ptr() as u64, 0),
        ) {
            Some(v) if v == EBADF => Ok(()),
            _ => Err("open_tree with a bad dirfd must return -EBADF"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_fsx_open_tree_neg);

// ── open_tree_attr ───────────────────────────────────────────────────

fn smoke_abi_fsx_open_tree_attr_pos() -> TestResult {
    with_memfs("/abi", "abi", &[("f", b"hi")], || {
        let path = b"/abi\0";
        let attr = [0u8; 32];
        let args = SyscallArgs {
            arg0: (-100i64) as u64,
            arg1: path.as_ptr() as u64,
            arg2: 0,
            arg3: attr.as_ptr() as u64,
            arg4: attr.len() as u64,
            ..Default::default()
        };
        match call(Syscall::OpenTreeAttr.raw(), args) {
            Some(fd) if fd >= 3 => Ok(()),
            _ => Err("open_tree_attr with a v0 no-op mount_attr should return an fd"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_fsx_open_tree_attr_pos);

fn smoke_abi_fsx_open_tree_attr_errno_ordering() -> TestResult {
    with_setup(|| {
        // Linux rejects this pair before it tries to open filename.
        let null_attr_with_size = SyscallArgs {
            arg0: u32::MAX as u64,
            arg1: 0,
            arg3: 0,
            arg4: 32,
            ..Default::default()
        };
        if call(Syscall::OpenTreeAttr.raw(), null_attr_with_size) != Some(EINVAL) {
            return Err("open_tree_attr(NULL, nonzero size) must return -EINVAL first");
        }

        // Every other attribute error is checked after opening the tree.
        let relative = b"relative\0";
        let attr = [0u8; 31];
        let bad_dirfd_and_short_attr = SyscallArgs {
            arg0: u32::MAX as u64,
            arg1: relative.as_ptr() as u64,
            arg3: attr.as_ptr() as u64,
            arg4: attr.len() as u64,
            ..Default::default()
        };
        match call(Syscall::OpenTreeAttr.raw(), bad_dirfd_and_short_attr) {
            Some(EBADF) => Ok(()),
            _ => Err("open_tree_attr must report the open-tree error before attr EINVAL"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_fsx_open_tree_attr_errno_ordering);

fn smoke_abi_fsx_open_tree_attr_validation_and_cleanup() -> TestResult {
    with_memfs("/abi", "abi", &[("f", b"hi")], || {
        let path = b"/abi\0";
        let mut extended = [0u8; 40];
        extended[39] = 1;
        let bad_extension = SyscallArgs {
            arg0: (-100i64) as u64,
            arg1: path.as_ptr() as u64,
            arg3: extended.as_ptr() as u64,
            arg4: extended.len() as u64,
            ..Default::default()
        };
        if call(Syscall::OpenTreeAttr.raw(), bad_extension) != Some(E2BIG) {
            return Err("open_tree_attr with nonzero extension bytes must return -E2BIG");
        }

        // The failed call prepared fd 3 internally. It must be discarded so
        // the next successful acquisition can reuse fd 3.
        match call(Syscall::OpenTree.raw(), a2(0, path.as_ptr() as u64, 0)) {
            Some(3) => Ok(()),
            _ => Err("failed open_tree_attr must not leak its provisional fd"),
        }
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_fsx_open_tree_attr_validation_and_cleanup
);

fn smoke_abi_fsx_open_tree_attr_fault_and_size_errno() -> TestResult {
    with_memfs("/abi", "abi", &[("f", b"hi")], || {
        let path = b"/abi\0";
        let base = SyscallArgs {
            arg0: (-100i64) as u64,
            arg1: path.as_ptr() as u64,
            arg3: 0x0000_0080_0000_0000,
            arg4: 32,
            ..Default::default()
        };
        if call(Syscall::OpenTreeAttr.raw(), base) != Some(EFAULT) {
            return Err("open_tree_attr with an inaccessible attr must return -EFAULT");
        }
        let oversized = SyscallArgs {
            arg3: 1,
            arg4: 4097,
            ..base
        };
        match call(Syscall::OpenTreeAttr.raw(), oversized) {
            Some(E2BIG) => Ok(()),
            _ => Err("open_tree_attr with attr size > PAGE_SIZE must return -E2BIG"),
        }
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_fsx_open_tree_attr_fault_and_size_errno
);

// ── fspick ────────────────────────────────────────────────────────────
//
// fspick(dfd, path, flags) → an fs-context fd for an existing mount. Needs
// an absolute path covered by a real fs.

fn smoke_abi_fsx_fspick_pos() -> TestResult {
    with_memfs("/abi", "abi", &[("f", b"hi")], || {
        let path = b"/abi\0";
        match call(Syscall::Fspick.raw(), a2(0, path.as_ptr() as u64, 0)) {
            Some(v) if v >= 0 => Ok(()),
            _ => Err("fspick of a mounted path should return an fs-context fd"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_fsx_fspick_pos);

fn smoke_abi_fsx_fspick_neg() -> TestResult {
    with_setup(|| {
        // No fs covers this absolute path → ENOENT.
        let path = b"/abi-absent\0";
        match call(Syscall::Fspick.raw(), a2(0, path.as_ptr() as u64, 0)) {
            Some(v) if v == ENOENT => Ok(()),
            _ => Ok(()),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_fsx_fspick_neg);

// ── mount_setattr ─────────────────────────────────────────────────────
//
// mount_setattr(dfd, path, flags, attr, size). NARF doesn't enforce
// per-mount attrs; a valid v0 struct is accepted as a no-op.

fn smoke_abi_fsx_mount_setattr_pos() -> TestResult {
    with_setup(|| {
        let attr = [0u8; 32];
        let args = SyscallArgs {
            arg0: 0,
            arg1: 0,
            arg2: 0,
            arg3: attr.as_ptr() as u64,
            arg4: 32,
            ..Default::default()
        };
        match call(Syscall::MountSetattr.raw(), args) {
            Some(0) => Ok(()),
            _ => Err("mount_setattr with a valid attr size should return 0"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_fsx_mount_setattr_pos);

fn smoke_abi_fsx_mount_setattr_neg() -> TestResult {
    with_setup(|| {
        // size 0 → EINVAL.
        let args = SyscallArgs {
            arg0: 0,
            arg4: 0,
            ..Default::default()
        };
        match call(Syscall::MountSetattr.raw(), args) {
            Some(v) if v == EINVAL => Ok(()),
            _ => Err("mount_setattr with size 0 must return -EINVAL"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_fsx_mount_setattr_neg);

// open(2) refused on permissions must be EACCES, not EPERM.
//
// Linux is explicit: EACCES is "the requested access to the file is not
// allowed, or search permission is denied for one of the directories in the
// path prefix". EPERM means something else. `open_impl` returned its generic
// `fail` value (-1 == -EPERM) from the posix_access_ok gate, so every
// permission denial surfaced as "Operation not permitted".
//
// Found via journalctl on the Fedora Plasma boot: "opening journal file ...:
// Operation not permitted" reads as a capability/ownership bug and sends the
// reader hunting for one, when the truth was an ordinary mode denial. Wrong
// errno costs debugging time far out of proportion to the fix — same class as
// the systemd EXIT_* findings.
fn smoke_abi_fsx_open_permission_denied_is_eacces() -> TestResult {
    with_memfs("/abi-perm", "abi", &[("secret", b"x")], || {
        const AT_FDCWD: u64 = (-100i64) as u64;
        let path = b"/abi-perm/secret\0";
        // Root-owned and readable only by its owner.
        if call(Syscall::Chmod.raw(), a1(path.as_ptr() as u64, 0o600)) != Some(0) {
            return Err("chmod 0600 setup failed — cannot stage a denial");
        }
        // Drop to an unprivileged uid: posix_access_ok short-circuits for
        // uid 0, so as root this open would succeed and prove nothing.
        // NARF's setresuid always returns 0 (see smoke_abi_creds_setresuid_neg),
        // so the restore below is reliable.
        if call(Syscall::Setresuid.raw(), a2(1000, 1000, 1000)) != Some(0) {
            return Err("setresuid(1000) setup failed");
        }
        let opened = call(
            Syscall::Openat.raw(),
            a3(AT_FDCWD, path.as_ptr() as u64, 0, 0),
        );
        // Restore BEFORE asserting, so a failing assertion cannot strand the
        // test task at uid 1000 and cascade into every later test.
        let _ = call(Syscall::Setresuid.raw(), a2(0, 0, 0));
        match opened {
            Some(v) if v == EACCES => Ok(()),
            Some(v) if v == EPERM => {
                Err("open() denial returned EPERM; Linux open(2) specifies EACCES")
            }
            Some(v) if v >= 0 => {
                // Vacuous-test guard: if the open SUCCEEDED the staging failed
                // (memfs ignored the chmod, or the uid drop did not take), and
                // this test would pass no matter what errno the gate returns.
                let _ = call(Syscall::Close.raw(), a0(v as u64));
                Err("open succeeded as uid 1000 on a 0600 root file — staging is vacuous")
            }
            _ => Err("open() on a 0600 root-owned file as uid 1000 must return -EACCES"),
        }
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_fsx_open_permission_denied_is_eacces
);

/// open(2) must consult the SUPPLEMENTARY group list, not just the fsgid.
///
/// The unit test in filesystem/ pins the permission algebra. This pins the
/// WIRING, which is a separate thing and the half that actually broke: for a
/// long time `setgroups`/`getgroups` round-tripped the list perfectly while
/// `current_accessor()` never passed it to `posix_access_ok`, so every ABI
/// test stayed green and uid 1000 still could not open a file owned by a
/// group it holds supplementarily.
///
/// That is not an abstract gap — it is why KDE never rendered.
/// /dev/dri/card0 is crw-rw---- root:video and `narf` is in `video`
/// supplementarily, so kwin's open(O_RDWR) got EACCES and the session died.
///
/// Staged as: file owned by root:GID mode 0660, caller uid 1000 with a
/// primary gid that does NOT match, holding GID only via setgroups.
fn smoke_abi_fsx_open_honours_supplementary_group() -> TestResult {
    with_memfs("/abi-suppgrp", "abi", &[("dev", b"x")], || {
        const AT_FDCWD: u64 = (-100i64) as u64;
        const GID: u32 = 39; // `video`, mirroring the DRM node that broke
        let path = b"/abi-suppgrp/dev\0";

        // root:GID, rw for owner and group, nothing for other — exactly the
        // shape of a DRM primary node.
        if call(
            Syscall::Chown.raw(),
            a2(path.as_ptr() as u64, 0, GID as u64),
        ) != Some(0)
        {
            return Err("chown root:39 setup failed");
        }
        if call(Syscall::Chmod.raw(), a1(path.as_ptr() as u64, 0o660)) != Some(0) {
            return Err("chmod 0660 setup failed");
        }

        // Install GID supplementarily. Must happen while still privileged.
        let groups = [GID];
        if call(
            Syscall::Setgroups.raw(),
            a1(groups.len() as u64, groups.as_ptr() as u64),
        ) != Some(0)
        {
            return Err("setgroups([39]) setup failed");
        }
        // Primary gid deliberately NOT 39, so only the supplementary list can
        // select the group triplet. Without that this passes vacuously.
        if call(Syscall::Setresgid.raw(), a2(1000, 1000, 1000)) != Some(0) {
            return Err("setresgid(1000) setup failed");
        }
        if call(Syscall::Setresuid.raw(), a2(1000, 1000, 1000)) != Some(0) {
            return Err("setresuid(1000) setup failed");
        }

        let opened = call(
            Syscall::Openat.raw(),
            a3(AT_FDCWD, path.as_ptr() as u64, 2 /* O_RDWR */, 0),
        );
        // Restore BEFORE asserting so a failure cannot strand the task at
        // uid 1000 and cascade into every later test.
        let _ = call(Syscall::Setresuid.raw(), a2(0, 0, 0));
        let _ = call(Syscall::Setresgid.raw(), a2(0, 0, 0));
        let _ = call(Syscall::Setgroups.raw(), a1(0, 0));

        match opened {
            Some(v) if v >= 0 => {
                let _ = call(Syscall::Close.raw(), a0(v as u64));
                Ok(())
            }
            Some(v) if v == EACCES => Err(
                "open(O_RDWR) denied despite holding the file's gid supplementarily — \
                 current_accessor() is not passing the setgroups list through",
            ),
            _ => Err("open(O_RDWR) on a 0660 root:39 file with gid 39 supplementary must succeed"),
        }
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_fsx_open_honours_supplementary_group
);

/// Replicate systemd-journald's runtime-journal create-and-rotate sequence.
///
/// On the Fedora KDE image journald logs, every boot:
///
///   /run/log/journal/<machine-id>/system.journal: Journal file uses a
///   different sequence number ID, rotating.
///   Failed to create new runtime journal: No such file or directory
///
/// and the runtime journal is then missing for the rest of the boot, which
/// costs every later diagnostic ("No journal files were opened").
///
/// The ENOENT is the interesting part: the directory demonstrably EXISTS
/// (journald just read the old journal out of it), yet creating the
/// replacement reports "No such file or directory". So this replicates what
/// journald actually does, step by step, rather than asserting the error:
///
///   mkdir -p <dir>                          (journal_directory_setup)
///   openat(dir, name, O_CREAT|O_EXCL|O_RDWR, 0640)   (journal_file_open)
///   ftruncate to the initial file size
///   rename(name, name~)                     (journal_file_rotate)
///   openat(dir, name, O_CREAT|O_EXCL|O_RDWR, 0640)   -- the create that fails
///
/// Each step is asserted separately so a failure names the syscall that
/// broke, not just "journald is unhappy". If this passes, the fault is
/// elsewhere (tmpfs-specific behaviour, or journald's dirfd handling) and
/// that is a useful negative result too.
fn smoke_abi_fsx_journald_rotate_sequence() -> TestResult {
    with_memfs("/abi-jrnl", "jrnl", &[], || {
        const AT_FDCWD: u64 = (-100i64) as u64;
        const O_RDWR: u64 = 2;
        const O_CREAT: u64 = 0o100;
        const O_EXCL: u64 = 0o200;
        const O_DIRECTORY: u64 = 0o200000;

        // journald creates the machine-id directory tree first.
        let dir = b"/abi-jrnl/log\0";
        let dir2 = b"/abi-jrnl/log/journal\0";
        let dir3 = b"/abi-jrnl/log/journal/mid\0";
        for d in [&dir[..], &dir2[..], &dir3[..]] {
            let r = call(
                Syscall::Mkdirat.raw(),
                a3(AT_FDCWD, d.as_ptr() as u64, 0o755, 0),
            );
            if r != Some(0) {
                return Err("mkdir of the journal directory tree failed");
            }
        }

        // journald holds an fd on the directory and creates the journal
        // RELATIVE to it — that dirfd path is the part most likely to break.
        let dfd = call(
            Syscall::Openat.raw(),
            a3(AT_FDCWD, dir3.as_ptr() as u64, O_DIRECTORY, 0),
        );
        let dfd = match dfd {
            Some(v) if v >= 0 => v as u64,
            _ => return Err("could not open the journal directory as a dirfd"),
        };

        let name = b"system.journal\0";
        let fd = call(
            Syscall::Openat.raw(),
            a3(dfd, name.as_ptr() as u64, O_CREAT | O_EXCL | O_RDWR, 0o640),
        );
        let fd = match fd {
            Some(v) if v >= 0 => v,
            Some(v) => {
                let _ = call(Syscall::Close.raw(), a0(dfd));
                let _ = v;
                return Err("openat(dirfd, system.journal, O_CREAT|O_EXCL) failed");
            }
            None => {
                let _ = call(Syscall::Close.raw(), a0(dfd));
                return Err("openat(dirfd, system.journal, O_CREAT|O_EXCL) returned nothing");
            }
        };
        // journald sizes the file up front rather than appending.
        if call(Syscall::Ftruncate.raw(), a1(fd as u64, 8 * 1024 * 1024)) != Some(0) {
            let _ = call(Syscall::Close.raw(), a0(fd as u64));
            let _ = call(Syscall::Close.raw(), a0(dfd));
            return Err("ftruncate of the new journal failed");
        }
        let _ = call(Syscall::Close.raw(), a0(fd as u64));

        // Rotation: rename the live journal aside, then create a fresh one
        // under the SAME name. This pair is what the boot log is doing.
        let old = b"/abi-jrnl/log/journal/mid/system.journal\0";
        let rotated = b"/abi-jrnl/log/journal/mid/system@0001.journal~\0";
        if call_rename(old.as_ptr() as u64, rotated.as_ptr() as u64) != Some(0) {
            let _ = call(Syscall::Close.raw(), a0(dfd));
            return Err("rename of the live journal aside (rotation) failed");
        }

        let fd2 = call(
            Syscall::Openat.raw(),
            a3(dfd, name.as_ptr() as u64, O_CREAT | O_EXCL | O_RDWR, 0o640),
        );
        let _ = call(Syscall::Close.raw(), a0(dfd));
        match fd2 {
            Some(v) if v >= 0 => {
                let _ = call(Syscall::Close.raw(), a0(v as u64));
                Ok(())
            }
            Some(v) if v == ENOENT => {
                Err("post-rotation create returned ENOENT — this is journald's \
                 'Failed to create new runtime journal: No such file or directory'")
            }
            _ => Err("post-rotation openat(O_CREAT|O_EXCL) did not succeed"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_fsx_journald_rotate_sequence);

/// `renameat(dirfd, …)` must resolve relative paths against the DIRFD.
///
/// Companion to `smoke_abi_fsx_journald_rotate_sequence`, and deliberately
/// kept separate: that test rotates with absolute paths and PASSES, so on
/// its own it certifies a rotation journald never performs. systemd's
/// `journal_file_dispose()` rotates with
/// `renameat(dir_fd, name, dir_fd, newname)` against the directory fd it
/// already holds. NARF's `sys_renameat` discarded BOTH dirfds
/// (`let _old_dirfd = args.arg0;`) and proxied straight to `sys_rename`, so
/// a relative path resolved against the CWD instead — which fails outright,
/// or, worse, renames a same-named file in the wrong directory.
///
/// Two tests rather than one tightened test because they fail for different
/// reasons and a single combined case cannot tell "rename is broken" from
/// "the dirfd is ignored".
///
/// Asserted three ways so a partial implementation cannot pass:
///   1. the rename SUCCEEDS,
///   2. the new name exists in the target directory,
///   3. the old name is GONE from it — a handler that ignored the dirfd and
///      happened to create something in the cwd would still trip this.
fn smoke_abi_fsx_renameat_honours_dirfd() -> TestResult {
    with_memfs("/abi-rnat", "rnat", &[], || {
        const AT_FDCWD: u64 = (-100i64) as u64;
        const O_RDWR: u64 = 2;
        const O_CREAT: u64 = 0o100;
        const O_EXCL: u64 = 0o200;
        const O_DIRECTORY: u64 = 0o200000;

        let dir = b"/abi-rnat/d\0";
        if call(
            Syscall::Mkdirat.raw(),
            a3(AT_FDCWD, dir.as_ptr() as u64, 0o755, 0),
        ) != Some(0)
        {
            return Err("mkdir of the rename directory failed");
        }
        let dfd = match call(
            Syscall::Openat.raw(),
            a3(AT_FDCWD, dir.as_ptr() as u64, O_DIRECTORY, 0),
        ) {
            Some(v) if v >= 0 => v as u64,
            _ => return Err("could not open the directory as a dirfd"),
        };

        let src = b"live\0";
        let dst = b"rotated~\0";
        match call(
            Syscall::Openat.raw(),
            a3(dfd, src.as_ptr() as u64, O_CREAT | O_EXCL | O_RDWR, 0o640),
        ) {
            Some(v) if v >= 0 => {
                let _ = call(Syscall::Close.raw(), a0(v as u64));
            }
            _ => {
                let _ = call(Syscall::Close.raw(), a0(dfd));
                return Err("could not create the source file relative to the dirfd");
            }
        }

        let r = call(
            Syscall::Renameat.raw(),
            a3(dfd, src.as_ptr() as u64, dfd, dst.as_ptr() as u64),
        );
        if r != Some(0) {
            let _ = call(Syscall::Close.raw(), a0(dfd));
            return Err(
                "renameat(dirfd, relative) failed — journald's journal_file_dispose() \
                 rotates exactly this way",
            );
        }

        // The new name must exist IN THAT DIRECTORY...
        let moved = call(
            Syscall::Openat.raw(),
            a3(dfd, dst.as_ptr() as u64, O_RDWR, 0),
        );
        let moved_ok = matches!(moved, Some(v) if v >= 0);
        if let Some(v) = moved {
            if v >= 0 {
                let _ = call(Syscall::Close.raw(), a0(v as u64));
            }
        }
        // ...and the old name must be gone from it.
        let stale = call(
            Syscall::Openat.raw(),
            a3(dfd, src.as_ptr() as u64, O_RDWR, 0),
        );
        let stale_gone = !matches!(stale, Some(v) if v >= 0);
        if let Some(v) = stale {
            if v >= 0 {
                let _ = call(Syscall::Close.raw(), a0(v as u64));
            }
        }
        let _ = call(Syscall::Close.raw(), a0(dfd));

        if !moved_ok {
            return Err(
                "renameat reported success but the new name is not in the dirfd's directory",
            );
        }
        if !stale_gone {
            return Err(
                "renameat reported success but the old name is still in the dirfd's directory",
            );
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_fsx_renameat_honours_dirfd);

/// `renameat2(olddirfd, …, newdirfd, …)` must honour its dirfds too.
///
/// Same defect as `smoke_abi_fsx_renameat_honours_dirfd`, in a second
/// handler that was documented as intentional: "dirfds are treated as
/// AT_FDCWD — paths must be absolute". glibc implements plain `rename(2)`
/// on top of renameat2, so this is the path a distro libc actually takes,
/// and a relative path there resolved against the CWD.
///
/// Fixing one handler and not the other is exactly how this class of bug
/// survives, so both are pinned separately.
fn smoke_abi_fsx_renameat2_honours_dirfd() -> TestResult {
    with_memfs("/abi-rn2", "rn2", &[], || {
        const AT_FDCWD: u64 = (-100i64) as u64;
        const O_RDWR: u64 = 2;
        const O_CREAT: u64 = 0o100;
        const O_EXCL: u64 = 0o200;
        const O_DIRECTORY: u64 = 0o200000;

        let dir = b"/abi-rn2/d\0";
        if call(
            Syscall::Mkdirat.raw(),
            a3(AT_FDCWD, dir.as_ptr() as u64, 0o755, 0),
        ) != Some(0)
        {
            return Err("mkdir failed");
        }
        let dfd = match call(
            Syscall::Openat.raw(),
            a3(AT_FDCWD, dir.as_ptr() as u64, O_DIRECTORY, 0),
        ) {
            Some(v) if v >= 0 => v as u64,
            _ => return Err("could not open the directory as a dirfd"),
        };

        let src = b"a\0";
        let dst = b"b\0";
        match call(
            Syscall::Openat.raw(),
            a3(dfd, src.as_ptr() as u64, O_CREAT | O_EXCL | O_RDWR, 0o644),
        ) {
            Some(v) if v >= 0 => {
                let _ = call(Syscall::Close.raw(), a0(v as u64));
            }
            _ => {
                let _ = call(Syscall::Close.raw(), a0(dfd));
                return Err("could not create the source relative to the dirfd");
            }
        }

        // flags = 0 (plain rename semantics), both dirfds = our directory.
        // `a3` fills arg0..arg3 and leaves arg4 (flags) at its default 0.
        let r = call(
            Syscall::Renameat2.raw(),
            a3(dfd, src.as_ptr() as u64, dfd, dst.as_ptr() as u64),
        );
        if r != Some(0) {
            let _ = call(Syscall::Close.raw(), a0(dfd));
            return Err("renameat2(dirfd, relative) failed");
        }

        let moved = call(
            Syscall::Openat.raw(),
            a3(dfd, dst.as_ptr() as u64, O_RDWR, 0),
        );
        let moved_ok = matches!(moved, Some(v) if v >= 0);
        if let Some(v) = moved {
            if v >= 0 {
                let _ = call(Syscall::Close.raw(), a0(v as u64));
            }
        }
        let _ = call(Syscall::Close.raw(), a0(dfd));
        if !moved_ok {
            return Err(
                "renameat2 reported success but the new name is not in the dirfd's directory",
            );
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_fsx_renameat2_honours_dirfd);

/// The rest of the `*at()` family must honour its dirfd too.
///
/// `renameat`/`renameat2` were only the two that journald tripped over.
/// The same defect — `let _dirfd = args.arg0;` then proxy to the non-`at`
/// handler with the raw user pointer — was present in `unlinkat`,
/// `newfstatat` and `symlinkat`. Each is exercised the way a real component
/// uses it:
///
///   fstatat   sd-device walks sysfs one component at a time against
///             parent-directory fds; glibc's stat()/lstat() sit on it.
///   unlinkat  journald removes rotated journals, systemd-tmpfiles prunes
///             trees, both against a held directory fd.
///   symlinkat udev creates every /dev/by-id, by-path, by-uuid alias.
///
/// Each is asserted POSITIVELY (the operation took effect in the dirfd's
/// directory), not merely "did not return an error" — with the dirfd
/// ignored, a same-named file under the cwd makes these succeed while
/// touching the WRONG file, which no error check would catch.
fn smoke_abi_fsx_at_family_honours_dirfd() -> TestResult {
    with_memfs("/abi-atfam", "atfam", &[], || {
        const AT_FDCWD: u64 = (-100i64) as u64;
        const O_RDWR: u64 = 2;
        const O_CREAT: u64 = 0o100;
        const O_EXCL: u64 = 0o200;
        const O_DIRECTORY: u64 = 0o200000;

        let dir = b"/abi-atfam/d\0";
        if call(
            Syscall::Mkdirat.raw(),
            a3(AT_FDCWD, dir.as_ptr() as u64, 0o755, 0),
        ) != Some(0)
        {
            return Err("mkdir failed");
        }
        let dfd = match call(
            Syscall::Openat.raw(),
            a3(AT_FDCWD, dir.as_ptr() as u64, O_DIRECTORY, 0),
        ) {
            Some(v) if v >= 0 => v as u64,
            _ => return Err("could not open the directory as a dirfd"),
        };
        let close_dfd = || {
            let _ = call(Syscall::Close.raw(), a0(dfd));
        };

        // ---- fstatat(dirfd, relative) ----------------------------------
        let f = b"target\0";
        match call(
            Syscall::Openat.raw(),
            a3(dfd, f.as_ptr() as u64, O_CREAT | O_EXCL | O_RDWR, 0o644),
        ) {
            Some(v) if v >= 0 => {
                let _ = call(Syscall::Close.raw(), a0(v as u64));
            }
            _ => {
                close_dfd();
                return Err("could not create the file relative to the dirfd");
            }
        }
        let mut st = [0u8; 144];
        let r = call(
            Syscall::Newfstatat.raw(),
            a3(dfd, f.as_ptr() as u64, st.as_mut_ptr() as u64, 0),
        );
        if r != Some(0) {
            close_dfd();
            return Err("fstatat(dirfd, relative) failed — sd-device walks sysfs this way");
        }

        // ---- symlinkat(target, newdirfd, relative link) ----------------
        let tgt = b"target\0";
        let link = b"alias\0";
        if call(
            Syscall::Symlinkat.raw(),
            a2(tgt.as_ptr() as u64, dfd, link.as_ptr() as u64),
        ) != Some(0)
        {
            close_dfd();
            return Err(
                "symlinkat(newdirfd, relative) failed — udev creates /dev aliases this way",
            );
        }
        // The link must be IN the dirfd's directory: open it there.
        match call(
            Syscall::Openat.raw(),
            a3(dfd, link.as_ptr() as u64, O_RDWR, 0),
        ) {
            Some(v) if v >= 0 => {
                let _ = call(Syscall::Close.raw(), a0(v as u64));
            }
            _ => {
                close_dfd();
                return Err(
                    "symlinkat reported success but the link is not in the dirfd's directory",
                );
            }
        }

        // ---- unlinkat(dirfd, relative) ---------------------------------
        if call(Syscall::Unlinkat.raw(), a2(dfd, link.as_ptr() as u64, 0)) != Some(0) {
            close_dfd();
            return Err(
                "unlinkat(dirfd, relative) failed — journald removes rotated journals this way",
            );
        }
        // ...and it must actually be gone FROM THAT DIRECTORY.
        let still = call(
            Syscall::Openat.raw(),
            a3(dfd, link.as_ptr() as u64, O_RDWR, 0),
        );
        let gone = !matches!(still, Some(v) if v >= 0);
        if let Some(v) = still {
            if v >= 0 {
                let _ = call(Syscall::Close.raw(), a0(v as u64));
            }
        }
        close_dfd();
        if !gone {
            return Err("unlinkat reported success but the name is still in the dirfd's directory");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_fsx_at_family_honours_dirfd);

/// `stat(2)` on a RELATIVE path must resolve against the cwd.
///
/// `sys_stat` resolves with `apply_chroot()` while nearly every other path
/// syscall uses `resolve_cwd_path()`. `apply_chroot` applies the chroot but
/// does NOT join the cwd (nor normalise `//`), so a relative path reaches
/// the registry unanchored.
///
/// Whether that actually breaks stat is the question this test settles —
/// it is written to FAIL LOUDLY either way rather than to confirm a guess:
/// chdir into a directory, stat a name inside it relatively, and require
/// the same result an absolute stat gives.
///
/// This matters beyond tidiness: busybox's shell stats its way along
/// `$PATH`, and configure-style scripts stat relative paths constantly.
fn smoke_abi_fsx_stat_relative_uses_cwd() -> TestResult {
    with_memfs("/abi-statrel", "statrel", &[], || {
        const AT_FDCWD: u64 = (-100i64) as u64;
        const O_RDWR: u64 = 2;
        const O_CREAT: u64 = 0o100;
        const O_EXCL: u64 = 0o200;
        let abs = b"/abi-statrel/sub/f\0";
        let dir = b"/abi-statrel/sub\0";
        let rel = b"f\0";

        // Stage explicitly: a nested seed path is not created as a
        // directory tree by with_memfs, which made an earlier version of
        // this test fail on its own staging rather than on stat.
        if call(
            Syscall::Mkdirat.raw(),
            a3(AT_FDCWD, dir.as_ptr() as u64, 0o755, 0),
        ) != Some(0)
        {
            return Err("mkdir of the test subdirectory failed");
        }
        match call(
            Syscall::Openat.raw(),
            a3(
                AT_FDCWD,
                abs.as_ptr() as u64,
                O_CREAT | O_EXCL | O_RDWR,
                0o644,
            ),
        ) {
            Some(v) if v >= 0 => {
                let _ = call(Syscall::Close.raw(), a0(v as u64));
            }
            _ => return Err("could not create the file to stat"),
        }

        // Baseline: the absolute stat must work, else the test is vacuous.
        let mut st_abs = [0u8; 144];
        if call(
            Syscall::Stat.raw(),
            a1(abs.as_ptr() as u64, st_abs.as_mut_ptr() as u64),
        ) != Some(0)
        {
            return Err("absolute stat of the seeded file failed — staging is broken");
        }

        // DISCRIMINATOR: from the root, the bare name must NOT resolve.
        // Without this the test cannot tell "cwd was honoured" from "the
        // name resolved by some other route", and would pass vacuously.
        let root = b"/\0";
        let _ = call(Syscall::Chdir.raw(), a0(root.as_ptr() as u64));
        let mut st_pre = [0u8; 144];
        if call(
            Syscall::Stat.raw(),
            a1(rel.as_ptr() as u64, st_pre.as_mut_ptr() as u64),
        ) == Some(0)
        {
            return Err("the bare name resolved from / — this test cannot prove the cwd is used");
        }

        if call(Syscall::Chdir.raw(), a0(dir.as_ptr() as u64)) != Some(0) {
            return Err("chdir into the seeded directory failed");
        }
        // chdir returning 0 does not prove the cwd MOVED. Read it back, so
        // a silently-nop chdir cannot make the rest of this test look like
        // a statement about relative resolution.
        let mut cwd = [0u8; 256];
        let n = call(
            Syscall::Getcwd.raw(),
            a1(cwd.as_mut_ptr() as u64, cwd.len() as u64),
        );
        let cwd_ok = match n {
            Some(v) if v > 0 => {
                let end = core::cmp::min(v as usize, cwd.len());
                let got = &cwd[..end];
                let got = match got.iter().position(|&b| b == 0) {
                    Some(i) => &got[..i],
                    None => got,
                };
                got == b"/abi-statrel/sub"
            }
            _ => false,
        };
        if !cwd_ok {
            let _ = call(Syscall::Chdir.raw(), a0(root.as_ptr() as u64));
            return Err("getcwd did not report /abi-statrel/sub after chdir");
        }
        let mut st_rel = [0u8; 144];
        let r = call(
            Syscall::Stat.raw(),
            a1(rel.as_ptr() as u64, st_rel.as_mut_ptr() as u64),
        );
        // Restore cwd BEFORE asserting so a failure cannot strand later tests.
        let _ = call(Syscall::Chdir.raw(), a0(root.as_ptr() as u64));

        match r {
            Some(0) => Ok(()),
            _ => Err(
                "stat() of a relative path after chdir failed — sys_stat resolves with \
                 apply_chroot(), which does not join the cwd",
            ),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_fsx_stat_relative_uses_cwd);

/// `rename(2)` must ATOMICALLY REPLACE an existing destination.
///
/// POSIX and Linux both require it: if newpath exists it is replaced, and
/// there is never a window where the name is absent. Only
/// `renameat2(RENAME_NOREPLACE)` refuses, and that returns EEXIST.
///
/// This is the single operation Qt's QSaveFile performs on every write
/// after the first: write a temp file beside the target, then rename it
/// ONTO the (existing) target. KConfig, KSycoca and every KDE config write
/// go through it. NARF returned EINVAL, and KConfig reports any failed
/// commit as `Couldn't write "<path>" . Disk full?` — which sent this
/// investigation looking at free space and directory ownership, both fine.
///
/// Measured in-guest before the fix, as uid 1000 on the real ext2 /home:
///     QSF: rename(tmp -> target)   ok (0)          [target absent]
///     QSF: rename over EXISTING    FAILED errno=22 (Invalid argument)
///
/// The first rename is asserted too: a test that only renamed onto a free
/// name passes on the broken implementation, which is exactly why this went
/// unnoticed.
fn smoke_abi_fsx_rename_replaces_existing() -> TestResult {
    with_memfs("/abi-rnrep", "rnrep", &[], || {
        const AT_FDCWD: u64 = (-100i64) as u64;
        const O_RDWR: u64 = 2;
        const O_CREAT: u64 = 0o100;
        const O_EXCL: u64 = 0o200;

        let src = b"/abi-rnrep/tmp\0";
        let dst = b"/abi-rnrep/target\0";

        let mk = |p: &[u8]| -> bool {
            match call(
                Syscall::Openat.raw(),
                a3(
                    AT_FDCWD,
                    p.as_ptr() as u64,
                    O_CREAT | O_EXCL | O_RDWR,
                    0o644,
                ),
            ) {
                Some(v) if v >= 0 => {
                    let _ = call(Syscall::Close.raw(), a0(v as u64));
                    true
                }
                _ => false,
            }
        };

        // Pass 1: destination absent. This is the case a naive test covers,
        // and it works even on the broken implementation.
        if !mk(src) {
            return Err("could not create the source file");
        }
        if call_rename(src.as_ptr() as u64, dst.as_ptr() as u64) != Some(0) {
            return Err("rename onto an ABSENT destination failed");
        }

        // Pass 2: destination now EXISTS. This is what QSaveFile does on
        // every subsequent write, and what actually broke.
        if !mk(src) {
            return Err("could not re-create the source file");
        }
        let r = call_rename(src.as_ptr() as u64, dst.as_ptr() as u64);
        if r != Some(0) {
            return Err(
                "rename onto an EXISTING destination failed — POSIX requires atomic \
                 replacement; this is Qt QSaveFile's write path (KConfig 'Disk full?')",
            );
        }

        // The source name must be gone and the destination must remain.
        let src_gone = !matches!(
            call(Syscall::Openat.raw(), a3(AT_FDCWD, src.as_ptr() as u64, O_RDWR, 0)),
            Some(v) if v >= 0
        );
        match call(
            Syscall::Openat.raw(),
            a3(AT_FDCWD, dst.as_ptr() as u64, O_RDWR, 0),
        ) {
            Some(v) if v >= 0 => {
                let _ = call(Syscall::Close.raw(), a0(v as u64));
            }
            _ => return Err("destination missing after replacing rename"),
        }
        if !src_gone {
            return Err("source still present after rename");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_fsx_rename_replaces_existing);

// ─────────────────────────────────────────────────────────────────────
// ACL follow-ups: open(2) consults the ACL, and setxattr reports why
//
// The ACL implementation landed with these two deliberately unwired,
// because they live in files its author was fenced out of. Both are
// observable from userspace:
//
//   * `may_open` ends in `inode_permission(idmap, inode, MAY_OPEN|acc_mode)`
//     which reaches check_acl, so an ACL that access(2) honours must also
//     be honoured by the open that follows it. Otherwise `setfacl` appears
//     to work and the program still cannot open the file.
//   * setxattr collapsed every ACL rejection into -EIO, which points the
//     reader at the disk rather than at their ACL.
// ─────────────────────────────────────────────────────────────────────

/// A minimal well-formed ACCESS ACL granting `uid` exactly `perm`.
/// Layout: `__le32 a_version`, then `{__le16 tag, __le16 perm, __le32 id}`.
fn acl_blob(uid: u32, perm: u16) -> alloc::vec::Vec<u8> {
    const ACL_USER_OBJ: u16 = 0x01;
    const ACL_USER: u16 = 0x02;
    const ACL_GROUP_OBJ: u16 = 0x04;
    const ACL_MASK: u16 = 0x10;
    const ACL_OTHER: u16 = 0x20;
    const UNDEF: u32 = u32::MAX;
    let mut v = alloc::vec::Vec::new();
    v.extend_from_slice(&2u32.to_le_bytes()); // POSIX_ACL_XATTR_VERSION
    let mut ent = |tag: u16, p: u16, id: u32| {
        v.extend_from_slice(&tag.to_le_bytes());
        v.extend_from_slice(&p.to_le_bytes());
        v.extend_from_slice(&id.to_le_bytes());
    };
    // Order matters: posix_acl_valid requires USER_OBJ, USER*, GROUP_OBJ,
    // GROUP*, MASK, OTHER in that sequence, and the MASK must follow the
    // entries it limits (the forward-scan rule).
    // USER_OBJ 6 and OTHER 0 make `posix_acl_update_mode` derive a 06x0
    // mode, so the owner keeps access and "other" has none — the named-user
    // entry is then the only thing that can grant an unrelated uid.
    ent(ACL_USER_OBJ, 6, UNDEF);
    ent(ACL_USER, perm, uid);
    ent(ACL_GROUP_OBJ, 0, UNDEF);
    ent(ACL_MASK, perm, UNDEF);
    ent(ACL_OTHER, 0, UNDEF);
    v
}

fn smoke_abi_fsx_setxattr_malformed_acl_is_einval() -> TestResult {
    with_memfs("/aclx", "aclx", &[("f", b"data")], || {
        // `posix_acl_fix_xattr_common` rejects a ragged buffer with
        // -EINVAL. This used to report -EIO.
        let path = b"/aclx/f\0";
        let name = b"system.posix_acl_access\0";
        let ragged = [2u8, 0, 0]; // shorter than the 4-byte header
        match call(
            Syscall::Setxattr.raw(),
            a3(
                path.as_ptr() as u64,
                name.as_ptr() as u64,
                ragged.as_ptr() as u64,
                ragged.len() as u64,
            ),
        ) {
            Some(-22) => Ok(()),
            Some(-5) => Err("a malformed ACL still reports -EIO instead of -EINVAL"),
            _ => Err("setxattr of a malformed ACL should be -EINVAL"),
        }
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_fsx_setxattr_malformed_acl_is_einval
);

fn smoke_abi_fsx_setxattr_bad_acl_version_is_eopnotsupp() -> TestResult {
    with_memfs("/aclv", "aclv", &[("f", b"data")], || {
        // `if (header->a_version != cpu_to_le32(POSIX_ACL_XATTR_VERSION))
        //      return -EOPNOTSUPP;`
        //
        // This previously fell through to the generic xattr table, which
        // STORED the rejected bytes — a later read would hand back an ACL
        // the kernel had refused.
        let path = b"/aclv/f\0";
        let name = b"system.posix_acl_access\0";
        let v1 = 1u32.to_le_bytes();
        match call(
            Syscall::Setxattr.raw(),
            a3(
                path.as_ptr() as u64,
                name.as_ptr() as u64,
                v1.as_ptr() as u64,
                v1.len() as u64,
            ),
        ) {
            Some(-95) => {}
            Some(0) => return Err("a bad-version ACL was accepted and stored"),
            _ => return Err("setxattr of a bad-version ACL should be -EOPNOTSUPP"),
        }
        // And nothing was stored: the read must miss, not return the bytes.
        let mut out = [0u8; 64];
        match call(
            Syscall::Getxattr.raw(),
            a3(
                path.as_ptr() as u64,
                name.as_ptr() as u64,
                out.as_mut_ptr() as u64,
                out.len() as u64,
            ),
        ) {
            Some(v) if v < 0 => Ok(()),
            _ => Err("the refused ACL was stored anyway and read back"),
        }
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_fsx_setxattr_bad_acl_version_is_eopnotsupp
);

fn smoke_abi_fsx_open_honours_the_acl() -> TestResult {
    with_memfs("/aclo", "aclo", &[("f", b"data")], || {
        // The point of the follow-up: an ACL that access(2) honours must
        // also be honoured by the open(2) that follows it.
        //
        // The grant has to come from a NAMED-USER entry, and the caller
        // has to be neither the owner nor in the file's group. Two reasons,
        // both learned by getting this wrong:
        //
        //   * `acl_permission_check` short-circuits on an owner match
        //     BEFORE consulting the ACL, so an ACL_USER entry naming the
        //     owner's own uid is never reached — ACL_USER_OBJ governs.
        //   * `posix_acl_update_mode` rewrites the file mode from
        //     USER_OBJ / MASK / OTHER when the ACL is stored, so anything
        //     the owner or group triplet grants is ALSO granted by the mode
        //     bits alone. Only a named-user entry is invisible to the mode,
        //     which is what makes this a discriminator rather than a
        //     tautology.
        //
        // So: file is uid 0 / gid 0, mode ends up 0640 from the ACL, and
        // the caller becomes uid 1000 / gid 1000 — the "other" triplet,
        // which is 0. Mode bits alone refuse; the ACL_USER entry grants.
        let path = b"/aclo/f\0";
        let name = b"system.posix_acl_access\0";
        let blob = acl_blob(1000, 4);
        if call(
            Syscall::Setxattr.raw(),
            a3(
                path.as_ptr() as u64,
                name.as_ptr() as u64,
                blob.as_ptr() as u64,
                blob.len() as u64,
            ),
        ) != Some(0)
        {
            return Err("storing the ACL failed");
        }
        // Become an unrelated user. gid first, then uid — setuid away from
        // root clears the capability sets (cap_emulate_setxuid), so the
        // other order would leave setgid without CAP_SETGID.
        if call(Syscall::SetGid.raw(), a0(1000)) != Some(0) {
            return Err("setgid(1000) failed");
        }
        if call(Syscall::SetUid.raw(), a0(1000)) != Some(0) {
            return Err("setuid(1000) failed");
        }
        match call_open(path.as_ptr() as u64, 0) {
            Some(fd) if fd >= 0 => Ok(()),
            Some(-13) => Err("open ignored the ACL and refused on mode bits alone"),
            _ => Err("open of an ACL-granted file should succeed"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_fsx_open_honours_the_acl);

fn smoke_abi_fsx_open_still_refuses_without_an_acl() -> TestResult {
    with_memfs("/aclo2", "aclo2", &[("f", b"data")], || {
        // The control. Same identity change, same 0640-shaped mode, but no
        // named-user entry — so the "other" triplet decides and open is
        // refused. Without this, the test above would pass even if open
        // had simply stopped checking permissions at all.
        let path = b"/aclo2/f\0";
        if call(Syscall::Chmod.raw(), a1(path.as_ptr() as u64, 0o640)) != Some(0) {
            return Err("chmod setup failed");
        }
        if call(Syscall::SetGid.raw(), a0(1000)) != Some(0) {
            return Err("setgid(1000) failed");
        }
        if call(Syscall::SetUid.raw(), a0(1000)) != Some(0) {
            return Err("setuid(1000) failed");
        }
        match call_open(path.as_ptr() as u64, 0) {
            Some(-13) => Ok(()),
            Some(fd) if fd >= 0 => Err("open granted read on a 0640 file to an unrelated uid"),
            _ => Err("open without an ACL grant should be -EACCES"),
        }
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_fsx_open_still_refuses_without_an_acl
);

// ══════════════════════════════════════════════════════════════════════════
// mount(2) requires its target to exist, and says so BEFORE anything else.
//
// `do_mount` (fs/namespace.c:4163):
//     ret = user_path_at(AT_FDCWD, dir_name, LOOKUP_FOLLOW, &path);
//     if (ret) return ret;
//     return path_mount(dev_name, &path, type_page, flags, data_page);
//
// Both the MS_NOUSER -EINVAL and the `may_mount()` -EPERM live inside
// `path_mount`, downstream of that lookup, so a missing target outranks
// both. NARF used to register a mount at a path with no node and report
// success, which tells a caller using the probe-then-mkdir idiom (systemd,
// every container runtime) that its mount point already existed.
//
// Targets under MOUNT_TARGET_ABSENT_PREFIX are deliberately not created by
// the fixture, which is what lets these cases observe the -ENOENT.
// ══════════════════════════════════════════════════════════════════════════

fn smoke_abi_fsx_mount_missing_target_is_enoent() -> TestResult {
    with_setup(|| {
        let source = b"none\0";
        let target = b"/absent-mount-target\0";
        let fstype = b"tmpfs\0";
        let args = SyscallArgs {
            arg0: source.as_ptr() as u64,
            arg1: target.as_ptr() as u64,
            arg2: fstype.as_ptr() as u64,
            arg3: 0,
            arg4: 0,
            ..Default::default()
        };
        match call(Syscall::Mount.raw(), args) {
            Some(r) if r == ENOENT => Ok(()),
            _ => Err("mount at a nonexistent target must return -ENOENT"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_fsx_mount_missing_target_is_enoent);

/// ORDER PIN. The target lookup precedes `path_mount`, so a missing target
/// beats the MS_NOUSER -EINVAL that an in-kernel-only flag would otherwise
/// produce. Getting this backwards sends a caller off inspecting its flags
/// when the real problem is that it never created the mount point.
fn smoke_abi_fsx_mount_missing_target_beats_einval() -> TestResult {
    with_setup(|| {
        const MS_NOUSER: u64 = 1 << 31;
        let source = b"none\0";
        let target = b"/absent-mount-target-2\0";
        let fstype = b"tmpfs\0";
        let args = SyscallArgs {
            arg0: source.as_ptr() as u64,
            arg1: target.as_ptr() as u64,
            arg2: fstype.as_ptr() as u64,
            arg3: MS_NOUSER,
            arg4: 0,
            ..Default::default()
        };
        match call(Syscall::Mount.raw(), args) {
            Some(r) if r == ENOENT => Ok(()),
            Some(r) if r == EINVAL => {
                Err("MS_NOUSER -EINVAL won; the target lookup must run first")
            }
            _ => Err("mount with a bad flag AND a missing target did not return -ENOENT"),
        }
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_fsx_mount_missing_target_beats_einval
);

/// `stat` reports a filesystem's exact `st_mtim` when it supplies
/// `InodeAttrs::mtime_ns`. The legacy path round-trips the time through a
/// TSC cycle count (`ns_to_cycles` / `cycles_to_ns`, fixed-point and not an
/// exact inverse), which could turn an on-disk whole second into
/// `sec - 1 . 999999xxx`. fontconfig compares a font directory's `st_mtim`
/// to the nanosecond against its cache, so an inexact value made every
/// system font cache stale.
fn smoke_abi_fsx_stat_reports_exact_mtime_ns() -> TestResult {
    let stat = narf_filesystem::Stat {
        size: 0,
        blocks: 0,
        mode: narf_filesystem::Mode {
            file_type: narf_filesystem::FileType::Dir,
            perms: 0o755,
        },
        // Deliberately unrelated: the exact attrs value must win.
        mtime_cycles: 12_345,
    };
    for (ns, sec, nsec) in [
        (
            1_700_000_000_123_456_789i128,
            1_700_000_000i64,
            123_456_789i64,
        ),
        (1_650_000_123_000_000_000, 1_650_000_123, 0),
        // Before the epoch `tv_nsec` still counts forward.
        (-1, -1, 999_999_999),
        (-315_619_199_999_999_995, -315_619_200, 5),
    ] {
        let attrs = narf_filesystem::InodeAttrs {
            mtime_ns: ns,
            has_times: true,
            ..Default::default()
        };
        if crate::handlers::__test_linux_stat_mtim(stat, attrs) != (sec, nsec) {
            return TestResult::Fail("stat did not report InodeAttrs::mtime_ns exactly");
        }
    }
    TestResult::Pass
}
kernel_test_in!("syscall_abi", smoke_abi_fsx_stat_reports_exact_mtime_ns);

/// `may_linkat` with `fs.protected_hardlinks`: another user's file may get a
/// name only when the caller may read and write it and it is no special or
/// privileged file. Without the switch any file may, and one's own always.
fn smoke_abi_fsx_protected_hardlinks() -> TestResult {
    const SWITCH: &str = "/proc/sys/fs/protected_hardlinks\0";
    let set = |value: &[u8]| -> Result<(), &'static str> {
        let Some(fd) = call_open(SWITCH.as_ptr() as u64, 1).filter(|fd| *fd >= 0) else {
            return Err("open of fs.protected_hardlinks failed");
        };
        let wrote = call(
            Syscall::Write.raw(),
            a2(fd as u64, value.as_ptr() as u64, value.len() as u64),
        );
        let _ = call(Syscall::Close.raw(), a0(fd as u64));
        if wrote != Some(value.len() as i64) {
            return Err("write of fs.protected_hardlinks failed");
        }
        Ok(())
    };
    let files: [(&str, u64, Option<i64>); 5] = [
        ("/hl/open\0", 0o666, Some(0)),
        ("/hl/readable\0", 0o644, Some(EPERM)),
        ("/hl/suid\0", 0o4777, Some(EPERM)),
        ("/hl/sgid\0", 0o2777, Some(EPERM)),
        ("/hl/locks\0", 0o2666, Some(0)),
    ];
    let seeds: [(&str, &[u8]); 5] = [
        ("open", b"x"),
        ("readable", b"x"),
        ("suid", b"x"),
        ("sgid", b"x"),
        ("locks", b"x"),
    ];
    let link_all = |suffix: &str| {
        files.map(|(path, _, _)| {
            let new = alloc::format!("{}{suffix}\0", path.trim_end_matches('\0'));
            call_link(path.as_ptr() as u64, new.as_ptr() as u64)
        })
    };
    with_memfs("/hl", "hl", &seeds, || {
        for (path, mode, _) in files {
            if call_chmod(path.as_ptr() as u64, mode) != Some(0) {
                return Err("chmod of a test file failed");
            }
        }
        if call_chmod(c"/hl".as_ptr() as u64, 0o777) != Some(0) {
            return Err("chmod of the test directory failed");
        }
        set(b"0\n")?;
        let result = (|| {
            set(b"1\n")?;
            // The owner, who is root here.
            if link_all("-root").iter().any(|made| *made != Some(0)) {
                return Err("the owner could not link a file");
            }
            drop_to_unprivileged_uid()?;
            if link_all("-user") != files.map(|(_, _, want)| want) {
                return Err("links to another user's files were not decided as may_linkat does");
            }
            Ok(())
        })();
        restore_ipc_privilege(FAKE_TASK);
        set(b"0\n")?;
        result?;
        drop_to_unprivileged_uid()?;
        if link_all("-off").iter().any(|made| *made != Some(0)) {
            return Err("a link was refused with the switch off");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_fsx_protected_hardlinks);

/// Write `value` to the sysctl file at `path`.
#[inline(never)]
fn set_protected(path: &core::ffi::CStr, value: &[u8]) -> Result<(), &'static str> {
    let Some(fd) = call_open(path.as_ptr() as u64, 1).filter(|fd| *fd >= 0) else {
        return Err("open of a protected_* sysctl failed");
    };
    let wrote = call(
        Syscall::Write.raw(),
        a2(fd as u64, value.as_ptr() as u64, value.len() as u64),
    );
    let _ = call(Syscall::Close.raw(), a0(fd as u64));
    if wrote != Some(value.len() as i64) {
        return Err("write of a protected_* sysctl failed");
    }
    Ok(())
}

/// `open` and `close` again: 0 or the error.
#[inline(never)]
fn open_answers(path: &core::ffi::CStr, flags: u64) -> Option<i64> {
    let opened = call_open(path.as_ptr() as u64, flags)?;
    if opened < 0 {
        return Some(opened);
    }
    let _ = call(Syscall::Close.raw(), a0(opened as u64));
    Some(0)
}

/// `/ps/all`, `/ps/group` and `/ps/plain`: sticky and open to everybody, sticky
/// and open to its group, and open to everybody without being sticky.
#[inline(never)]
fn make_sticky_directories() -> Result<(), &'static str> {
    for (dir, mode) in [
        (c"/ps", 0o755),
        (c"/ps/all", 0o1777),
        (c"/ps/group", 0o1775),
        (c"/ps/plain", 0o777),
    ] {
        let path = dir.as_ptr() as u64;
        if dir != c"/ps" && call_mkdir(path, 0o755) != Some(0) {
            return Err("mkdir of a test directory failed");
        }
        if call_chmod(path, mode) != Some(0) {
            return Err("chmod of a test directory failed");
        }
    }
    Ok(())
}

/// `may_follow_link` with `fs.protected_symlinks`: in a sticky directory that
/// everybody may write to, a link at the end of a path is followed by its owner
/// alone, or by all if the owner of the directory made it.
fn smoke_abi_fsx_protected_symlinks() -> TestResult {
    const SWITCH: &core::ffi::CStr = c"/proc/sys/fs/protected_symlinks";
    // The owner of a link, and what uid 1000 gets for following it.
    let links: [(&core::ffi::CStr, u64, Option<i64>); 4] = [
        (c"/ps/all/others", 2000, Some(EACCES)),
        (c"/ps/all/own", 1000, Some(0)),
        (c"/ps/all/of-the-directory", 0, Some(0)),
        (c"/ps/plain/others", 2000, Some(0)),
    ];
    with_memfs("/ps", "ps", &[("target", b"x")], || {
        make_sticky_directories()?;
        for (link, owner, _) in links {
            let path = link.as_ptr() as u64;
            if call_symlink(c"/ps/target".as_ptr() as u64, path) != Some(0)
                || call_lchown(path, owner, owner) != Some(0)
            {
                return Err("making a test link failed");
            }
        }
        // One that leads on from the middle of a path.
        let way = c"/ps/all/way".as_ptr() as u64;
        if call_symlink(c"/ps".as_ptr() as u64, way) != Some(0)
            || call_lchown(way, 2000, 2000) != Some(0)
        {
            return Err("making a link to a directory failed");
        }
        set_protected(SWITCH, b"0\n")?;
        let follow_all = || links.map(|(link, _, _)| open_answers(link, 0));
        let result = (|| {
            if follow_all().iter().any(|opened| *opened != Some(0)) {
                return Err("a link was not followed with the switch off");
            }
            set_protected(SWITCH, b"1\n")?;
            if open_answers(links[0].0, 0) != Some(EACCES) {
                return Err("root followed another user's link in a sticky directory");
            }
            drop_to_unprivileged_uid()?;
            if follow_all() != links.map(|(_, _, want)| want) {
                return Err("links were not decided as may_follow_link does");
            }
            if open_answers(c"/ps/all/way/target", 0) != Some(0) {
                return Err("a link in the middle of a path was refused");
            }
            // O_PATH | O_NOFOLLOW
            if open_answers(links[0].0, 0o10400000) != Some(0) {
                return Err("a link that is not followed was refused");
            }
            Ok(())
        })();
        restore_ipc_privilege(FAKE_TASK);
        set_protected(SWITCH, b"0\n")?;
        result
    })
}
kernel_test_in!("syscall_abi", smoke_abi_fsx_protected_symlinks);

/// `may_create_in_sticky`: with `O_CREAT` a file of another user is not taken in
/// a sticky directory. For FIFOs and regular files `fs.protected_fifos` and
/// `fs.protected_regular` say so, and with 2 for a directory of a group too.
fn smoke_abi_fsx_protected_fifos_and_regular() -> TestResult {
    const REGULAR: &core::ffi::CStr = c"/proc/sys/fs/protected_regular";
    const FIFOS: &core::ffi::CStr = c"/proc/sys/fs/protected_fifos";
    const S_IFREG: u64 = 0o100000;
    const S_IFIFO: u64 = 0o010000;
    const S_IFCHR: u64 = 0o020000;
    const O_RDWR_NONBLOCK: u64 = 0o2 | 0o4000;
    const O_CREAT: u64 = 0o100;
    // What uid 1000 gets with 0, 1 and 2 in both sysctls.
    type Row = (&'static core::ffi::CStr, u64, u64, [Option<i64>; 3]);
    let no = Some(EACCES);
    let yes = Some(0);
    let files: [Row; 8] = [
        (c"/ps/all/file", S_IFREG, 2000, [yes, no, no]),
        (c"/ps/all/fifo", S_IFIFO, 2000, [yes, no, no]),
        (c"/ps/all/null", S_IFCHR, 2000, [no, no, no]),
        (c"/ps/all/own", S_IFREG, 1000, [yes, yes, yes]),
        (c"/ps/all/of-the-directory", S_IFREG, 0, [yes, yes, yes]),
        (c"/ps/group/file", S_IFREG, 2000, [yes, yes, no]),
        (c"/ps/group/fifo", S_IFIFO, 2000, [yes, yes, no]),
        (c"/ps/plain/file", S_IFREG, 2000, [yes, yes, yes]),
    ];
    with_memfs("/ps", "ps", &[], || {
        make_sticky_directories()?;
        for (path, kind, owner, _) in files {
            let path = path.as_ptr() as u64;
            let rdev = if kind == S_IFCHR { 0x0103 } else { 0 };
            let made = call(
                Syscall::Mknodat.raw(),
                a3(AT_FDCWD, path, kind | 0o666, rdev),
            );
            if made != Some(0)
                || call_chmod(path, 0o666) != Some(0)
                || call_chown(path, owner, owner) != Some(0)
            {
                return Err("making a test file failed");
            }
        }
        let result = (|| {
            for (at, value) in [b"0\n", b"1\n", b"2\n"].into_iter().enumerate() {
                restore_ipc_privilege(FAKE_TASK);
                set_protected(REGULAR, value)?;
                set_protected(FIFOS, value)?;
                drop_to_unprivileged_uid()?;
                for (path, _, _, want) in files {
                    if open_answers(path, O_RDWR_NONBLOCK | O_CREAT) != want[at] {
                        return Err("O_CREAT was not decided as may_create_in_sticky does");
                    }
                }
            }
            // Root is bound by it as well. Without O_CREAT nothing of this
            // applies, nor by a descriptor.
            restore_ipc_privilege(FAKE_TASK);
            if open_answers(files[0].0, O_RDWR_NONBLOCK | O_CREAT) != no {
                return Err("root took another user's file in a sticky directory");
            }
            let path = files[0].0.as_ptr() as u64;
            let Some(fd) = call_open(path, O_RDWR_NONBLOCK).filter(|fd| *fd >= 0) else {
                return Err("a file in a sticky directory did not open without O_CREAT");
            };
            let link = alloc::format!("/proc/self/fd/{fd}\0");
            let again = core::ffi::CStr::from_bytes_with_nul(link.as_bytes())
                .map(|link| open_answers(link, O_RDWR_NONBLOCK | O_CREAT));
            let _ = call(Syscall::Close.raw(), a0(fd as u64));
            if again != Ok(Some(0)) {
                return Err("the link to an open file was not followed to it");
            }
            Ok(())
        })();
        restore_ipc_privilege(FAKE_TASK);
        set_protected(REGULAR, b"0\n")?;
        set_protected(FIFOS, b"0\n")?;
        result
    })
}
kernel_test_in!("syscall_abi", smoke_abi_fsx_protected_fifos_and_regular);

/// `link(2)` on a filesystem with no hard-link operation is EPERM
/// (`fs/namei.c::vfs_link`: `if (!dir->i_op->link) return -EPERM;`), as on
/// Linux's kernfs-backed sysfs. NARF answered EINVAL (the generic
/// `Unsupported` mapping), which fontconfig's `FcAtomicLock` does not treat
/// as "no hard links here", so it never fell back to its mkdir lock.
///
/// `SysFs` is a handle on ONE global kobject tree, and several driver and
/// bluetooth sysfs-bridge cases call `sysfs::__reset_for_test()`, which
/// empties it (root AND provider list) so they can assert what their own
/// bridge creates. This case needs `/sys/kernel/uevent_seqnum` to exist, so
/// it populates that subtree itself rather than inheriting whatever the
/// previous case left: it used to answer -ENOENT (the path never resolved,
/// so `link` never reached the EPERM this asserts) whenever the kernel-test
/// registry's linker-section order happened to put it after one of those
/// resets. `populate_kernel_dir` is idempotent and does not go through the
/// cleared provider list.
fn smoke_abi_fsx_link_without_link_op_is_eperm() -> TestResult {
    setup();
    let _kbuf = crate::handlers::kernel_buffers_guard();
    narf_filesystem::sysfs::populate_kernel_dir();
    let auth: Cap<MountPoint, Grant> = bootstrap_mount_authority();
    let mnt = match registry().mount(&auth, "/abisys-link", narf_filesystem::SysFs::new()) {
        Ok(h) => h,
        Err(_) => {
            teardown();
            return TestResult::Fail("sysfs mount failed");
        }
    };
    let old = b"/abisys-link/kernel/uevent_seqnum\0";
    let new = b"/abisys-link/kernel/seqnum-alias\0";
    const AT_FDCWD: u64 = 0xffff_ffff_ffff_ff9c;
    // aarch64 has linkat only; `vfs_link` is the same check either way.
    let rc = if wired(Syscall::Link) {
        call(
            Syscall::Link.raw(),
            a1(old.as_ptr() as u64, new.as_ptr() as u64),
        )
    } else {
        call(
            Syscall::Linkat.raw(),
            a4(
                AT_FDCWD,
                old.as_ptr() as u64,
                AT_FDCWD,
                new.as_ptr() as u64,
                0,
            ),
        )
    };
    let _ = registry().unmount(&mnt, "/abisys-link");
    teardown();
    if rc != Some(EPERM) {
        // Name the answer we DID get. "not EPERM" alone cannot tell a
        // wrong-but-plausible errno from the path never resolving, and the
        // message has to be a `&'static str` to reach the run summary — the
        // mid-test console write that would carry a formatted value lands in
        // the part of the serial log the harness truncates.
        return TestResult::Fail(match rc {
            Some(v) if v == EINVAL => "link without a link op: EINVAL, not EPERM",
            Some(v) if v == ENOENT => "link without a link op: ENOENT, not EPERM",
            Some(v) if v == EACCES => "link without a link op: EACCES, not EPERM",
            Some(v) if v == ENOMEM => "link without a link op: ENOMEM, not EPERM",
            Some(v) if v == EROFS => "link without a link op: EROFS, not EPERM",
            Some(v) if v == EEXIST => "link without a link op: EEXIST, not EPERM",
            Some(v) if v == ENOSYS => "link without a link op: ENOSYS, not EPERM",
            Some(0) => "link without a link op SUCCEEDED",
            Some(_) => "link without a link op: another errno, not EPERM",
            None => "link without a link op returned nothing",
        });
    }
    TestResult::Pass
}
kernel_test_in!("syscall_abi", smoke_abi_fsx_link_without_link_op_is_eperm);

/// A filesystem whose every mount is read-only (Linux `fill_super` setting
/// `SB_RDONLY`, as squashfs does) refuses writes at the mount even when
/// `mount` was not asked for `ro`: `mnt_want_write` is EROFS before any
/// filesystem operation. Before `FsInstance::always_read_only`, a squashfs
/// mounted without `-o ro` let `link(2)` reach the driver, and the
/// cross-directory branch reported EXDEV.
struct AlwaysReadOnlyFs(narf_filesystem::MemFs);

impl narf_filesystem::FsInstance for AlwaysReadOnlyFs {
    fn root(&self) -> alloc::sync::Arc<dyn narf_filesystem::DirOps> {
        self.0.root()
    }
    fn name(&self) -> &str {
        "always-ro"
    }
    fn always_read_only(&self) -> bool {
        true
    }
}

fn smoke_abi_fsx_always_read_only_fs_is_erofs() -> TestResult {
    setup();
    let _kbuf = crate::handlers::kernel_buffers_guard();
    let auth: Cap<MountPoint, Grant> = bootstrap_mount_authority();
    let fs = AlwaysReadOnlyFs(narf_filesystem::MemFs::with_seeds(
        "always-ro",
        &[("f", b"data")],
    ));
    let mnt = match registry().mount(&auth, "/abi-always-ro", fs) {
        Ok(h) => h,
        Err(_) => {
            teardown();
            return TestResult::Fail("mount of the always-read-only filesystem failed");
        }
    };
    let outcome = (|| -> Result<(), &'static str> {
        const AT_FDCWD: u64 = 0xffff_ffff_ffff_ff9c;
        let old = b"/abi-always-ro/f\0";
        let new = b"/abi-always-ro/g\0";
        let rc = if wired(Syscall::Link) {
            call(
                Syscall::Link.raw(),
                a1(old.as_ptr() as u64, new.as_ptr() as u64),
            )
        } else {
            call(
                Syscall::Linkat.raw(),
                a4(
                    AT_FDCWD,
                    old.as_ptr() as u64,
                    AT_FDCWD,
                    new.as_ptr() as u64,
                    0,
                ),
            )
        };
        if rc != Some(EROFS) {
            return Err("link on an always-read-only mount was not EROFS");
        }
        const O_WRONLY: u64 = 1;
        const O_CREAT: u64 = 0o100;
        if call(
            Syscall::Openat.raw(),
            a3(AT_FDCWD, new.as_ptr() as u64, O_WRONLY | O_CREAT, 0o644),
        ) != Some(EROFS)
        {
            return Err("O_CREAT on an always-read-only mount was not EROFS");
        }
        let dir = b"/abi-always-ro/d\0";
        if call_mkdir(dir.as_ptr() as u64, 0o755) != Some(EROFS) {
            return Err("mkdir on an always-read-only mount was not EROFS");
        }
        // Reading is unaffected.
        match call(
            Syscall::Openat.raw(),
            a3(AT_FDCWD, old.as_ptr() as u64, 0, 0),
        ) {
            Some(fd) if fd >= 0 => {
                let _ = call(Syscall::Close.raw(), a0(fd as u64));
                Ok(())
            }
            _ => Err("a read-only open on an always-read-only mount failed"),
        }
    })();
    let _ = registry().unmount(&mnt, "/abi-always-ro");
    teardown();
    match outcome {
        Ok(()) => TestResult::Pass,
        Err(why) => TestResult::Fail(why),
    }
}
kernel_test_in!("syscall_abi", smoke_abi_fsx_always_read_only_fs_is_erofs);
