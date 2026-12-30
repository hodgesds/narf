// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Linux syscall ABI conformance — which filesystem types the owner of a user
//! namespace may mount (`mount_capable`, `FS_USERNS_MOUNT`), whose superblocks
//! it may reconfigure (`sb->s_user_ns`), whose set-user-ID files an exec
//! honours (`mnt_may_suid`), and what it may not do to the mounts it was given
//! (`MNT_LOCKED`, `MNT_LOCK_*`, `mount_too_revealing`).

use alloc::sync::Arc;
use core::ffi::CStr;
use core::sync::atomic::{AtomicUsize, Ordering};

use narf_filesystem::{FileSystemType, FsError, FsInstance, MountRequest};

use crate::abi_test_support::*;
use crate::namespaces::{global_user, HeldNs, IdMapEntry, NsFd, UserNamespace};
use narf_lib::tcb_arena::TcbArc;

const CLONE_FS: u64 = 0x0000_0200;
const CLONE_NEWNS: u64 = 0x0002_0000;
const CLONE_NEWIPC: u64 = 0x0800_0000;
const CLONE_NEWUSER: u64 = 0x1000_0000;
const CLONE_NEWNET: u64 = 0x4000_0000;
const MS_RDONLY: u64 = 1;
const MS_NOSUID: u64 = 1 << 1;
const MS_NODEV: u64 = 1 << 2;
const MS_NOEXEC: u64 = 1 << 3;
const MS_REMOUNT: u64 = 1 << 5;
const MS_NOATIME: u64 = 1 << 10;
const MS_BIND: u64 = 1 << 12;
const MS_MOVE: u64 = 1 << 13;
const MS_REC: u64 = 1 << 14;
const MNT_DETACH: u64 = 2;
const FSCONFIG_SET_FLAG: u64 = 0;
const FSCONFIG_CMD_CREATE: u64 = 6;
const FSCONFIG_CMD_RECONFIGURE: u64 = 7;
const FSCONFIG_CMD_CREATE_EXCL: u64 = 8;
const OPEN_TREE_CLONE: u64 = 1;
const AT_EMPTY_PATH: u64 = 0x1000;
const O_PATH: u64 = 0o10_000_000;
const AT_RECURSIVE: u64 = 0x8000;
const MOVE_MOUNT_F_EMPTY_PATH: u64 = 4;
const MOUNT_ATTR_RDONLY: u64 = 1;
const MOUNT_ATTR_NOSYMFOLLOW: u64 = 0x0020_0000;

const TARGET: &CStr = c"/abi-mount-owner";
/// Registered by the cases with no owner named, as every driver does.
const FIXTURE: &CStr = c"abi-mount-owner-fs";

/// How often the fixture's constructor ran.
static BUILDS: AtomicUsize = AtomicUsize::new(0);

fn build_fixture(_request: &MountRequest<'_>) -> Result<TcbArc<dyn FsInstance>, FsError> {
    BUILDS.fetch_add(1, Ordering::Relaxed);
    Ok(TcbArc::new(MemFs::new("abi-mount-owner-fs")))
}

fn mount_at(target: &CStr, fs_type: &CStr, flags: u64, data: &CStr) -> Option<i64> {
    call(
        Syscall::Mount.raw(),
        a4(
            c"none".as_ptr() as u64,
            target.as_ptr() as u64,
            fs_type.as_ptr() as u64,
            flags,
            data.as_ptr() as u64,
        ),
    )
}

fn mount(fs_type: &CStr, data: &CStr) -> Option<i64> {
    mount_at(TARGET, fs_type, 0, data)
}

/// `mount -o remount` of what is mounted at `target`.
fn remount(target: &CStr, flags: u64, data: &CStr) -> Option<i64> {
    mount_at(target, c"", MS_REMOUNT | flags, data)
}

/// `fsconfig(context, command, NULL, NULL, 0)`.
fn command(context: i64, command: u64) -> Option<i64> {
    call(
        Syscall::Fsconfig.raw(),
        a4(context as u64, command, 0, 0, 0),
    )
}

fn create(context: i64) -> Option<i64> {
    command(context, FSCONFIG_CMD_CREATE)
}

fn unshare(flags: u64) -> Result<(), &'static str> {
    if call(Syscall::Unshare.raw(), a0(flags)) != Some(0) {
        return Err("unshare failed");
    }
    Ok(())
}

/// Run `body` as an unprivileged user in a user and mount namespace of its
/// own, with the fixture registered.
fn as_namespace_owner(body: impl FnOnce() -> Result<(), &'static str>) -> TestResult {
    with_setup(|| {
        root_mount_points(&[
            "/abi-mount-owner",
            "/abi-mount-owner-a",
            "/abi-mount-owner-b",
            "/abi-mount-owner-proc",
            "/abi-mount-owner-sys",
        ]);
        narf_filesystem::register_fs_type(FileSystemType::new("abi-mount-owner-fs", build_fixture));
        BUILDS.store(0, Ordering::Relaxed);
        let result = (|| {
            // The host's root may mount it. In a namespace, so that the mount
            // goes with the case.
            unshare(CLONE_NEWNS)?;
            if mount(FIXTURE, c"") != Some(0) || BUILDS.load(Ordering::Relaxed) != 1 {
                return Err("the host could not mount a type without an owner");
            }
            // What shows all of proc and sysfs in the namespace.
            if mount_at(c"/abi-mount-owner-proc", c"proc", 0, c"") != Some(0)
                || mount_at(c"/abi-mount-owner-sys", c"sysfs", 0, c"") != Some(0)
            {
                return Err("the host could not mount proc and sysfs");
            }
            drop_to_unprivileged_uid()?;
            unshare(CLONE_NEWUSER | CLONE_NEWNS)?;
            body()
        })();
        narf_filesystem::unregister_fs_type_if("abi-mount-owner-fs", build_fixture);
        result
    })
}

fn smoke_abi_mount_owner_host_types_need_the_host() -> TestResult {
    as_namespace_owner(|| {
        for fs_type in [
            FIXTURE,
            c"ext4",
            c"vfat",
            c"btrfs",
            c"squashfs",
            c"devtmpfs",
            c"debugfs",
            c"tracefs",
            c"securityfs",
            c"efivarfs",
        ] {
            if mount(fs_type, c"") != Some(EPERM) {
                return Err("mount(2) of a type of the host's is not EPERM in a user namespace");
            }
            // `fsopen` asks only `may_mount`.
            let context = call(Syscall::Fsopen.raw(), a1(fs_type.as_ptr() as u64, 0));
            let Some(context) = context.filter(|fd| *fd >= 0) else {
                return Err("fsopen of a known type failed for the namespace's owner");
            };
            // Twice: the refusal leaves the context as it was.
            for _ in 0..2 {
                if create(context) != Some(EPERM) {
                    return Err("fsconfig(CMD_CREATE) of a type of the host's is not EPERM");
                }
            }
            let _ = call(Syscall::Close.raw(), a0(context as u64));
        }
        if BUILDS.load(Ordering::Relaxed) != 1 {
            return Err("a refused mount ran the filesystem's constructor");
        }
        // An unknown type is still that first.
        if mount(c"abi-no-such-fs", c"") != Some(ENODEV) {
            return Err("mount(2) of an unknown type is not ENODEV");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_mount_owner_host_types_need_the_host
);

fn smoke_abi_mount_owner_types_for_user_namespaces() -> TestResult {
    as_namespace_owner(|| {
        for (fs_type, data) in [
            (c"devpts", c"newinstance"),
            (c"ramfs", c""),
            (c"tmpfs", c""),
            (
                c"overlay",
                c"lowerdir=/abi-mount-owner-a:/abi-mount-owner-b",
            ),
        ] {
            if mount(fs_type, data) != Some(0) {
                return Err("a type made for user namespaces was refused to a namespace's owner");
            }
        }
        let context = call(Syscall::Fsopen.raw(), a1(c"tmpfs".as_ptr() as u64, 0));
        if !context.is_some_and(|fd| fd >= 0 && create(fd) == Some(0)) {
            return Err("fsconfig(CMD_CREATE) of a tmpfs was refused to a namespace's owner");
        }
        // Each of these shows a namespace that is still the host's.
        for fs_type in [c"proc", c"sysfs", c"mqueue", c"cgroup2"] {
            if mount(fs_type, c"") != Some(EPERM) {
                return Err("a view of a namespace of the host's was not refused");
            }
        }
        unshare(CLONE_NEWNET | CLONE_NEWIPC)?;
        if mount(c"sysfs", c"") != Some(0) || mount(c"mqueue", c"") != Some(0) {
            return Err("the owner of the network and IPC namespaces could not mount theirs");
        }
        // `unshare(CLONE_NEWPID)` is for the children; put the task itself in.
        if mount(c"proc", c"") != Some(EPERM) {
            return Err("proc of the host's PID namespace was not refused");
        }
        crate::pid_ns::unshare_pid_ns(FAKE_TASK, FAKE_TASK);
        if mount(c"proc", c"") != Some(0) {
            return Err("the owner of the PID namespace could not mount its proc");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_mount_owner_types_for_user_namespaces
);

#[cfg(feature = "cgroup")]
fn smoke_abi_mount_owner_cgroup_namespace() -> TestResult {
    const CLONE_NEWCGROUP: u64 = 0x0200_0000;
    let before = narf_filesystem::cgroupfs::cgroup_namespace_of(FAKE_TASK);
    let result = as_namespace_owner(|| {
        unshare(CLONE_NEWCGROUP)?;
        if mount(c"cgroup2", c"") != Some(0) {
            return Err("the owner of the cgroup namespace could not mount its cgroups");
        }
        Ok(())
    });
    narf_filesystem::cgroupfs::install_cgroup_namespace(FAKE_TASK, before);
    result
}
#[cfg(feature = "cgroup")]
kernel_test_in!("syscall_abi", smoke_abi_mount_owner_cgroup_namespace);

/// The filesystem mounted at `path`, whether its superblock is read-only, and
/// its options.
fn superblock(path: &str) -> Result<(bool, alloc::string::String), &'static str> {
    use narf_filesystem::sb_flags;
    let fs = crate::handlers::current_fs_arc_at(path).ok_or("nothing is mounted there")?;
    let read_only = sb_flags::of(&fs) & sb_flags::RDONLY != 0;
    Ok((read_only, fs.show_options()))
}

/// Make the task the host's root again, in the namespaces it is in otherwise.
fn become_host_root() {
    crate::handlers::__test_uidgid_reset();
    crate::handlers::__test_caps_reset();
    crate::cred::update(FAKE_TASK, |cred| cred.user_ns = None);
}

/// `do_remount`, `vfs_cmd_reconfigure`: `ns_capable(sb->s_user_ns,
/// CAP_SYS_ADMIN)`. The owner of a mount namespace has the mounts in it to
/// itself, but not the superblocks, unless they were made in its user
/// namespace.
fn smoke_abi_mount_owner_reconfigures_its_own_superblocks() -> TestResult {
    with_setup(|| {
        let host = [
            (c"/abi-mount-owner-a", "/abi-mount-owner-a", c"tmpfs", c""),
            (
                c"/abi-mount-owner-b",
                "/abi-mount-owner-b",
                c"devpts",
                c"newinstance,mode=620",
            ),
        ];
        root_mount_points(&[
            "/abi-mount-owner",
            "/abi-mount-owner-sys",
            host[0].1,
            host[1].1,
        ]);
        unshare(CLONE_NEWNS)?;
        if mount_at(c"/abi-mount-owner-sys", c"sysfs", 0, c"") != Some(0) {
            return Err("the host could not mount sysfs");
        }
        for (target, _, fs_type, data) in host {
            if mount_at(target, fs_type, 0, data) != Some(0) {
                return Err("the host could not mount its filesystems");
            }
        }
        drop_to_unprivileged_uid()?;
        unshare(CLONE_NEWUSER | CLONE_NEWNS)?;

        for (target, path, ..) in host {
            let before = superblock(path)?;
            for flags in [0, MS_RDONLY] {
                if remount(target, flags, c"mode=666") != Some(EPERM) {
                    return Err("remount of a superblock of the host's is not EPERM");
                }
            }
            let picked = call(
                Syscall::Fspick.raw(),
                a2(AT_FDCWD, target.as_ptr() as u64, 0),
            );
            let Some(picked) = picked.filter(|fd| *fd >= 0) else {
                return Err("fspick of a mount failed for the namespace's owner");
            };
            if command(picked, FSCONFIG_CMD_RECONFIGURE) != Some(EPERM) {
                return Err("CMD_RECONFIGURE of a superblock of the host's is not EPERM");
            }
            // The context is `FS_CONTEXT_FAILED` then.
            if command(picked, FSCONFIG_CMD_RECONFIGURE) != Some(EBUSY) {
                return Err("a refused CMD_RECONFIGURE did not end the context");
            }
            let _ = call(Syscall::Close.raw(), a0(picked as u64));
            if superblock(path)? != before {
                return Err("a refused remount changed the host's superblock");
            }
            // The mount itself is its own (`do_reconfigure_mnt`).
            if remount(target, MS_BIND | MS_RDONLY, c"") != Some(0) {
                return Err("the owner of the namespace could not change a mount in it");
            }
            let flags = crate::handlers::current_mount_flags_exact(path);
            if flags.is_none_or(|flags| flags & narf_filesystem::mnt_flags::READONLY == 0)
                || superblock(path)? != before
            {
                return Err("a bind remount did not change the mount alone");
            }
        }

        // What it made itself, by either interface.
        for (fs_type, data) in [(c"tmpfs", c"mode=700"), (c"devpts", c"mode=600")] {
            if mount(fs_type, c"") != Some(0) {
                return Err("the owner of the namespace could not mount");
            }
            if remount(TARGET, MS_RDONLY, data) != Some(0) || !superblock("/abi-mount-owner")?.0 {
                return Err("the owner of the namespace could not remount its own filesystem");
            }
        }
        let context = call(Syscall::Fsopen.raw(), a1(c"tmpfs".as_ptr() as u64, 0));
        let Some(context) = context.filter(|fd| *fd >= 0 && create(*fd) == Some(0)) else {
            return Err("the owner of the namespace could not make a tmpfs");
        };
        let detached = call(Syscall::Fsmount.raw(), a2(context as u64, 0, 0));
        let set = call(
            Syscall::Fsconfig.raw(),
            a4(
                context as u64,
                FSCONFIG_SET_FLAG,
                c"ro".as_ptr() as u64,
                0,
                0,
            ),
        );
        if detached.is_none_or(|fd| fd < 0)
            || set != Some(0)
            || command(context, FSCONFIG_CMD_RECONFIGURE) != Some(0)
        {
            return Err("the owner of the namespace could not reconfigure a detached mount");
        }
        // `fc->global`: there is one sysfs, the host's, whoever mounts it.
        unshare(CLONE_NEWNET)?;
        if mount(c"sysfs", c"") != Some(0) {
            return Err("the owner of the network namespace could not mount sysfs");
        }
        if remount(TARGET, MS_RDONLY, c"") != Some(EPERM)
            || remount(TARGET, MS_BIND | MS_RDONLY, c"") != Some(0)
        {
            return Err("sysfs was not the host's");
        }
        if mount(c"tmpfs", c"") != Some(0) {
            return Err("mounting a tmpfs for the host to remount failed");
        }

        // The host's root administers all of them.
        become_host_root();
        for target in [TARGET, host[0].0] {
            if remount(target, MS_RDONLY, c"") != Some(0) || remount(target, 0, c"") != Some(0) {
                return Err("the host's root could not remount a filesystem");
            }
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_mount_owner_reconfigures_its_own_superblocks
);

fn ns_fd(held: HeldNs) -> Result<u64, &'static str> {
    let entry = crate::fd::FdEntry {
        ops: NsFd::new(held),
        offset: 0,
        flags: 0,
        status_flags: 0,
    };
    (crate::fd::install(FAKE_TASK, entry).map(u64::from)).ok_or("could not install an ns fd")
}

/// `userns_install`, `mntns_install`: -EINVAL while another task has the same
/// root and working directory (`fs->users != 1`). For a user namespace it comes
/// before -EPERM, for a mount namespace after it.
fn smoke_abi_mount_owner_setns_wants_a_root_of_its_own() -> TestResult {
    const SHARER: u64 = FAKE_TASK + 3;
    with_setup(|| {
        unshare(CLONE_FS)?;
        unshare(CLONE_NEWNS)?;
        let user_ns = UserNamespace::new_child(global_user(), 0);
        let user = ns_fd(HeldNs::User(Arc::clone(&user_ns)))?;
        let mount_ns = crate::handlers::current_mount_namespace().ok_or("no mount namespace")?;
        let mount = ns_fd(HeldNs::Mnt(mount_ns))?;
        let setns = |fd, flavour| call(Syscall::Setns.raw(), a1(fd, flavour));

        crate::handlers::fs_fork(FAKE_TASK, SHARER, true);
        let shared = [setns(mount, CLONE_NEWNS), setns(user, CLONE_NEWUSER)];
        crate::handlers::__test_set_caps(FAKE_TASK, 0, 0);
        let powerless = [setns(mount, CLONE_NEWNS), setns(user, CLONE_NEWUSER)];
        crate::handlers::__test_caps_reset();
        crate::handlers::__test_fs_release(SHARER);
        if shared != [Some(EINVAL); 2] {
            return Err("setns with a shared root and working directory is not EINVAL");
        }
        if powerless != [Some(EPERM), Some(EINVAL)] {
            return Err("setns without capabilities failed in the wrong order");
        }
        if crate::namespaces::current_user_ns(FAKE_TASK).id() == user_ns.id() {
            return Err("a refused setns changed the user namespace");
        }
        if setns(mount, CLONE_NEWNS) != Some(0) || setns(user, CLONE_NEWUSER) != Some(0) {
            return Err("setns failed for a task with a root of its own");
        }
        if crate::namespaces::current_user_ns(FAKE_TASK).id() != user_ns.id() {
            return Err("setns did not change the user namespace");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_mount_owner_setns_wants_a_root_of_its_own
);

/// A user namespace below `parent` that has the ids of the host.
fn user_ns_below(parent: Arc<UserNamespace>) -> Result<Arc<UserNamespace>, &'static str> {
    let ns = UserNamespace::new_child(parent, 0);
    let entries = || {
        alloc::vec![IdMapEntry {
            inner_start: 0,
            outer_start: 0,
            count: 10_000,
        }]
    };
    if ns.write_uid_map(entries()).is_err() || ns.write_gid_map(entries()).is_err() {
        return Err("writing the ID maps failed");
    }
    Ok(ns)
}

/// `mnt_may_suid`, for a program with the set-user-ID bit and a file
/// capability, run by its path and through a descriptor after it lost its name:
/// both count when its mount allows it, is one of the caller's mount namespace,
/// and is of a filesystem that belongs to the caller's user namespace or one
/// above it.
fn smoke_abi_mount_owner_exec_honours_whose_set_id_bits() -> TestResult {
    const PROGRAM: &CStr = c"/abi-mount-owner/prog";
    const OWNER: u32 = 4200;
    const CALLER: u32 = 1200;
    const CAP_NET_RAW: u64 = 1 << 13;
    const NOSUID: u64 = narf_filesystem::mnt_flags::NOSUID;

    struct Case {
        /// Whose the filesystem is.
        owner: Option<Arc<UserNamespace>>,
        /// Where the caller is.
        caller: Option<Arc<UserNamespace>>,
        flags: u64,
        /// The caller leaves the mount namespace before it uses the descriptor.
        leaves: bool,
        honoured: [bool; 2],
        msg: &'static str,
    }

    // `vfs_cap_data` revision 2 with the effective bit: cap_net_raw+ep.
    let mut file_caps = [0u8; 20];
    file_caps[0..4].copy_from_slice(&0x0200_0001u32.to_le_bytes());
    file_caps[4..8].copy_from_slice(&(CAP_NET_RAW as u32).to_le_bytes());
    let image = crate::abi_execve_pagein_tests::build_exec_elf(1, 1, 1);

    let run = |case: &Case| -> Result<[bool; 2], &'static str> {
        let fs: TcbArc<dyn FsInstance> = TcbArc::new(MemFs::with_seeds(
            "abi-mount-owner-fs",
            &[("prog", image.as_slice())],
        ));
        let owner = (case.owner.clone()).map(|ns| ns as Arc<dyn narf_filesystem::NsOwner>);
        narf_filesystem::super_owner::record(&fs, owner);
        let auth = bootstrap_mount_authority();
        crate::handlers::current_mount_arc_with_flags(&auth, "/abi-mount-owner", fs, case.flags)
            .map(|_| ())
            .map_err(|_| "mounting the program's filesystem failed")?;
        let program = PROGRAM.as_ptr() as u64;
        // A change of owner takes the bit and the capability away, so it is first.
        if call_chown(program, u64::from(OWNER), u64::from(OWNER)) != Some(0)
            || call_chmod(program, 0o4755) != Some(0)
        {
            return Err("making the program set-user-ID failed");
        }
        let capability = call(
            Syscall::Setxattr.raw(),
            a4(
                program,
                c"security.capability".as_ptr() as u64,
                file_caps.as_ptr() as u64,
                file_caps.len() as u64,
                0,
            ),
        );
        if capability != Some(0) {
            return Err("giving the program a capability failed");
        }
        let opened = call_open(program, 0).filter(|fd| *fd >= 0);
        let fd = opened.ok_or("opening the program failed")? as u64;

        // An exec that succeeds ends in -ENOSYS: the harness has no user task
        // to enter the new image with.
        let exec = |by_descriptor: bool| -> Result<bool, &'static str> {
            if let Some(ns) = &case.caller {
                crate::namespaces::__test_setns_user(FAKE_TASK, Arc::clone(ns));
            }
            crate::handlers::__test_set_all_ids(FAKE_TASK, CALLER, CALLER);
            crate::handlers::__test_set_caps(FAKE_TASK, 0, 0);
            let end = if by_descriptor {
                call(
                    Syscall::Execveat.raw(),
                    a4(fd, c"".as_ptr() as u64, 0, 0, AT_EMPTY_PATH),
                )
            } else {
                call(Syscall::Execve.raw(), a2(program, 0, 0))
            };
            let euid = crate::cred::read(FAKE_TASK, |cred| cred.ids.euid);
            let permitted = crate::handlers::__test_caps_permitted(FAKE_TASK);
            become_host_root();
            if end != Some(ENOSYS) {
                return Err("the program did not run");
            }
            match (euid, permitted) {
                (OWNER, CAP_NET_RAW) => Ok(true),
                (CALLER, 0) => Ok(false),
                _ => Err("the bit and the capability of a program did not go together"),
            }
        };
        let by_path = exec(false)?;
        if call_unlink(program) != Some(0) {
            return Err("removing the program failed");
        }
        if case.leaves {
            unshare(CLONE_NEWNS)?;
        }
        let by_descriptor = exec(true)?;
        let _ = call(Syscall::Close.raw(), a0(fd));
        let _ = call(
            Syscall::Umount2.raw(),
            a1(TARGET.as_ptr() as u64, MNT_DETACH),
        );
        Ok([by_path, by_descriptor])
    };

    let result = with_setup(|| {
        crate::handlers::__test_prctl_reset();
        root_mount_points(&["/abi-mount-owner"]);
        unshare(CLONE_NEWNS)?;
        let container = user_ns_below(global_user())?;
        let nested = user_ns_below(Arc::clone(&container))?;
        let other = user_ns_below(global_user())?;
        let case = |owner: Option<&Arc<UserNamespace>>,
                    caller: Option<&Arc<UserNamespace>>,
                    honoured: bool,
                    msg: &'static str| Case {
            owner: owner.cloned(),
            caller: caller.cloned(),
            flags: 0,
            leaves: false,
            honoured: [honoured; 2],
            msg,
        };
        let cases = [
            case(
                None,
                None,
                true,
                "an exec did not honour a filesystem of the host's",
            ),
            case(
                None,
                Some(&container),
                true,
                "an exec in a user namespace did not honour a filesystem of the host's",
            ),
            case(
                Some(&container),
                Some(&container),
                true,
                "an exec did not honour a filesystem of its own user namespace",
            ),
            case(
                Some(&container),
                Some(&nested),
                true,
                "an exec did not honour a filesystem of the user namespace above",
            ),
            case(
                Some(&container),
                None,
                false,
                "the host honoured a filesystem of a user namespace",
            ),
            case(
                Some(&container),
                Some(&other),
                false,
                "an exec honoured a filesystem of a user namespace beside its own",
            ),
            Case {
                flags: NOSUID,
                ..case(None, None, false, "an exec honoured a nosuid mount")
            },
            Case {
                leaves: true,
                honoured: [true, false],
                ..case(
                    None,
                    None,
                    true,
                    "an exec honoured a mount of another mount namespace",
                )
            },
        ];
        for case in &cases {
            if run(case)? != case.honoured {
                return Err(case.msg);
            }
        }
        Ok(())
    });
    // The program that ran last has its filesystem in use.
    crate::proc_identity::clear(FAKE_TASK);
    let _ = narf_filesystem::__test_flush_deactivations();
    result
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_mount_owner_exec_honours_whose_set_id_bits
);

/// `mount(source, target, NULL, flags, NULL)`.
fn bind_or_move(source: &CStr, target: &CStr, flags: u64) -> Option<i64> {
    call(
        Syscall::Mount.raw(),
        a4(source.as_ptr() as u64, target.as_ptr() as u64, 0, flags, 0),
    )
}

fn umount(target: &CStr, flags: u64) -> Option<i64> {
    call(Syscall::Umount2.raw(), a1(target.as_ptr() as u64, flags))
}

fn open_tree(dir: u64, path: &CStr, flags: u64) -> Option<i64> {
    call(
        Syscall::OpenTree.raw(),
        a2(dir, path.as_ptr() as u64, flags),
    )
}

/// `mount_setattr(dir, path, flags, { attr_set, attr_clr })`.
fn mount_setattr(dir: u64, path: &CStr, flags: u64, set: u64, clear: u64) -> Option<i64> {
    let attr = [set, clear, 0, 0];
    call(
        Syscall::MountSetattr.raw(),
        a4(
            dir,
            path.as_ptr() as u64,
            flags,
            attr.as_ptr() as u64,
            core::mem::size_of_val(&attr) as u64,
        ),
    )
}

fn check(ok: bool, msg: &'static str) -> Result<(), &'static str> {
    if ok {
        Ok(())
    } else {
        Err(msg)
    }
}

/// `lock_mnt_tree`: the mounts that a namespace of another user namespace was
/// made with stay on each other there, in every copy of them. Its owner has the
/// tree as a whole, and what it mounts itself.
fn smoke_abi_mount_owner_mounts_stay_in_place() -> TestResult {
    const PLACE: &CStr = c"/abi-mount-owner/dir";
    const COPY: &CStr = c"/abi-mount-owner-b";
    const COPIED_PLACE: &CStr = c"/abi-mount-owner-b/dir";
    const UP: &CStr = c"/abi-mount-owner/up";
    const BELOW_UP: &CStr = c"/abi-mount-owner/up/dir";
    with_setup(|| {
        root_mount_points(&[
            "/abi-mount-owner",
            "/abi-mount-owner-a",
            "/abi-mount-owner-b",
        ]);
        unshare(CLONE_NEWNS)?;
        check(
            mount(c"tmpfs", c"") == Some(0)
                && [PLACE, UP, BELOW_UP, c"/abi-mount-owner/free"]
                    .iter()
                    .all(|dir| call_mkdir(dir.as_ptr() as u64, 0o755) == Some(0))
                && mount_at(PLACE, c"tmpfs", 0, c"") == Some(0)
                && mount_at(BELOW_UP, c"tmpfs", 0, c"") == Some(0),
            "the host could not mount one tmpfs on another",
        )?;
        drop_to_unprivileged_uid()?;
        unshare(CLONE_NEWUSER | CLONE_NEWNS)?;

        for target in [PLACE, TARGET] {
            check(
                umount(target, 0) == Some(EINVAL) && umount(target, MNT_DETACH) == Some(EINVAL),
                "umount2 of a mount of the host's is not EINVAL",
            )?;
            check(
                bind_or_move(target, COPY, MS_MOVE) == Some(EINVAL),
                "a move of a mount of the host's is not EINVAL",
            )?;
        }
        let moved = call(
            Syscall::MoveMount.raw(),
            a4(
                AT_FDCWD,
                PLACE.as_ptr() as u64,
                AT_FDCWD,
                COPY.as_ptr() as u64,
                0,
            ),
        );
        check(
            moved == Some(EINVAL),
            "move_mount of a mount of the host's is not EINVAL",
        )?;
        check(
            bind_or_move(TARGET, COPY, MS_BIND) == Some(EINVAL)
                && open_tree(AT_FDCWD, TARGET, OPEN_TREE_CLONE) == Some(EINVAL),
            "a clone without a mount that is locked in place is not EINVAL",
        )?;
        check(
            mount_at(
                COPY,
                c"overlay",
                0,
                c"lowerdir=/abi-mount-owner:/abi-mount-owner-a",
            ) == Some(EINVAL),
            "an overlay layer without a mount that is locked in place is not EINVAL",
        )?;

        // The place itself, and the whole tree.
        check(
            bind_or_move(PLACE, COPY, MS_BIND) == Some(0) && umount(COPY, 0) == Some(0),
            "the owner of the namespace could not bind one mount and unmount that",
        )?;
        check(
            bind_or_move(TARGET, COPY, MS_BIND | MS_REC) == Some(0),
            "the owner of the namespace could not bind the tree",
        )?;
        check(
            umount(COPIED_PLACE, MNT_DETACH) == Some(EINVAL),
            "a bind of the tree let go of a mount in it",
        )?;
        check(
            umount(COPY, MNT_DETACH) == Some(0),
            "the owner of the namespace could not unmount its bind of the tree",
        )?;

        // The same with a detached clone.
        let whole = OPEN_TREE_CLONE | AT_RECURSIVE;
        let tree = open_tree(AT_FDCWD, TARGET, whole).filter(|fd| *fd >= 0);
        let tree = tree.ok_or("the owner of the namespace could not clone the tree")? as u64;
        check(
            open_tree(tree, c"", AT_EMPTY_PATH | OPEN_TREE_CLONE) == Some(EINVAL),
            "a clone of a detached tree without a mount locked in it is not EINVAL",
        )?;
        check(
            open_tree(tree, c"", AT_EMPTY_PATH | whole).is_some_and(|fd| fd >= 0),
            "a detached tree could not be cloned whole",
        )?;
        let attached = call(
            Syscall::MoveMount.raw(),
            a4(
                tree,
                c"".as_ptr() as u64,
                AT_FDCWD,
                COPY.as_ptr() as u64,
                MOVE_MOUNT_F_EMPTY_PATH,
            ),
        );
        check(
            attached == Some(0)
                && umount(COPIED_PLACE, 0) == Some(EINVAL)
                && umount(COPY, MNT_DETACH) == Some(0),
            "an attached clone of the tree is not as a bind of it",
        )?;

        // An fd that is no clone is for the place with all that is on it.
        let dir = call_open(TARGET.as_ptr() as u64, O_PATH).filter(|fd| *fd >= 0);
        let dir = dir.ok_or("a mount of the host's could not be opened")? as u64;
        let held = open_tree(dir, c"", AT_EMPTY_PATH).filter(|fd| *fd >= 0);
        let held = held.ok_or("open_tree of an open directory failed")? as u64;
        let again = open_tree(held, c".", 0).filter(|fd| *fd >= 0);
        let again = again.ok_or("open_tree below an fd of its own failed")? as u64;
        for fd in [held, again] {
            check(
                open_tree(fd, c"", AT_EMPTY_PATH | OPEN_TREE_CLONE) == Some(EINVAL),
                "a clone of an open place without a mount locked in it is not EINVAL",
            )?;
            check(
                open_tree(fd, c"", AT_EMPTY_PATH | whole).is_some_and(|fd| fd >= 0),
                "an open place could not be cloned whole",
            )?;
        }

        // Its own mounts, also on one that is locked.
        check(
            mount_at(PLACE, c"tmpfs", 0, c"") == Some(0)
                && bind_or_move(PLACE, COPY, MS_MOVE) == Some(0)
                && umount(COPY, 0) == Some(0),
            "the owner of the namespace could not move and unmount its own mount",
        )?;

        // Whoever does it, the way to the place stays.
        become_host_root();
        let rename = |from: &CStr| {
            call(
                Syscall::Renameat2.raw(),
                a4(
                    AT_FDCWD,
                    from.as_ptr() as u64,
                    AT_FDCWD,
                    c"/abi-mount-owner/other".as_ptr() as u64,
                    0,
                ),
            )
        };
        check(
            rename(UP) == Some(EBUSY),
            "a directory above a mount that is locked in place was renamed",
        )?;
        check(
            rename(c"/abi-mount-owner/free") == Some(0),
            "a directory with nothing mounted below it was not renamed",
        )
    })
}
kernel_test_in!("syscall_abi", smoke_abi_mount_owner_mounts_stay_in_place);

/// `can_change_locked_flags`: what a mount of the host's forbids, it forbids in
/// a namespace of another user namespace and in every copy made there.
fn smoke_abi_mount_owner_mount_flags_are_kept() -> TestResult {
    const HOST: &CStr = c"/abi-mount-owner-a";
    const COPY: &CStr = c"/abi-mount-owner-b";
    const FLAGS: u64 = MS_RDONLY | MS_NOSUID | MS_NODEV | MS_NOEXEC;
    with_setup(|| {
        root_mount_points(&[
            "/abi-mount-owner",
            "/abi-mount-owner-a",
            "/abi-mount-owner-b",
        ]);
        unshare(CLONE_NEWNS)?;
        check(
            mount_at(HOST, c"tmpfs", FLAGS, c"") == Some(0),
            "the host could not mount a read-only tmpfs",
        )?;
        drop_to_unprivileged_uid()?;
        unshare(CLONE_NEWUSER | CLONE_NEWNS)?;
        let flags = |path| crate::handlers::current_mount_flags_exact(path).unwrap_or(0);

        for target in [HOST, COPY] {
            if target == COPY {
                check(
                    bind_or_move(HOST, COPY, MS_BIND) == Some(0),
                    "the owner of the namespace could not bind a mount",
                )?;
            }
            for dropped in [MS_RDONLY, MS_NOSUID, MS_NODEV, MS_NOEXEC] {
                check(
                    remount(target, MS_BIND | (FLAGS & !dropped), c"") == Some(EPERM),
                    "a remount that drops a flag of the host's is not EPERM",
                )?;
            }
            check(
                remount(target, FLAGS & !MS_RDONLY, c"") == Some(EPERM),
                "a remount of the filesystem that drops a flag of the host's is not EPERM",
            )?;
            check(
                remount(target, MS_BIND | FLAGS | MS_NOATIME, c"") == Some(EPERM),
                "a remount that changes the access time policy is not EPERM",
            )?;
            check(
                mount_setattr(AT_FDCWD, target, 0, 0, MOUNT_ATTR_RDONLY) == Some(EPERM),
                "mount_setattr that drops a flag of the host's is not EPERM",
            )?;
            // The flags as they are, and one more.
            check(
                remount(target, MS_BIND | FLAGS, c"") == Some(0)
                    && mount_setattr(AT_FDCWD, target, 0, MOUNT_ATTR_NOSYMFOLLOW, 0) == Some(0)
                    && mount_setattr(AT_FDCWD, target, 0, 0, MOUNT_ATTR_NOSYMFOLLOW) == Some(0),
                "the owner of the namespace could not restrict a mount further",
            )?;
        }
        // Nor is any mount of a tree changed when one may not be.
        let root = c"/";
        check(
            mount_setattr(
                AT_FDCWD,
                root,
                AT_RECURSIVE,
                MOUNT_ATTR_NOSYMFOLLOW,
                MOUNT_ATTR_RDONLY,
            ) == Some(EPERM)
                && flags("/") & narf_filesystem::mnt_flags::NOSYMFOLLOW == 0,
            "a refused mount_setattr of a tree changed a mount in it",
        )?;
        let clone = open_tree(AT_FDCWD, HOST, OPEN_TREE_CLONE).filter(|fd| *fd >= 0);
        let clone = clone.ok_or("the owner of the namespace could not clone a mount")? as u64;
        check(
            mount_setattr(clone, c"", AT_EMPTY_PATH, 0, MOUNT_ATTR_RDONLY) == Some(EPERM),
            "mount_setattr of a detached clone dropped a flag of the host's",
        )?;

        // Its own mount.
        check(
            mount_at(TARGET, c"tmpfs", FLAGS, c"") == Some(0)
                && remount(TARGET, MS_BIND, c"") == Some(0)
                && flags("/abi-mount-owner") & narf_filesystem::mnt_flags::READONLY == 0,
            "the owner of the namespace could not remount its own mount",
        )
    })
}
kernel_test_in!("syscall_abi", smoke_abi_mount_owner_mount_flags_are_kept);

/// Where the cases of `mount_too_revealing` mount theirs, in their root.
const NEW: &CStr = c"/new";

/// `fsmount` of a new sysfs.
fn fsmount_sysfs() -> Option<i64> {
    let context = call(Syscall::Fsopen.raw(), a1(c"sysfs".as_ptr() as u64, 0))?;
    if context < 0 || create(context) != Some(0) {
        return None;
    }
    call(Syscall::Fsmount.raw(), a2(context as u64, 0, 0))
}

/// Run `body` as the owner of a user, mount and network namespace whose root
/// the host pivoted into: a tmpfs with a sysfs mounted at /sys with `flags`,
/// and something mounted at `over` in that. The host's own mounts, a sysfs
/// among them, are left behind.
fn beside_sysfs(
    flags: u64,
    over: Option<&str>,
    body: fn() -> Result<(), &'static str>,
) -> TestResult {
    const OLD: &CStr = c"/abi-mount-owner/old";
    const SYS: &CStr = c"/abi-mount-owner/sys";
    with_setup(|| {
        root_mount_points(&["/abi-mount-owner", "/abi-mount-owner-sys"]);
        unshare(CLONE_NEWNS)?;
        check(
            mount_at(c"/abi-mount-owner-sys", c"sysfs", 0, c"") == Some(0)
                && mount(c"tmpfs", c"") == Some(0)
                && [OLD, SYS, c"/abi-mount-owner/new"]
                    .iter()
                    .all(|dir| call_mkdir(dir.as_ptr() as u64, 0o755) == Some(0))
                && mount_at(SYS, c"sysfs", flags, c"") == Some(0),
            "the host could not make a root with a sysfs",
        )?;
        if let Some(over) = over {
            let fs = TcbArc::new(MemFs::new("abi-mount-owner-fs"));
            let auth = bootstrap_mount_authority();
            crate::handlers::current_mount_arc(&auth, over, fs)
                .map_err(|_| "the host could not mount on a sysfs")?;
        }
        let pivoted = call(
            Syscall::PivotRoot.raw(),
            a1(TARGET.as_ptr() as u64, OLD.as_ptr() as u64),
        );
        check(
            pivoted == Some(0) && umount(c"/old", MNT_DETACH) == Some(0),
            "the host could not pivot into the root",
        )?;
        drop_to_unprivileged_uid()?;
        unshare(CLONE_NEWUSER | CLONE_NEWNS | CLONE_NEWNET)?;
        body()
    })
}

/// `mount_too_revealing`: a new sysfs in a mount namespace of another user
/// namespace shows no more than one that is there.
fn smoke_abi_mount_owner_new_sysfs_shows_no_more() -> TestResult {
    beside_sysfs(0, Some("/abi-mount-owner/sys/kernel"), || {
        check(
            mount_at(NEW, c"sysfs", 0, c"") == Some(EPERM) && fsmount_sysfs() == Some(EPERM),
            "a new sysfs beside one with a part covered is not EPERM",
        )
    })
}
kernel_test_in!("syscall_abi", smoke_abi_mount_owner_new_sysfs_shows_no_more);

/// Sysfs has directories that are there to be mounted on.
fn smoke_abi_mount_owner_new_sysfs_beside_a_whole_one() -> TestResult {
    beside_sysfs(0, Some("/abi-mount-owner/sys/fs/cgroup"), || {
        check(
            mount_at(NEW, c"sysfs", 0, c"") == Some(0) && fsmount_sysfs().is_some_and(|fd| fd >= 0),
            "a new sysfs beside one that shows all was refused",
        )
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_mount_owner_new_sysfs_beside_a_whole_one
);

fn smoke_abi_mount_owner_new_sysfs_beside_a_read_only_one() -> TestResult {
    beside_sysfs(MS_RDONLY, None, || {
        check(
            mount_at(NEW, c"sysfs", 0, c"") == Some(EPERM),
            "a writable sysfs beside a read-only one is not EPERM",
        )?;
        check(
            mount_at(NEW, c"sysfs", MS_RDONLY, c"") == Some(0)
                && remount(NEW, MS_BIND, c"") == Some(EPERM),
            "a read-only sysfs beside a read-only one is not read-only for good",
        )
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_mount_owner_new_sysfs_beside_a_read_only_one
);

/// `mnt_already_visible` looks in the whole mount namespace, wherever the
/// caller's root is.
fn smoke_abi_mount_owner_new_sysfs_in_a_chroot() -> TestResult {
    with_setup(|| {
        root_mount_points(&["/abi-mount-owner", "/abi-mount-owner-sys"]);
        unshare(CLONE_NEWNS)?;
        check(
            mount_at(c"/abi-mount-owner-sys", c"sysfs", 0, c"") == Some(0)
                && mount(c"tmpfs", c"") == Some(0)
                && call_mkdir(c"/abi-mount-owner/new".as_ptr() as u64, 0o755) == Some(0),
            "the host could not make a root without a sysfs",
        )?;
        drop_to_unprivileged_uid()?;
        unshare(CLONE_NEWUSER | CLONE_NEWNS | CLONE_NEWNET)?;
        check(
            crate::handlers::install_root_dir(FAKE_TASK, "/abi-mount-owner"),
            "entering a root failed",
        )?;
        check(
            mount_at(NEW, c"sysfs", 0, c"") == Some(0) && fsmount_sysfs().is_some_and(|fd| fd >= 0),
            "a new sysfs was refused though one outside the root shows all",
        )
    })
}
kernel_test_in!("syscall_abi", smoke_abi_mount_owner_new_sysfs_in_a_chroot);

/// `fsopen("sysfs", 0)`.
fn fsopen_sysfs() -> i64 {
    fsopen(c"sysfs")
}

fn fsopen(fs_type: &CStr) -> i64 {
    call(Syscall::Fsopen.raw(), a1(fs_type.as_ptr() as u64, 0)).unwrap_or(i64::MIN)
}

/// `proc_init_fs_context`, `mqueue_init_fs_context`, `cgroup_init_fs_context`: a context
/// belongs to the PID, IPC or cgroup namespace that its maker was in, and it is the
/// owner of that one who may use it.
#[cfg(feature = "cgroup")]
fn smoke_abi_mount_owner_contexts_keep_their_namespace() -> TestResult {
    const CLONE_NEWCGROUP: u64 = 0x0200_0000;
    type Leave<'a> = &'a dyn Fn() -> Result<(), &'static str>;
    let cgroup_ns = || narf_filesystem::cgroupfs::cgroup_namespace_of(FAKE_TASK);
    let before = cgroup_ns();
    let result = as_namespace_owner(|| {
        let leave: [(&CStr, Leave<'_>); 3] = [
            (c"mqueue", &|| unshare(CLONE_NEWIPC)),
            (c"cgroup2", &|| unshare(CLONE_NEWCGROUP)),
            (c"proc", &|| {
                crate::pid_ns::unshare_pid_ns(FAKE_TASK, FAKE_TASK);
                Ok(())
            }),
        ];
        for (fs_type, leave) in leave {
            let of_the_host = fsopen(fs_type);
            leave()?;
            let own = fsopen(fs_type);
            check(of_the_host >= 0 && own >= 0, "fsopen failed")?;
            check(
                create(of_the_host) == Some(EPERM),
                "a context that was made in a namespace of the host's became the caller's",
            )?;
            check(
                create(own) == Some(0),
                "a context of the caller's own namespace was refused",
            )?;
        }
        Ok(())
    });
    narf_filesystem::cgroupfs::install_cgroup_namespace(FAKE_TASK, before);
    result
}
#[cfg(feature = "cgroup")]
kernel_test_in!(
    "syscall_abi",
    smoke_abi_mount_owner_contexts_keep_their_namespace
);

/// `mqueue_get_tree`: the queues are those of the IPC namespace that the context was
/// made in.
fn smoke_abi_mount_owner_mqueue_shows_the_ipc_of_fsopen() -> TestResult {
    const O_CREAT_RDWR: u64 = 0o102;
    with_setup(|| {
        root_mount_points(&["/abi-mount-owner"]);
        unshare(CLONE_NEWNS | CLONE_NEWIPC)?;
        let context = fsopen(c"mqueue");
        check(context >= 0, "fsopen of mqueue failed")?;
        unshare(CLONE_NEWIPC)?;
        let queue = call(
            Syscall::MqOpen.raw(),
            a3(c"abi-owner-q".as_ptr() as u64, O_CREAT_RDWR, 0o600, 0),
        );
        let queue = queue.filter(|fd| *fd >= 0).ok_or("mq_open failed")?;
        let there = || {
            let path = c"/abi-mount-owner/abi-owner-q".as_ptr() as u64;
            call(Syscall::Faccessat.raw(), a2(AT_FDCWD, path, 0))
        };
        let shown = (|| {
            check(create(context) == Some(0), "fsconfig(CMD_CREATE) failed")?;
            attach(context)?;
            check(
                there() == Some(ENOENT),
                "an mqueue filesystem shows another IPC namespace than that of fsopen",
            )?;
            check(
                mount(c"mqueue", c"") == Some(0) && there() == Some(0),
                "mount(2) of mqueue does not show the caller's IPC namespace",
            )
        })();
        let _ = call(Syscall::MqUnlink.raw(), a0(c"abi-owner-q".as_ptr() as u64));
        for fd in [queue, context] {
            let _ = call(Syscall::Close.raw(), a0(fd as u64));
        }
        shown
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_mount_owner_mqueue_shows_the_ipc_of_fsopen
);

/// Mount what `context` made at `TARGET`.
fn attach(context: i64) -> Result<(), &'static str> {
    let mount = call(Syscall::Fsmount.raw(), a2(context as u64, 0, 0)).filter(|fd| *fd >= 0);
    let mount = mount.ok_or("fsmount failed")? as u64;
    let attached = call(
        Syscall::MoveMount.raw(),
        a4(
            mount,
            c"".as_ptr() as u64,
            AT_FDCWD,
            TARGET.as_ptr() as u64,
            MOVE_MOUNT_F_EMPTY_PATH,
        ),
    );
    let _ = call(Syscall::Close.raw(), a0(mount));
    check(attached == Some(0), "move_mount failed")
}

/// `sysfs_init_fs_context`: a sysfs shows the network namespace that its context
/// was made in, which the context keeps and the mount does not.
fn smoke_abi_mount_owner_sysfs_shows_the_network_of_fsopen() -> TestResult {
    with_setup(|| {
        root_mount_points(&["/abi-mount-owner"]);
        unshare(CLONE_NEWNS | CLONE_NEWNET)?;
        let net = || crate::namespaces::current_net_ns(FAKE_TASK).ok_or("no network namespace");
        let (first_id, first) = {
            let first = net()?;
            (first.id(), Arc::downgrade(&first))
        };
        let context = fsopen_sysfs();
        check(context >= 0, "fsopen of sysfs failed")?;
        unshare(CLONE_NEWNET)?;
        check(
            first.strong_count() > 0,
            "a context does not keep its network namespace",
        )?;
        check(
            create(context) == Some(0),
            "fsconfig(CMD_CREATE) of a sysfs failed",
        )?;
        attach(context)?;
        // The one superblock of a namespace tells which it is.
        let shows = |net_ns: u64| {
            let there = crate::handlers::current_fs_arc_at("/abi-mount-owner");
            let sysfs = narf_filesystem::SysFs::for_mount(net_ns);
            there.is_some_and(|there| there.backing_identity() == sysfs.backing_identity())
        };
        check(
            shows(first_id) && !shows(net()?.id()),
            "a sysfs shows another network namespace than that of fsopen",
        )?;
        let _ = call(Syscall::Close.raw(), a0(context as u64));
        check(
            first.strong_count() == 0 && shows(first_id),
            "a mounted sysfs keeps a network namespace or shows another one",
        )?;
        check(
            mount(c"sysfs", c"") == Some(0) && shows(net()?.id()),
            "mount(2) of sysfs does not show the caller's network namespace",
        )
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_mount_owner_sysfs_shows_the_network_of_fsopen
);

/// `kernfs_test_super`, `sget_fc`: the mounts of sysfs for one network namespace
/// have one superblock, whose flags a new mount of it leaves alone.
fn smoke_abi_mount_owner_sysfs_is_one_superblock() -> TestResult {
    use narf_filesystem::sb_flags;
    with_setup(|| {
        root_mount_points(&["/abi-mount-owner", "/abi-mount-owner-sys"]);
        unshare(CLONE_NEWNS | CLONE_NEWNET)?;
        check(
            mount_at(c"/abi-mount-owner-sys", c"sysfs", 0, c"") == Some(0),
            "the host could not mount sysfs",
        )?;
        let context = fsopen_sysfs();
        check(
            command(context, FSCONFIG_CMD_CREATE_EXCL) == Some(EBUSY),
            "CMD_CREATE_EXCL of a sysfs that is mounted is not EBUSY",
        )?;
        let context = fsopen_sysfs();
        let set = call(
            Syscall::Fsconfig.raw(),
            a4(
                context as u64,
                FSCONFIG_SET_FLAG,
                c"ro".as_ptr() as u64,
                0,
                0,
            ),
        );
        check(
            set == Some(0) && create(context) == Some(0),
            "a second sysfs of the namespace was refused",
        )?;
        attach(context)?;
        let at = |path| crate::handlers::current_fs_arc_at(path).ok_or("nothing is mounted there");
        let (first, second) = (at("/abi-mount-owner-sys")?, at("/abi-mount-owner")?);
        check(
            first.backing_identity() == second.backing_identity()
                && first.root().inode_attrs().dev == second.root().inode_attrs().dev,
            "two mounts of a namespace's sysfs have two superblocks",
        )?;
        check(
            sb_flags::of(&first) & sb_flags::RDONLY == 0,
            "a new mount changed the flags of the superblock",
        )?;
        check(
            remount(c"/abi-mount-owner-sys", MS_RDONLY, c"") == Some(0)
                && sb_flags::of(&second) & sb_flags::RDONLY != 0
                && remount(c"/abi-mount-owner-sys", 0, c"") == Some(0),
            "a remount did not reach every mount of the superblock",
        )?;
        unshare(CLONE_NEWNET)?;
        check(
            mount_at(c"/abi-mount-owner-sys", c"sysfs", 0, c"") == Some(0),
            "the sysfs of another network namespace was not mounted",
        )?;
        let other = at("/abi-mount-owner-sys")?;
        check(
            other.backing_identity() != first.backing_identity()
                && other.root().inode_attrs().dev != first.root().inode_attrs().dev,
            "two network namespaces have one sysfs",
        )
    })
}
kernel_test_in!("syscall_abi", smoke_abi_mount_owner_sysfs_is_one_superblock);

/// `do_add_mount`: `mount(2)` puts no filesystem on itself. What the kernel mounted
/// before init is not in the way of an init that mounts it.
fn smoke_abi_mount_owner_same_filesystem_is_busy() -> TestResult {
    with_setup(|| {
        root_mount_points(&["/abi-mount-owner", "/abi-mount-owner-sys"]);
        unshare(CLONE_NEWNS | CLONE_NEWNET)?;
        for fs_type in [c"sysfs", c"devtmpfs", c"tracefs", c"configfs", c"mqueue"] {
            check(
                mount(fs_type, c"") == Some(0) && mount(fs_type, c"") == Some(EBUSY),
                "a filesystem was mounted on itself, or not at all",
            )?;
            check(
                mount(c"tmpfs", c"") == Some(0) && mount(fs_type, c"") == Some(0),
                "a filesystem was refused on top of another one",
            )?;
        }
        check(
            mount(c"proc", c"") == Some(0) && mount(c"proc", c"") == Some(0),
            "proc has a superblock for each mount",
        )?;
        check(mount(c"mqueue", c"") == Some(0), "mqueue was not mounted")?;
        unshare(CLONE_NEWIPC)?;
        check(
            mount(c"mqueue", c"") == Some(0),
            "mqueue has a superblock for each IPC namespace",
        )?;
        // `move_mount` does not ask (`do_move_mount`).
        check(mount(c"sysfs", c"") == Some(0), "sysfs was not mounted")?;
        let context = fsopen_sysfs();
        check(create(context) == Some(0), "fsconfig(CMD_CREATE) failed")?;
        attach(context)?;
        let _ = call(Syscall::Close.raw(), a0(context as u64));

        let net_ns = crate::namespaces::current_net_ns(FAKE_TASK).map_or(0, |net| net.id());
        let sysfs = narf_filesystem::SysFs::for_mount(net_ns);
        let auth = bootstrap_mount_authority();
        crate::handlers::current_mount_arc(&auth, "/abi-mount-owner-sys", sysfs)
            .map_err(|_| "the kernel could not mount sysfs")?;
        let init_mounts = || mount_at(c"/abi-mount-owner-sys", c"sysfs", 0, c"");
        check(
            init_mounts() == Some(0) && init_mounts() == Some(EBUSY),
            "a sysfs of the kernel's own is in the way, or the second one is not",
        )
    })
}
kernel_test_in!("syscall_abi", smoke_abi_mount_owner_same_filesystem_is_busy);

/// `kobj_ns_current_may_mount`: the context of a sysfs is for who administers the
/// network namespace it is made in, for a new mount and for one that is there.
fn smoke_abi_mount_owner_sysfs_context_is_the_network_admins() -> TestResult {
    as_namespace_owner(|| {
        let pick = || {
            call(
                Syscall::Fspick.raw(),
                a2(AT_FDCWD, c"/abi-mount-owner-sys".as_ptr() as u64, 0),
            )
        };
        check(
            fsopen_sysfs() == EPERM && pick() == Some(EPERM),
            "a sysfs context in a network namespace of the host's is not EPERM",
        )?;
        unshare(CLONE_NEWNET)?;
        check(
            fsopen_sysfs() >= 0 && pick().is_some_and(|fd| fd >= 0),
            "the owner of the network namespace got no sysfs context",
        )
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_mount_owner_sysfs_context_is_the_network_admins
);
