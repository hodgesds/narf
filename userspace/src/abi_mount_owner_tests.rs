// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Linux syscall ABI conformance — which filesystem types the owner of a user
//! namespace may mount (`mount_capable`, `FS_USERNS_MOUNT`), whose superblocks
//! it may reconfigure (`sb->s_user_ns`), and whose set-user-ID files an exec
//! honours (`mnt_may_suid`).

use alloc::sync::Arc;
use core::ffi::CStr;
use core::sync::atomic::{AtomicUsize, Ordering};

use narf_filesystem::{FileSystemType, FsError, FsInstance, MountRequest};

use crate::abi_test_support::*;
use crate::namespaces::{global_user, HeldNs, IdMapEntry, NsFd, UserNamespace};

const CLONE_FS: u64 = 0x0000_0200;
const CLONE_NEWNS: u64 = 0x0002_0000;
const CLONE_NEWIPC: u64 = 0x0800_0000;
const CLONE_NEWUSER: u64 = 0x1000_0000;
const CLONE_NEWNET: u64 = 0x4000_0000;
const MS_RDONLY: u64 = 1;
const MS_REMOUNT: u64 = 1 << 5;
const MS_BIND: u64 = 1 << 12;
const MNT_DETACH: u64 = 2;
const FSCONFIG_SET_FLAG: u64 = 0;
const FSCONFIG_CMD_CREATE: u64 = 6;
const FSCONFIG_CMD_RECONFIGURE: u64 = 7;

const TARGET: &CStr = c"/abi-mount-owner";
/// Registered by the cases with no owner named, as every driver does.
const FIXTURE: &CStr = c"abi-mount-owner-fs";

/// How often the fixture's constructor ran.
static BUILDS: AtomicUsize = AtomicUsize::new(0);

fn build_fixture(_request: &MountRequest<'_>) -> Result<Arc<dyn FsInstance>, FsError> {
    BUILDS.fetch_add(1, Ordering::Relaxed);
    Ok(Arc::new(MemFs::new("abi-mount-owner-fs")))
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
        root_mount_points(&["/abi-mount-owner", host[0].1, host[1].1]);
        unshare(CLONE_NEWNS)?;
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
    const AT_EMPTY_PATH: u64 = 0x1000;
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
        let fs: Arc<dyn FsInstance> = Arc::new(MemFs::with_seeds(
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
