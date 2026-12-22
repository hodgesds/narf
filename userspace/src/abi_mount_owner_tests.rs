// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Linux syscall ABI conformance — which filesystem types the owner of a user
//! namespace may mount (`mount_capable`, `FS_USERNS_MOUNT`).

use alloc::sync::Arc;
use core::ffi::CStr;
use core::sync::atomic::{AtomicUsize, Ordering};

use narf_filesystem::{FileSystemType, FsError, FsInstance, MountRequest};

use crate::abi_test_support::*;

const CLONE_NEWNS: u64 = 0x0002_0000;
const CLONE_NEWIPC: u64 = 0x0800_0000;
const CLONE_NEWUSER: u64 = 0x1000_0000;
const CLONE_NEWNET: u64 = 0x4000_0000;
const FSCONFIG_CMD_CREATE: u64 = 6;

const TARGET: &CStr = c"/abi-mount-owner";
/// Registered by the cases with no owner named, as every driver does.
const FIXTURE: &CStr = c"abi-mount-owner-fs";

/// How often the fixture's constructor ran.
static BUILDS: AtomicUsize = AtomicUsize::new(0);

fn build_fixture(_request: &MountRequest<'_>) -> Result<Arc<dyn FsInstance>, FsError> {
    BUILDS.fetch_add(1, Ordering::Relaxed);
    Ok(Arc::new(MemFs::new("abi-mount-owner-fs")))
}

fn mount(fs_type: &CStr, data: &CStr) -> Option<i64> {
    call(
        Syscall::Mount.raw(),
        a4(
            c"none".as_ptr() as u64,
            TARGET.as_ptr() as u64,
            fs_type.as_ptr() as u64,
            0,
            data.as_ptr() as u64,
        ),
    )
}

fn create(context: i64) -> Option<i64> {
    call(
        Syscall::Fsconfig.raw(),
        a4(context as u64, FSCONFIG_CMD_CREATE, 0, 0, 0),
    )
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
