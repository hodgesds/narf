// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Linux syscall ABI conformance — unmount and remount write the
//! filesystem out.
//!
//! `umount(2)` drops the mount; when it was the superblock's last,
//! `cleanup_mnt` → `deactivate_super` → `generic_shutdown_super` runs
//! `sync_filesystem` before the syscall returns, so whatever the filesystem
//! keeps for its `sync_fs` (FAT's FSInfo, a btrfs transaction, ext4's
//! journal) is on the disk when `umount` returns. With `MNT_DETACH` an open
//! file keeps the mount, and the sync waits for its last close. A remount
//! (`reconfigure_super`) syncs first too: every disk filesystem's
//! `->reconfigure` starts with `sync_filesystem`.

use alloc::boxed::Box;
use alloc::sync::Arc;
use core::sync::atomic::{AtomicUsize, Ordering};

use narf_filesystem::{DirEntry, DirOps, FileOps, FsFuture, FsInstance};

use crate::abi_test_support::*;

const AT_FDCWD: u64 = (-100i64) as u64;
const O_DIRECTORY: u64 = 0o200_000;
const MS_REMOUNT: u64 = 1 << 5;
const MNT_DETACH: u64 = 2;
const FSCONFIG_CMD_RECONFIGURE: u64 = 7;

/// A filesystem that counts its `syncfs` calls.
#[derive(Debug, Default)]
struct CountDir {
    syncs: AtomicUsize,
}

impl DirOps for CountDir {
    fn lookup(&self, _name: &str) -> Option<Arc<dyn FileOps>> {
        None
    }
    fn iter<'a>(&'a self) -> Box<dyn Iterator<Item = DirEntry> + 'a> {
        Box::new(core::iter::empty())
    }
    fn syncfs<'a>(&'a self) -> FsFuture<'a, ()> {
        self.syncs.fetch_add(1, Ordering::AcqRel);
        Box::pin(async { Ok(()) })
    }
}

#[derive(Debug, Default)]
struct CountFs {
    root: Arc<CountDir>,
}

impl FsInstance for CountFs {
    fn root(&self) -> Arc<dyn DirOps> {
        self.root.clone()
    }
    fn name(&self) -> &str {
        "umount-sync-count"
    }
}

impl CountFs {
    fn syncs(&self) -> usize {
        self.root.syncs.load(Ordering::Acquire)
    }
}

/// Mount a fresh [`CountFs`] at `path` and run `body` with it. The mount is
/// removed afterwards if the body left it.
fn with_count_fs(
    path: &'static core::ffi::CStr,
    body: impl FnOnce(&CountFs) -> Result<(), &'static str>,
) -> TestResult {
    with_setup(|| {
        let at = path.to_str().map_err(|_| "fixture path is not UTF-8")?;
        let fs = Arc::new(CountFs::default());
        let handle = registry()
            .mount_arc(&bootstrap_mount_authority(), at, fs.clone())
            .map_err(|_| "mounting the counting filesystem failed")?;
        let result = body(&fs);
        let _ = registry().unmount(&handle, at);
        result
    })
}

fn umount2(path: &core::ffi::CStr, flags: u64) -> Option<i64> {
    call(Syscall::Umount2.raw(), a1(path.as_ptr() as u64, flags))
}

/// `umount(2)` of a filesystem's only mount syncs it before returning.
fn smoke_abi_umount_syncs_the_filesystem() -> TestResult {
    with_count_fs(c"/abi-umount-sync", |fs| {
        if fs.syncs() != 0 {
            return Err("fixture: the filesystem was synced before the unmount");
        }
        if umount2(c"/abi-umount-sync", 0) != Some(0) {
            return Err("umount failed");
        }
        match fs.syncs() {
            1 => Ok(()),
            0 => Err("umount returned without syncing the filesystem"),
            _ => Err("umount synced the filesystem more than once"),
        }
    })
}
kernel_test_in!(
    "syscall_abi/umount-sync",
    smoke_abi_umount_syncs_the_filesystem
);

/// `mount(MS_REMOUNT)` and `fsconfig(FSCONFIG_CMD_RECONFIGURE)` sync the
/// filesystem before reconfiguring it.
fn smoke_abi_remount_syncs_the_filesystem() -> TestResult {
    with_count_fs(c"/abi-remount-sync", |fs| {
        let target = c"/abi-remount-sync";
        let remount = call(
            Syscall::Mount.raw(),
            SyscallArgs {
                arg0: c"none".as_ptr() as u64,
                arg1: target.as_ptr() as u64,
                arg2: 0,
                arg3: MS_REMOUNT,
                arg4: 0,
                ..Default::default()
            },
        );
        if remount != Some(0) {
            return Err("mount(MS_REMOUNT) failed");
        }
        if fs.syncs() != 1 {
            return Err("mount(MS_REMOUNT) did not sync the filesystem first");
        }
        let picked = match call(
            Syscall::Fspick.raw(),
            a2(AT_FDCWD, target.as_ptr() as u64, 0),
        ) {
            Some(fd) if fd >= 0 => fd as u64,
            _ => return Err("fspick failed"),
        };
        let reconfigured = call(
            Syscall::Fsconfig.raw(),
            a4(picked, FSCONFIG_CMD_RECONFIGURE, 0, 0, 0),
        );
        let _ = call(Syscall::Close.raw(), a0(picked));
        if reconfigured != Some(0) {
            return Err("fsconfig(FSCONFIG_CMD_RECONFIGURE) failed");
        }
        if fs.syncs() != 2 {
            return Err("FSCONFIG_CMD_RECONFIGURE did not sync the filesystem first");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/umount-sync",
    smoke_abi_remount_syncs_the_filesystem
);

/// `umount2(MNT_DETACH)` with a directory still open on the mount detaches
/// it at once but leaves the superblock active; the last close shuts it
/// down and syncs it.
fn smoke_abi_lazy_umount_syncs_at_last_close() -> TestResult {
    with_count_fs(c"/abi-umount-lazy", |fs| {
        let target = c"/abi-umount-lazy";
        let fd = match call(
            Syscall::Openat.raw(),
            a3(AT_FDCWD, target.as_ptr() as u64, O_DIRECTORY, 0),
        ) {
            Some(fd) if fd >= 0 => fd as u64,
            _ => return Err("opening the mount root failed"),
        };
        if umount2(target, MNT_DETACH) != Some(0) {
            let _ = call(Syscall::Close.raw(), a0(fd));
            return Err("umount2(MNT_DETACH) failed");
        }
        let detached = fs.syncs();
        let _ = call(Syscall::Close.raw(), a0(fd));
        narf_filesystem::wait_sync(narf_filesystem::flush_deactivations());
        let closed = fs.syncs();
        if detached != 0 {
            return Err("a lazy unmount synced while a file on the mount was still open");
        }
        if closed != 1 {
            return Err("the last close of a lazily unmounted filesystem did not sync it");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/umount-sync",
    smoke_abi_lazy_umount_syncs_at_last_close
);
