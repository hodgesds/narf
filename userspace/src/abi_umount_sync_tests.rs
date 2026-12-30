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
        flush_deactivations_for_test();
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

// ── References other than open files ────────────────────────────────

/// A filesystem that counts its `syncfs` calls and serves the names of a
/// tmpfs directory, for files a test maps or runs.
struct CountFilesDir {
    files: Arc<dyn DirOps>,
    syncs: AtomicUsize,
}

impl core::fmt::Debug for CountFilesDir {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("CountFilesDir").finish_non_exhaustive()
    }
}

impl DirOps for CountFilesDir {
    fn lookup(&self, name: &str) -> Option<Arc<dyn FileOps>> {
        self.files.lookup(name)
    }
    fn iter<'a>(&'a self) -> Box<dyn Iterator<Item = DirEntry> + 'a> {
        Box::new(core::iter::empty())
    }
    fn syncfs<'a>(&'a self) -> FsFuture<'a, ()> {
        self.syncs.fetch_add(1, Ordering::AcqRel);
        Box::pin(async { Ok(()) })
    }
}

struct CountFilesFs {
    root: Arc<CountFilesDir>,
}

impl core::fmt::Debug for CountFilesFs {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("CountFilesFs").finish_non_exhaustive()
    }
}

impl FsInstance for CountFilesFs {
    fn root(&self) -> Arc<dyn DirOps> {
        self.root.clone()
    }
    fn name(&self) -> &str {
        "umount-sync-files"
    }
}

impl CountFilesFs {
    fn syncs(&self) -> usize {
        self.root.syncs.load(Ordering::Acquire)
    }
}

static ONE_PAGE: [u8; 4096] = [0x5a; 4096];

/// [`with_count_fs`] over a [`CountFilesFs`] holding one 4 KiB file `f`.
fn with_count_files_fs(
    path: &'static core::ffi::CStr,
    body: impl FnOnce(&CountFilesFs) -> Result<(), &'static str>,
) -> TestResult {
    with_setup(|| {
        let at = path.to_str().map_err(|_| "fixture path is not UTF-8")?;
        let files = MemFs::with_seeds("umount-sync-files", &[("f", &ONE_PAGE[..])]);
        let fs = Arc::new(CountFilesFs {
            root: Arc::new(CountFilesDir {
                files: FsInstance::root(&files),
                syncs: AtomicUsize::new(0),
            }),
        });
        let handle = registry()
            .mount_arc(&bootstrap_mount_authority(), at, fs.clone())
            .map_err(|_| "mounting the counting filesystem failed")?;
        let result = body(&fs);
        let _ = registry().unmount(&handle, at);
        result
    })
}

/// `umount2(MNT_DETACH)` of the mount a task has as its cwd leaves the
/// superblock active — `fs->pwd` holds the mount — and it is synced when
/// the task leaves the directory.
fn smoke_abi_lazy_umount_waits_for_the_cwd() -> TestResult {
    with_count_fs(c"/abi-umount-cwd", |fs| {
        let target = c"/abi-umount-cwd";
        if call(Syscall::Chdir.raw(), a0(target.as_ptr() as u64)) != Some(0) {
            return Err("chdir into the mount failed");
        }
        let detached = umount2(target, MNT_DETACH);
        let synced_while_cwd = fs.syncs();
        let left = call(Syscall::Chdir.raw(), a0(c"/".as_ptr() as u64));
        flush_deactivations_for_test();
        if detached != Some(0) {
            return Err("umount2(MNT_DETACH) of the cwd's mount failed");
        }
        if left != Some(0) {
            return Err("chdir out of the detached mount failed");
        }
        if synced_while_cwd != 0 {
            return Err("a lazy unmount synced while a task's cwd was still on the mount");
        }
        if fs.syncs() != 1 {
            return Err("leaving the cwd of a lazily unmounted filesystem did not sync it");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/umount-sync",
    smoke_abi_lazy_umount_waits_for_the_cwd
);

static MAP_AS: narf_lib::sync::IrqSafeSpinLock<Option<Arc<narf_memory::AddressSpace>>> =
    narf_lib::sync::IrqSafeSpinLock::new(None);

fn lookup_map_as() -> Option<Arc<narf_memory::AddressSpace>> {
    MAP_AS.lock().clone()
}

/// `umount2(MNT_DETACH)` with a file of the mount still mapped, its
/// descriptor closed, leaves the superblock active — `vma->vm_file` holds
/// the mount — and the `munmap` of the last mapping syncs it. The mapping
/// is ld.so's shape for a library segment, `PROT_READ`, `MAP_PRIVATE`.
fn smoke_abi_lazy_umount_waits_for_a_mapping() -> TestResult {
    const PROT_READ: u64 = 1;
    const MAP_PRIVATE: u64 = 2;
    with_count_files_fs(c"/abi-umount-map", |fs| {
        // SAFETY: kernel tests run with paging enabled; the new root inherits
        // only the kernel half and is owned by this test.
        let aspace = match unsafe { narf_memory::AddressSpace::new_for_user() } {
            Ok(aspace) => Arc::new(aspace),
            Err(_) => return Err("failed to create the test address space"),
        };
        crate::tests::set_parent_as(&MAP_AS, Some(aspace));
        crate::handlers::install_address_space_lookup(lookup_map_as);
        let result = (|| {
            let fd = match call(
                Syscall::Openat.raw(),
                a3(AT_FDCWD, c"/abi-umount-map/f".as_ptr() as u64, 0, 0),
            ) {
                Some(fd) if fd >= 0 => fd as u64,
                _ => return Err("opening the file failed"),
            };
            let mapped = call(
                Syscall::Mmap.raw(),
                SyscallArgs {
                    arg0: 0,
                    arg1: 4096,
                    arg2: PROT_READ,
                    arg3: MAP_PRIVATE,
                    arg4: fd,
                    arg5: 0,
                },
            );
            let _ = call(Syscall::Close.raw(), a0(fd));
            let addr = match mapped {
                Some(addr) if addr > 0 => addr as u64,
                _ => return Err("mmap of the file failed"),
            };
            let detached = umount2(c"/abi-umount-map", MNT_DETACH);
            flush_deactivations_for_test();
            let synced_while_mapped = fs.syncs();
            let unmapped = call(Syscall::Munmap.raw(), a1(addr, 4096));
            flush_deactivations_for_test();
            if detached != Some(0) {
                return Err("umount2(MNT_DETACH) failed");
            }
            if unmapped != Some(0) {
                return Err("munmap failed");
            }
            if synced_while_mapped != 0 {
                return Err("a lazy unmount synced while a file on the mount was still mapped");
            }
            if fs.syncs() != 1 {
                return Err("the munmap of the last mapping did not sync the filesystem");
            }
            Ok(())
        })();
        crate::handlers::restore_address_space_lookup(None);
        crate::tests::set_parent_as(&MAP_AS, None);
        result
    })
}
kernel_test_in!(
    "syscall_abi/umount-sync",
    smoke_abi_lazy_umount_waits_for_a_mapping
);

/// The same with `MAP_POPULATE`, whose private copies are read at `mmap`:
/// the VMA is still the file's (`vm_file`), and holds its mount.
fn smoke_abi_lazy_umount_waits_for_a_populated_mapping() -> TestResult {
    const PROT_READ: u64 = 1;
    const MAP_PRIVATE: u64 = 2;
    const MAP_POPULATE: u64 = 0x8000;
    with_count_files_fs(c"/abi-umount-populate", |fs| {
        // SAFETY: kernel tests run with paging enabled; the new root inherits
        // only the kernel half and is owned by this test.
        let aspace = match unsafe { narf_memory::AddressSpace::new_for_user() } {
            Ok(aspace) => Arc::new(aspace),
            Err(_) => return Err("failed to create the test address space"),
        };
        crate::tests::set_parent_as(&MAP_AS, Some(aspace));
        crate::handlers::install_address_space_lookup(lookup_map_as);
        let result = (|| {
            let fd = match call(
                Syscall::Openat.raw(),
                a3(AT_FDCWD, c"/abi-umount-populate/f".as_ptr() as u64, 0, 0),
            ) {
                Some(fd) if fd >= 0 => fd as u64,
                _ => return Err("opening the file failed"),
            };
            let mapped = call(
                Syscall::Mmap.raw(),
                SyscallArgs {
                    arg0: 0,
                    arg1: 4096,
                    arg2: PROT_READ,
                    arg3: MAP_PRIVATE | MAP_POPULATE,
                    arg4: fd,
                    arg5: 0,
                },
            );
            let _ = call(Syscall::Close.raw(), a0(fd));
            let addr = match mapped {
                Some(addr) if addr > 0 => addr as u64,
                _ => return Err("mmap(MAP_POPULATE) of the file failed"),
            };
            let detached = umount2(c"/abi-umount-populate", MNT_DETACH);
            flush_deactivations_for_test();
            let synced_while_mapped = fs.syncs();
            let unmapped = call(Syscall::Munmap.raw(), a1(addr, 4096));
            flush_deactivations_for_test();
            if detached != Some(0) {
                return Err("umount2(MNT_DETACH) failed");
            }
            if unmapped != Some(0) {
                return Err("munmap failed");
            }
            if synced_while_mapped != 0 {
                return Err("a lazy unmount synced while a populated mapping of it was left");
            }
            if fs.syncs() != 1 {
                return Err("the munmap of the populated mapping did not sync the filesystem");
            }
            Ok(())
        })();
        crate::handlers::restore_address_space_lookup(None);
        crate::tests::set_parent_as(&MAP_AS, None);
        result
    })
}
kernel_test_in!(
    "syscall_abi/umount-sync",
    smoke_abi_lazy_umount_waits_for_a_populated_mapping
);

/// `umount2(MNT_DETACH)` of the filesystem a running program was exec'd
/// from, which `umount(2)` finds busy, leaves the superblock active —
/// `mm->exe_file` holds the mount — and
/// it is synced once the task's executable is replaced (exec, exit).
fn smoke_abi_lazy_umount_waits_for_the_executable() -> TestResult {
    with_count_files_fs(c"/abi-umount-exe", |fs| {
        let fd = match call(
            Syscall::Openat.raw(),
            a3(AT_FDCWD, c"/abi-umount-exe/f".as_ptr() as u64, 0, 0),
        ) {
            Some(fd) if fd >= 0 => fd as u64,
            _ => return Err("opening the executable failed"),
        };
        let ops = crate::fd::with_table(FAKE_TASK, |table| {
            table.get(fd as u32).map(|entry| entry.ops.clone())
        })
        .flatten();
        let _ = call(Syscall::Close.raw(), a0(fd));
        let ops = ops.ok_or("the executable's descriptor has no file")?;
        // `begin_new_exec` → `set_mm_exe_file`.
        crate::handlers::set_proc_exe_with_file(FAKE_TASK, "/abi-umount-exe/f", Some(ops));
        let busy = umount2(c"/abi-umount-exe", 0);
        let detached = umount2(c"/abi-umount-exe", MNT_DETACH);
        flush_deactivations_for_test();
        let synced_while_running = fs.syncs();
        // The next exec replaces the executable.
        crate::handlers::set_proc_exe(FAKE_TASK, "/");
        flush_deactivations_for_test();
        if detached != Some(0) {
            return Err("umount2(MNT_DETACH) failed");
        }
        if busy != Some(EBUSY) {
            return Err("the filesystem of a running program was unmounted");
        }
        if synced_while_running != 0 {
            return Err("a lazy unmount synced while a program from it was still running");
        }
        if fs.syncs() != 1 {
            return Err("replacing the executable did not sync the lazily unmounted filesystem");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/umount-sync",
    smoke_abi_lazy_umount_waits_for_the_executable
);
