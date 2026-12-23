// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md. Semantics from Linux
// `fs/namei.c` (`do_renameat2`) at b90c984d615e.

//! Linux syscall ABI conformance — a create that races another task's.
//!
//! Linux decides whether a name exists and makes its change with the parent
//! directory's `i_rwsem` held: `do_renameat2` checks `RENAME_NOREPLACE`
//! against the new dentry with both parents locked. NARF's path walk holds
//! nothing across the filesystem call, so a name another task makes between
//! the walk and the call reaches the filesystem, which decides under its own
//! lock. The directory here is that filesystem at that moment: its lookup
//! misses the name, and its rename finds it taken.
//!
//! NARF source: the rename path in `userspace/src/handlers`
//! (`sys_rename.rs` `rename_impl`).

use alloc::boxed::Box;
use alloc::sync::Arc;
use core::sync::atomic::{AtomicU32, AtomicUsize, Ordering};

use narf_filesystem::{
    DirEntry, DirOps, FileOps, FileType, FsError, FsFuture, FsInstance, Mode, Stat,
};

use crate::abi_test_support::*;

const AT_FDCWD: u64 = (-100i64) as u64;
const RENAME_NOREPLACE: u64 = 1;

/// The rename source.
struct RaceFile {
    ino: u64,
}

impl FileOps for RaceFile {
    fn ino(&self) -> u64 {
        self.ino
    }
    fn read<'a>(&'a self, _offset: u64, _buf: &'a mut [u8]) -> FsFuture<'a, usize> {
        Box::pin(async { Ok(0) })
    }
    fn write<'a>(&'a self, _offset: u64, buf: &'a [u8]) -> FsFuture<'a, usize> {
        let n = buf.len();
        Box::pin(async move { Ok(n) })
    }
    fn stat(&self) -> Stat {
        Stat {
            size: 0,
            blocks: 0,
            mode: Mode {
                file_type: FileType::File,
                perms: 0o666,
            },
            mtime_cycles: 0,
        }
    }
}

/// The inode number of the rename source.
const SOURCE_INO: u64 = 0x7261_6365_0002;

/// A directory at the moment another task has just made `dst`: the walk
/// missed it, and the rename the VFS then asks for finds it taken.
struct RaceDir {
    source: Arc<RaceFile>,
    plain_renames: AtomicUsize,
    rename_to_calls: AtomicUsize,
    rename_to_flags: AtomicU32,
    /// What `rename_to` answers: the refusal of a backend that holds the
    /// target, or `Unsupported` for one that takes no flags.
    rename_to_answer: FsError,
}

impl RaceDir {
    fn new(rename_to_answer: FsError) -> Self {
        Self {
            source: Arc::new(RaceFile { ino: SOURCE_INO }),
            plain_renames: AtomicUsize::new(0),
            rename_to_calls: AtomicUsize::new(0),
            rename_to_flags: AtomicU32::new(0),
            rename_to_answer,
        }
    }
}

impl DirOps for RaceDir {
    fn ino(&self) -> u64 {
        0x7261_6365_0000
    }
    fn lookup(&self, name: &str) -> Option<Arc<dyn FileOps>> {
        (name == "src").then(|| self.source.clone() as Arc<dyn FileOps>)
    }
    fn iter<'a>(&'a self) -> Box<dyn Iterator<Item = DirEntry> + 'a> {
        Box::new(core::iter::empty())
    }
    fn dir_mode(&self) -> u16 {
        0o777
    }
    fn rename<'a>(&'a self, _old_name: &'a str, _new_name: &'a str) -> FsFuture<'a, ()> {
        self.plain_renames.fetch_add(1, Ordering::AcqRel);
        Box::pin(async { Ok(()) })
    }
    fn rename_to<'a>(
        &'a self,
        _old_name: &'a str,
        _new_dir: &'a dyn DirOps,
        _new_name: &'a str,
        flags: u32,
    ) -> FsFuture<'a, ()> {
        self.rename_to_calls.fetch_add(1, Ordering::AcqRel);
        self.rename_to_flags.store(flags, Ordering::Release);
        let answer = self.rename_to_answer;
        Box::pin(async move { Err(answer) })
    }
}

struct RaceFs {
    root: Arc<RaceDir>,
}

impl FsInstance for RaceFs {
    fn root(&self) -> Arc<dyn DirOps> {
        self.root.clone()
    }
    fn name(&self) -> &str {
        "create-race"
    }
}

/// Mount a fresh [`RaceDir`] at `at`, run `body` on it, unmount.
fn with_race_dir(
    at: &'static str,
    rename_to_answer: FsError,
    body: impl FnOnce(&RaceDir) -> Result<(), &'static str>,
) -> Result<(), &'static str> {
    let root = Arc::new(RaceDir::new(rename_to_answer));
    let handle = registry()
        .mount_arc(
            &bootstrap_mount_authority(),
            at,
            Arc::new(RaceFs { root: root.clone() }),
        )
        .map_err(|_| "fixture: mounting the racing directory failed")?;
    let result = body(&root);
    let _ = registry().unmount(&handle, at);
    result
}

fn renameat2_noreplace(old: &core::ffi::CStr, new: &core::ffi::CStr) -> Option<i64> {
    call(
        Syscall::Renameat2.raw(),
        a4(
            AT_FDCWD,
            old.as_ptr() as u64,
            AT_FDCWD,
            new.as_ptr() as u64,
            RENAME_NOREPLACE,
        ),
    )
}

/// `do_renameat2` checks `RENAME_NOREPLACE` with both parents locked, so a
/// destination created after the walk is refused (EEXIST), not replaced.
/// NARF checked it in the walk and then asked for a plain rename, which
/// replaced the name; the flag now goes to the filesystem, which decides it
/// under its own lock. A filesystem that takes no flags keeps the walk's
/// answer and the plain rename.
fn smoke_abi_renameat2_noreplace_is_decided_by_the_filesystem() -> TestResult {
    with_setup(|| {
        // The disk filesystems refuse with `AlreadyExists`; memfs, overlayfs
        // and FUSE with `Busy`.
        for (at, old, new, answer) in [
            (
                "/abi-noreplace-race",
                c"/abi-noreplace-race/src",
                c"/abi-noreplace-race/dst",
                FsError::AlreadyExists,
            ),
            (
                "/abi-noreplace-race-busy",
                c"/abi-noreplace-race-busy/src",
                c"/abi-noreplace-race-busy/dst",
                FsError::Busy,
            ),
        ] {
            with_race_dir(at, answer, |dir| {
                if renameat2_noreplace(old, new) != Some(EEXIST) {
                    return Err("renameat2(RENAME_NOREPLACE) onto a name the filesystem holds was not EEXIST");
                }
                if dir.rename_to_calls.load(Ordering::Acquire) != 1
                    || dir.rename_to_flags.load(Ordering::Acquire) != RENAME_NOREPLACE as u32
                {
                    return Err("RENAME_NOREPLACE did not reach the filesystem");
                }
                if dir.plain_renames.load(Ordering::Acquire) != 0 {
                    return Err("RENAME_NOREPLACE was performed as a plain rename");
                }
                Ok(())
            })?;
        }
        // A filesystem without flags: the walk's answer stands.
        with_race_dir("/abi-noreplace-plain", FsError::Unsupported, |dir| {
            if renameat2_noreplace(c"/abi-noreplace-plain/src", c"/abi-noreplace-plain/dst")
                != Some(0)
            {
                return Err("RENAME_NOREPLACE on a filesystem without flags failed");
            }
            if dir.plain_renames.load(Ordering::Acquire) != 1 {
                return Err("RENAME_NOREPLACE on a filesystem without flags did not rename");
            }
            Ok(())
        })
    })
}
kernel_test_in!(
    "syscall_abi/create-race",
    smoke_abi_renameat2_noreplace_is_decided_by_the_filesystem
);
