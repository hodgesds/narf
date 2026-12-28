// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md. Semantics from Linux
// `fs/namei.c` (`lookup_open`, `open_last_lookups`, `do_renameat2`) at
// b90c984d615e.

//! Linux syscall ABI conformance — a create that races another task's.
//!
//! Linux decides whether a name exists and makes its change with the parent
//! directory's `i_rwsem` held: `lookup_open` looks the name up and creates it
//! under the lock, and `do_renameat2` checks `RENAME_NOREPLACE` against the
//! new dentry with both parents locked. NARF's path walk holds nothing across
//! the filesystem call, so a name another task makes between the walk and
//! the call reaches the filesystem, which decides under its own lock. The
//! directory here is that filesystem at that moment: its lookup misses the
//! name, and its create and rename find it taken.
//!
//! NARF source: the open and rename paths in `userspace/src/handlers`
//! (`core.inc.rs` `open_impl_reserved`, `sys_rename.rs` `rename_impl`).

use alloc::boxed::Box;
use alloc::sync::Arc;
use core::sync::atomic::{AtomicU32, AtomicUsize, Ordering};

use narf_filesystem::{
    DirEntry, DirOps, FileOps, FileType, FsError, FsFuture, FsInstance, Mode, Stat,
};
use narf_lib::sync::IrqSafeSpinLock;

use crate::abi_test_support::*;
use narf_lib::tcb_arena::TcbArc;

const AT_FDCWD: u64 = (-100i64) as u64;
const O_WRONLY: u64 = 0o1;
const O_CREAT: u64 = 0o100;
const O_EXCL: u64 = 0o200;
const RENAME_NOREPLACE: u64 = 1;

/// The file another task created; also the rename source.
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

/// The inode number of the file the racing create made.
const WINNER_INO: u64 = 0x7261_6365_0001;
/// The inode number of the rename source.
const SOURCE_INO: u64 = 0x7261_6365_0002;

/// A directory at the moment another task has just made `f` and `dst`: the
/// walk missed them, and the create or rename the VFS then asks for finds
/// them taken.
struct RaceDir {
    /// `f`, once the racing create has made it.
    winner: IrqSafeSpinLock<Option<Arc<RaceFile>>>,
    source: Arc<RaceFile>,
    creates: AtomicUsize,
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
            winner: IrqSafeSpinLock::new(None),
            source: Arc::new(RaceFile { ino: SOURCE_INO }),
            creates: AtomicUsize::new(0),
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
    fn lookup(&self, name: &str) -> Option<TcbArc<dyn FileOps>> {
        match name {
            "f" => self
                .winner
                .lock()
                .clone()
                .map(|file| file as TcbArc<dyn FileOps>),
            "src" => Some(self.source.clone() as TcbArc<dyn FileOps>),
            _ => None,
        }
    }
    fn iter<'a>(&'a self) -> Box<dyn Iterator<Item = DirEntry> + 'a> {
        Box::new(core::iter::empty())
    }
    fn dir_mode(&self) -> u16 {
        0o777
    }
    /// The other task's create of `name` lands first, as a filesystem's own
    /// does (the cached negative entry goes); this one finds it taken.
    fn create_with_attrs<'a>(
        &'a self,
        name: &'a str,
        _perms: u16,
        _uid: u32,
        _gid: u32,
    ) -> FsFuture<'a, TcbArc<dyn FileOps>> {
        self.creates.fetch_add(1, Ordering::AcqRel);
        {
            let _mutation = narf_filesystem::begin_path_mutation(self, &[name]);
            *self.winner.lock() = Some(Arc::new(RaceFile { ino: WINNER_INO }));
        }
        Box::pin(async { Err(FsError::Busy) })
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
    fn root(&self) -> TcbArc<dyn DirOps> {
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
            TcbArc::new(RaceFs { root: root.clone() }),
        )
        .map_err(|_| "fixture: mounting the racing directory failed")?;
    let result = body(&root);
    let _ = registry().unmount(&handle, at);
    result
}

fn openat(path: &core::ffi::CStr, flags: u64) -> Option<i64> {
    call(
        Syscall::Openat.raw(),
        a3(AT_FDCWD, path.as_ptr() as u64, flags, 0o644),
    )
}

/// `lookup_open`: an `O_CREAT` open without `O_EXCL` whose create loses to
/// another task's opens the file that task made. NARF reported EEXIST, which
/// an open without `O_EXCL` never returns: two processes opening one log or
/// lock file with `O_CREAT` at once had one of them fail.
fn smoke_abi_open_creat_opens_the_file_a_racing_create_made() -> TestResult {
    with_setup(|| {
        with_race_dir("/abi-creat-race", FsError::Unsupported, |dir| {
            let fd = match openat(c"/abi-creat-race/f", O_CREAT | O_WRONLY) {
                Some(fd) if fd >= 0 => fd as u64,
                Some(EEXIST) => {
                    return Err(
                        "O_CREAT without O_EXCL failed EEXIST on a file a racing create made",
                    )
                }
                _ => return Err("O_CREAT without O_EXCL failed on a racing create"),
            };
            let mut sb = [0u8; 144];
            let stat = call(Syscall::Fstat.raw(), a1(fd, sb.as_mut_ptr() as u64));
            let _ = call(Syscall::Close.raw(), a0(fd));
            if stat != Some(0) {
                return Err("fstat of the opened file failed");
            }
            if u64::from_ne_bytes(sb[8..16].try_into().unwrap()) != WINNER_INO {
                return Err("the open did not return the file the racing create made");
            }
            if dir.creates.load(Ordering::Acquire) != 1 {
                return Err("the open created again after finding the name taken");
            }
            Ok(())
        })?;
        // `O_EXCL` keeps EEXIST: the name the walk missed exists now.
        with_race_dir("/abi-creat-race-excl", FsError::Unsupported, |dir| {
            if openat(c"/abi-creat-race-excl/f", O_CREAT | O_EXCL | O_WRONLY) != Some(EEXIST) {
                return Err("O_CREAT|O_EXCL on a racing create was not EEXIST");
            }
            if dir.creates.load(Ordering::Acquire) != 1 {
                return Err("O_CREAT|O_EXCL created more than once");
            }
            Ok(())
        })
    })
}
kernel_test_in!(
    "syscall_abi/create-race",
    smoke_abi_open_creat_opens_the_file_a_racing_create_made
);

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
