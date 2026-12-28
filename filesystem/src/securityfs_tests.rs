// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! securityfs content-registry suite.
//!
//! Drives [`crate::securityfs`] through its `FsInstance`/`DirOps`/`FileOps`
//! surface (no VFS): registered files appear in every mount at the path
//! they were registered under, read the provider's bytes at any offset,
//! stat as Linux securityfs inodes do, refuse writes with `EINVAL`, and
//! vanish — directory included — while their `present` predicate is false.
//! Every case registers under its own `narf-test-*` names and removes them,
//! so the real `lsm` / `tpm0` registrations are left alone.

extern crate alloc;

use narf_lib::tcb_arena::TcbArc;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, Ordering};

use narf_kernel_test::{kernel_test_in, TestResult};

use crate::securityfs::{self, SecurityFs, SecurityFsFile};
use crate::{DirOps, FileOps, FileType, FsError, FsInstance};

// The securityfs futures are always immediately ready, so a single poll
// completes them. Mirrors debugfs_tests.
fn poll_once<F: core::future::Future>(mut fut: F) -> Option<F::Output> {
    use core::pin::Pin;
    use core::task::{Context, Poll, RawWaker, RawWakerVTable, Waker};
    fn raw_waker() -> RawWaker {
        unsafe fn no_clone(_: *const ()) -> RawWaker {
            raw_waker()
        }
        unsafe fn no_op(_: *const ()) {}
        const VTAB: RawWakerVTable = RawWakerVTable::new(no_clone, no_op, no_op, no_op);
        RawWaker::new(core::ptr::null(), &VTAB)
    }
    // SAFETY: the vtable's no-op fns are sound for a single-threaded test poll.
    let waker = unsafe { Waker::from_raw(raw_waker()) };
    let mut cx = Context::from_waker(&waker);
    // SAFETY: `fut` is a local that outlives this block and is not moved.
    let pinned = unsafe { Pin::new_unchecked(&mut fut) };
    match pinned.poll(&mut cx) {
        Poll::Ready(v) => Some(v),
        Poll::Pending => None,
    }
}

fn read_at(file: &TcbArc<dyn FileOps>, offset: u64, len: usize) -> Option<Vec<u8>> {
    let mut buf = vec![0u8; len];
    match poll_once(file.read(offset, &mut buf)) {
        Some(Ok(n)) => {
            buf.truncate(n);
            Some(buf)
        }
        _ => None,
    }
}

fn names(dir: &TcbArc<dyn DirOps>) -> Vec<(String, FileType)> {
    dir.iter()
        .map(|e| (String::from(&*e.name), e.file_type))
        .collect()
}

const ROOT_FILE: &str = "narf-test-root";
const DIR: &str = "narf-test-dir";
const DIR_FILE: &str = "blob";
const ROOT_BYTES: &[u8] = b"alpha,beta";
const BLOB: &[u8] = &[0x03, 0x00, 0x00, 0x00, 0xde, 0xad, 0xbe, 0xef, 0x00];

fn root_file() -> SecurityFsFile {
    SecurityFsFile {
        mode: 0o444,
        read: Arc::new(|offset, buf| securityfs::read_from_buffer(ROOT_BYTES, offset, buf)),
        present: None,
    }
}

fn blob_file() -> SecurityFsFile {
    SecurityFsFile {
        mode: 0o440,
        read: Arc::new(|offset, buf| securityfs::read_from_buffer(BLOB, offset, buf)),
        present: None,
    }
}

fn cleanup() {
    securityfs::remove_file(None, ROOT_FILE);
    securityfs::remove_file(Some(DIR), DIR_FILE);
}

/// Registered root files and directories appear in a mount, read the
/// provider's bytes at any offset, and stat like Linux securityfs inodes.
fn smoke_securityfs_registered_files_project() -> TestResult {
    let run = || -> Result<(), &'static str> {
        securityfs::create_file(None, ROOT_FILE, root_file())
            .map_err(|_| "root file registration failed")?;
        securityfs::create_file(Some(DIR), DIR_FILE, blob_file())
            .map_err(|_| "directory file registration failed")?;

        let fs = SecurityFs::new();
        if fs.name() != "securityfs" || fs.magic() != crate::super_magic::SECURITYFS_MAGIC {
            return Err("securityfs mount does not report its type and magic");
        }
        let root = fs.root();
        if root.ino() != 1 {
            return Err("securityfs root is not inode 1 (simple_fill_super)");
        }
        let listed = names(&root);
        if !listed.contains(&(String::from(ROOT_FILE), FileType::File)) {
            return Err("registered root file missing from readdir");
        }
        if !listed.contains(&(String::from(DIR), FileType::Dir)) {
            return Err("registered directory missing from readdir");
        }

        // A root file reads its provider's bytes, also from an offset, and
        // hits EOF past the end.
        let file = root.lookup(ROOT_FILE).ok_or("root file lookup failed")?;
        if read_at(&file, 0, 64).as_deref() != Some(ROOT_BYTES) {
            return Err("root file read != provider bytes");
        }
        if read_at(&file, 6, 64).as_deref() != Some(&ROOT_BYTES[6..]) {
            return Err("root file offset read wrong");
        }
        if read_at(&file, ROOT_BYTES.len() as u64, 64).as_deref() != Some(&[][..]) {
            return Err("root file read at EOF != 0 bytes");
        }
        let st = file.stat();
        if st.size != 0 || st.mode.perms != 0o444 || st.mode.file_type != FileType::File {
            return Err("root file stat is not a 0-byte 0444 regular file");
        }
        // No securityfs file NARF registers has `->write`: EINVAL.
        if !matches!(
            poll_once(file.write(0, b"x")),
            Some(Err(FsError::InvalidData))
        ) {
            return Err("write to a securityfs file did not fail with EINVAL");
        }

        // The directory holds its file; binary bytes (NULs included) pass
        // through unchanged and the mode is the registered one.
        let dir = root.lookup_dir(DIR).ok_or("directory lookup failed")?;
        if names(&dir) != vec![(String::from(DIR_FILE), FileType::File)] {
            return Err("directory readdir != its one registered file");
        }
        let blob = dir.lookup(DIR_FILE).ok_or("directory file lookup failed")?;
        if read_at(&blob, 0, 64).as_deref() != Some(BLOB) {
            return Err("binary file read != provider bytes");
        }
        if blob.stat().mode.perms != 0o440 {
            return Err("binary file mode != registered 0440");
        }

        // Inode numbers: distinct, reported by readdir, and kept when the
        // same path is registered again.
        let blob_ino = blob.ino();
        if blob_ino <= 1 || blob_ino == file.ino() || blob_ino == dir.ino() {
            return Err("securityfs inode numbers are not distinct");
        }
        if dir.entry_ino(DIR_FILE) != Some(blob_ino) || root.entry_ino(DIR) != Some(dir.ino()) {
            return Err("readdir inode numbers disagree with lookup");
        }
        securityfs::create_file(Some(DIR), DIR_FILE, blob_file())
            .map_err(|_| "re-registration was refused")?;
        let again = root
            .lookup_dir(DIR)
            .and_then(|d| d.lookup(DIR_FILE))
            .ok_or("re-registered file missing")?;
        if again.ino() != blob_ino {
            return Err("re-registration changed the inode number");
        }

        // Removing the last file takes its directory with it.
        securityfs::remove_file(Some(DIR), DIR_FILE);
        if root.lookup_dir(DIR).is_some() || names(&root).iter().any(|(n, _)| n == DIR) {
            return Err("emptied directory still listed");
        }
        securityfs::remove_file(None, ROOT_FILE);
        if root.lookup(ROOT_FILE).is_some() {
            return Err("removed root file still resolves");
        }
        Ok(())
    };
    let result = run();
    cleanup();
    match result {
        Ok(()) => TestResult::Pass,
        Err(m) => TestResult::Fail(m),
    }
}
kernel_test_in!(
    "filesystem/securityfs",
    smoke_securityfs_registered_files_project
);

static TEST_PRESENT: AtomicBool = AtomicBool::new(false);

fn test_present() -> bool {
    TEST_PRESENT.load(Ordering::Relaxed)
}

/// A file whose state does not exist yet is absent, and so is the
/// directory holding only it — `tpm_bios_log_setup` creates no `tpm0/`
/// without an event log.
fn smoke_securityfs_conditional_file_absent_until_present() -> TestResult {
    let run = || -> Result<(), &'static str> {
        TEST_PRESENT.store(false, Ordering::Relaxed);
        let file = SecurityFsFile {
            present: Some(test_present),
            ..blob_file()
        };
        securityfs::create_file(Some(DIR), DIR_FILE, file)
            .map_err(|_| "conditional registration failed")?;
        let root = SecurityFs::new().root();
        if root.lookup_dir(DIR).is_some() || names(&root).iter().any(|(n, _)| n == DIR) {
            return Err("directory of an absent file is visible");
        }
        TEST_PRESENT.store(true, Ordering::Relaxed);
        let dir = root
            .lookup_dir(DIR)
            .ok_or("directory missing once its file is present")?;
        if dir.lookup(DIR_FILE).is_none() {
            return Err("file missing once present");
        }
        TEST_PRESENT.store(false, Ordering::Relaxed);
        if dir.lookup(DIR_FILE).is_some() || dir.iter().next().is_some() {
            return Err("file still visible after its state went away");
        }
        Ok(())
    };
    let result = run();
    TEST_PRESENT.store(false, Ordering::Relaxed);
    cleanup();
    match result {
        Ok(()) => TestResult::Pass,
        Err(m) => TestResult::Fail(m),
    }
}
kernel_test_in!(
    "filesystem/securityfs",
    smoke_securityfs_conditional_file_absent_until_present
);

/// Names are single path components, and a root file and a directory
/// cannot share a name.
fn smoke_securityfs_rejects_bad_and_clashing_names() -> TestResult {
    let run = || -> Result<(), &'static str> {
        for bad in ["", ".", "..", "a/b"] {
            if securityfs::create_file(None, bad, root_file()) != Err(FsError::InvalidData) {
                return Err("an invalid file name was accepted");
            }
        }
        if securityfs::create_file(Some("a/b"), DIR_FILE, blob_file()) != Err(FsError::InvalidData)
        {
            return Err("an invalid directory name was accepted");
        }
        securityfs::create_file(Some(DIR), DIR_FILE, blob_file())
            .map_err(|_| "directory file registration failed")?;
        if securityfs::create_file(None, DIR, root_file()) != Err(FsError::AlreadyExists) {
            return Err("a root file shadowing a directory was accepted");
        }
        securityfs::remove_file(Some(DIR), DIR_FILE);
        securityfs::create_file(None, ROOT_FILE, root_file())
            .map_err(|_| "root file registration failed")?;
        if securityfs::create_file(Some(ROOT_FILE), DIR_FILE, blob_file())
            != Err(FsError::AlreadyExists)
        {
            return Err("a directory shadowing a root file was accepted");
        }
        Ok(())
    };
    let result = run();
    cleanup();
    match result {
        Ok(()) => TestResult::Pass,
        Err(m) => TestResult::Fail(m),
    }
}
kernel_test_in!(
    "filesystem/securityfs",
    smoke_securityfs_rejects_bad_and_clashing_names
);

/// `mount -t securityfs` builds the real filesystem, not a placeholder
/// directory: a registered file is visible through the registry's mount.
fn smoke_securityfs_fstype_builds_registry_view() -> TestResult {
    let run = || -> Result<(), &'static str> {
        securityfs::create_file(None, ROOT_FILE, root_file())
            .map_err(|_| "root file registration failed")?;
        let fstype = crate::lookup_fstype("securityfs").ok_or("securityfs not registered")?;
        let fs = fstype
            .init(&crate::MountRequest {
                fs_type: "securityfs",
                source: "securityfs",
                options: "",
                uid: 0,
                gid: 0,
                umask: 0o022,
                initial_namespace: true,
                read_only: false,
            })
            .map_err(|_| "securityfs constructor failed")?;
        if fs.fs_type() != "securityfs" {
            return Err("securityfs mount lists another type");
        }
        let file = fs
            .root()
            .lookup(ROOT_FILE)
            .ok_or("registered file missing from a securityfs mount")?;
        if read_at(&file, 0, 64).as_deref() != Some(ROOT_BYTES) {
            return Err("securityfs mount read != provider bytes");
        }
        Ok(())
    };
    let result = run();
    cleanup();
    match result {
        Ok(()) => TestResult::Pass,
        Err(m) => TestResult::Fail(m),
    }
}
kernel_test_in!(
    "filesystem/securityfs",
    smoke_securityfs_fstype_builds_registry_view
);
