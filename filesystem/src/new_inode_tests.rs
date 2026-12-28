// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! What a directory whose filesystem has no create of its own with an owner
//! and a mode ([`DirOps::create_with_attrs`]) does with both.

#![cfg(any(test, feature = "kernel-test"))]

use alloc::boxed::Box;
use alloc::sync::Arc;
use narf_lib::tcb_arena::TcbArc;

use narf_kernel_test::{kernel_test_in, TestResult};
use narf_lib::sync::IrqSafeSpinLock;

use crate::procfs::poll_once;
use crate::{DirEntry, DirOps, FileOps, FileType, FsError, FsFuture, Mode, Stat};

/// A file whose filesystem answers `answer` to a change of owner or mode.
struct PlainFile {
    answer: Option<FsError>,
}

impl PlainFile {
    fn reply<'a>(&self) -> FsFuture<'a, ()> {
        let reply = self.answer.map_or(Ok(()), Err);
        Box::pin(async move { reply })
    }
}

impl FileOps for PlainFile {
    fn read<'a>(&'a self, _offset: u64, _buf: &'a mut [u8]) -> FsFuture<'a, usize> {
        Box::pin(async { Ok(0) })
    }

    fn write<'a>(&'a self, _offset: u64, buf: &'a [u8]) -> FsFuture<'a, usize> {
        let written = buf.len();
        Box::pin(async move { Ok(written) })
    }

    fn stat(&self) -> Stat {
        Stat {
            size: 0,
            blocks: 0,
            mode: Mode {
                file_type: FileType::File,
                perms: 0o644,
            },
            mtime_cycles: 0,
        }
    }

    fn set_owners<'a>(&'a self, _uid: u32, _gid: u32) -> FsFuture<'a, ()> {
        self.reply()
    }

    fn set_perms<'a>(&'a self, _perms: u16) -> FsFuture<'a, ()> {
        self.reply()
    }
}

/// A directory with room for the one file `f`.
struct PlainDir {
    answer: Option<FsError>,
    file: IrqSafeSpinLock<Option<Arc<PlainFile>>>,
}

impl DirOps for PlainDir {
    fn lookup(&self, _name: &str) -> Option<TcbArc<dyn FileOps>> {
        let file = self.file.lock().clone()?;
        Some(file)
    }

    fn iter<'a>(&'a self) -> Box<dyn Iterator<Item = DirEntry> + 'a> {
        Box::new(core::iter::empty())
    }

    fn create<'a>(&'a self, _name: &'a str) -> FsFuture<'a, TcbArc<dyn FileOps>> {
        let file = Arc::new(PlainFile {
            answer: self.answer,
        });
        *self.file.lock() = Some(Arc::clone(&file));
        Box::pin(async move { Ok(file as TcbArc<dyn FileOps>) })
    }

    fn unlink<'a>(&'a self, _name: &'a str) -> FsFuture<'a, ()> {
        let gone = self.file.lock().take().map(drop).ok_or(FsError::NotFound);
        Box::pin(async move { gone })
    }
}

/// A file is given the owner and mode that were asked for, or there is no
/// file. One whose filesystem keeps neither is made all the same.
fn smoke_fs_create_with_attrs_gives_them_or_no_file() -> TestResult {
    let cases = [
        (None, None),
        (Some(FsError::Unsupported), None),
        (Some(FsError::QuotaExceeded), Some(FsError::QuotaExceeded)),
        (Some(FsError::InvalidData), Some(FsError::InvalidData)),
    ];
    for (answer, want) in cases {
        let dir = PlainDir {
            answer,
            file: IrqSafeSpinLock::new(None),
        };
        let Some(made) = poll_once(dir.create_with_attrs("f", 0o4755, 1000, 1000)) else {
            return TestResult::Fail("the create did not end");
        };
        if made.err() != want {
            return TestResult::Fail("the create answers something else than the filesystem");
        }
        if dir.lookup("f").is_some() != want.is_none() {
            return TestResult::Fail("a refused create left its file, or a good one has none");
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "filesystem",
    smoke_fs_create_with_attrs_gives_them_or_no_file
);
