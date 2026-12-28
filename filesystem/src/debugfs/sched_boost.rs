// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! `sched/boost/`: one 0644 file per value of the boost policy that can be
//! tuned ([`narf_scheduler::BOOST_TUNABLES`]). They are there under every
//! policy, and only the boost policy uses them.
//!
//! A read gives the value in effect as a decimal number. A write parses like
//! the `u32` files beside this directory, but nothing is truncated or clamped:
//! a value outside the file's range is `EINVAL`, and changes nothing.

use narf_lib::tcb_arena::TcbArc;
use alloc::boxed::Box;
use alloc::sync::Arc;

use narf_scheduler::{BoostTunable, BOOST_TUNABLES};

use crate::{DirEntry, DirOps, FileOps, FileType, FsError, FsFuture, Mode, Stat};

/// The directory's inode number, past those of the knobs in `sched/`. File `i`
/// has the `i`th one after it.
pub(super) const INO: u64 = 1 << 16;

/// `/sys/kernel/debug/sched/boost`.
#[derive(Debug)]
pub(super) struct BoostDir;

impl DirOps for BoostDir {
    fn ino(&self) -> u64 {
        INO
    }
    fn inode_attrs(&self) -> crate::InodeAttrs {
        super::debugfs_attrs()
    }
    fn lookup(&self, name: &str) -> Option<TcbArc<dyn FileOps>> {
        let index = BOOST_TUNABLES.iter().position(|t| t.name() == name)?;
        Some(TcbArc::new(BoostFile {
            tunable: BOOST_TUNABLES[index],
            ino: INO + 1 + index as u64,
        }))
    }
    fn iter<'a>(&'a self) -> Box<dyn Iterator<Item = DirEntry> + 'a> {
        Box::new(BOOST_TUNABLES.iter().map(|tunable| DirEntry {
            name: tunable.name().into(),
            file_type: FileType::File,
        }))
    }
}

#[derive(Debug)]
struct BoostFile {
    tunable: &'static BoostTunable,
    ino: u64,
}

impl FileOps for BoostFile {
    fn ino(&self) -> u64 {
        self.ino
    }
    fn inode_attrs(&self) -> crate::InodeAttrs {
        super::debugfs_attrs()
    }
    fn read<'a>(&'a self, offset: u64, buf: &'a mut [u8]) -> FsFuture<'a, usize> {
        let text = alloc::format!("{}\n", self.tunable.get());
        let n = super::copy_at(text.as_bytes(), offset, buf);
        Box::pin(async move { Ok(n) })
    }
    fn write<'a>(&'a self, _offset: u64, buf: &'a [u8]) -> FsFuture<'a, usize> {
        let result = super::sched_linux::attr_write(buf).and_then(|value| {
            if self.tunable.set(value) {
                Ok(buf.len())
            } else {
                Err(FsError::InvalidData)
            }
        });
        Box::pin(async move { result })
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
}

#[cfg(feature = "kernel-test")]
#[path = "sched_boost_tests.rs"]
mod tests;
