// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.
// Related Linux source: include/linux/fs.h (get_write_access,
// deny_write_access), fs/open.c, fs/exec.c, kernel/fork.c.

//! Who writes to a file and who runs it: Linux's `inode->i_writecount`.
//!
//! The count is above 0 for as many times as the file is open for writing, and
//! below 0 for as many times as it is being run. It is never both: whoever comes
//! second gets `ETXTBSY`.
//!
//! NARF has no inode that every open of a file shares, so the counts are in a
//! table, by [`InodeKey`]. Each superblock has one, so that a filesystem that is
//! busy does not hold up another, and mounts that show the same inodes share it
//! ([`FsInstance::inode_identity`](crate::FsInstance::inode_identity)). Only a file
//! that is counted is in it.
//!
//! [`WriteCount`] is one such use, until it is dropped. An open file description
//! holds one, and what shares the description shares the count: a `fork` or an
//! exit of a process with others changes no table.

use alloc::sync::Arc;
use core::fmt;
use narf_lib::tcb_arena::TcbArc;

use narf_lib::sync::IrqSafeSpinLock;

use crate::tcb_map::TcbMap;
use crate::{FileOps, FileType, InodeKey, SuperActive};

/// `ETXTBSY`: the file is run and cannot be written to, or the other way round.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TextFileBusy;

/// The files of a superblock that are written to or run. No other lock is taken
/// under this one.
/// Arena-backed (#5565): open/exec in any domain counts here.
pub(crate) struct WriteCounts(IrqSafeSpinLock<TcbMap<InodeKey, i64>>);

impl WriteCounts {
    pub(crate) const fn new() -> Self {
        Self(IrqSafeSpinLock::new(TcbMap::new()))
    }
}

/// The files that are on no mount: memfds.
static UNMOUNTED: WriteCounts = WriteCounts::new();

/// One open for writing or one run of a file.
pub struct WriteCount {
    /// `None` for [`UNMOUNTED`].
    counts: Option<Arc<WriteCounts>>,
    key: InodeKey,
    by: i64,
    /// Keeps the key from being used for another file.
    _file: TcbArc<dyn FileOps>,
}

impl fmt::Debug for WriteCount {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WriteCount")
            .field("key", &self.key)
            .field("by", &self.by)
            .finish_non_exhaustive()
    }
}

impl WriteCount {
    /// `get_write_access` for the open of `file` for writing, on the superblock
    /// `active` if it is on one. `None` for a file that is not counted: only a
    /// regular one can be run, and one without an inode number cannot be told
    /// from others.
    pub fn writer(
        file: &TcbArc<dyn FileOps>,
        active: Option<&SuperActive>,
    ) -> Result<Option<Self>, TextFileBusy> {
        Self::take(file, active, 1)
    }

    /// `deny_write_access` for the run of `file`, as for [`Self::writer`].
    pub fn runner(
        file: &TcbArc<dyn FileOps>,
        active: Option<&SuperActive>,
    ) -> Result<Option<Self>, TextFileBusy> {
        Self::take(file, active, -1)
    }

    /// `inode_is_open_for_write`, for `file` on the superblock `active`.
    pub fn is_written(file: &dyn FileOps, active: Option<&SuperActive>) -> bool {
        let mut key = file.inode_key();
        if key.ino == 0 {
            return false;
        }
        let table = match active {
            Some(active) => active.write_counts(),
            None => {
                key.dev = file.inode_attrs().dev;
                &UNMOUNTED
            }
        };
        table.0.lock().get(&key).is_some_and(|count| *count > 0)
    }

    fn take(
        file: &TcbArc<dyn FileOps>,
        active: Option<&SuperActive>,
        by: i64,
    ) -> Result<Option<Self>, TextFileBusy> {
        let mut key = file.inode_key();
        if key.ino == 0 || file.stat().mode.file_type != FileType::File {
            return Ok(None);
        }
        let counts = match active {
            Some(active) => Some(Arc::clone(active.write_counts())),
            None => {
                key.dev = file.inode_attrs().dev;
                if key.dev == 0 {
                    return Ok(None);
                }
                None
            }
        };
        let count = Self {
            counts,
            key,
            by: 0,
            _file: TcbArc::clone(file),
        };
        count.add(by).map(Some)
    }

    fn table(&self) -> &WriteCounts {
        self.counts.as_deref().unwrap_or(&UNMOUNTED)
    }

    fn add(mut self, by: i64) -> Result<Self, TextFileBusy> {
        {
            let mut table = self.table().0.lock();
            let count = table.get_or_insert(self.key, 0);
            // One that was there is not 0, so what is refused was not made here.
            if count.signum() == -by.signum() {
                return Err(TextFileBusy);
            }
            *count += by;
        }
        self.by = by;
        Ok(self)
    }
}

impl Drop for WriteCount {
    fn drop(&mut self) {
        if self.by == 0 {
            return;
        }
        let mut table = self.table().0.lock();
        if let Some(count) = table.get_mut(&self.key) {
            *count -= self.by;
            if *count == 0 {
                table.remove(&self.key);
            }
        }
    }
}
