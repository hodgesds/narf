// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: NARF contributors
// Linux source for this file:
// - kernel/sched/debug.c (GPL-2.0)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.4/kernel/sched/debug.c
// Linux kernel credits: see LICENSES.md.
// Modified for NARF, 2026-12-28: a tree of directory objects.

//! `sched/fair_server/cpu<N>/{runtime,period}`: the parameters of the deadline
//! server of each CPU, in ns ([`narf_scheduler::deadline`]). A runtime of 0
//! switches the server off.
//!
//! A write takes a decimal number (`kstrtoull_from_user` with base 10). It is
//! `EINVAL` for more runtime than period and for a period outside of 100 us to
//! 4.194304 s, and `EBUSY` if the CPUs have promised too much already.

use alloc::boxed::Box;
use narf_lib::tcb_arena::TcbArc;

use narf_scheduler::deadline::{fair_server_params, set_fair_server_params, ParamError};

use crate::{DirEntry, DirOps, FileOps, FileType, FsError, FsFuture, Mode, Stat};

/// The directory's inode number, past those of `sched/boost/`. Three follow for
/// each CPU: its directory and the two files.
const INO: u64 = 1 << 17;

const FILES: [&str; 2] = ["runtime", "period"];

fn cpus() -> narf_lib::cpumask::CpuMask {
    narf_scheduler::online_cpu_set().mask()
}

/// `/sys/kernel/debug/sched/fair_server`.
#[derive(Debug)]
pub(super) struct ServerDir;

impl DirOps for ServerDir {
    fn ino(&self) -> u64 {
        INO
    }
    fn inode_attrs(&self) -> crate::InodeAttrs {
        super::debugfs_attrs()
    }
    fn lookup(&self, _name: &str) -> Option<TcbArc<dyn FileOps>> {
        None
    }
    fn lookup_dir(&self, name: &str) -> Option<TcbArc<dyn DirOps>> {
        let digits = name.strip_prefix("cpu")?;
        let cpu = digits.parse::<usize>().ok()?;
        // No other spelling of the number.
        if alloc::format!("{cpu}") != digits || !cpus().contains(cpu) {
            return None;
        }
        Some(TcbArc::new(CpuDir { cpu }))
    }
    fn iter<'a>(&'a self) -> Box<dyn Iterator<Item = DirEntry> + 'a> {
        Box::new(cpus().iter().map(|cpu| DirEntry {
            name: alloc::format!("cpu{cpu}").into(),
            file_type: FileType::Dir,
        }))
    }
}

#[derive(Debug)]
struct CpuDir {
    cpu: usize,
}

impl DirOps for CpuDir {
    fn ino(&self) -> u64 {
        INO + 1 + 3 * self.cpu as u64
    }
    fn inode_attrs(&self) -> crate::InodeAttrs {
        super::debugfs_attrs()
    }
    fn lookup(&self, name: &str) -> Option<TcbArc<dyn FileOps>> {
        let index = FILES.iter().position(|file| *file == name)?;
        Some(TcbArc::new(ServerFile {
            cpu: self.cpu,
            index,
        }))
    }
    fn iter<'a>(&'a self) -> Box<dyn Iterator<Item = DirEntry> + 'a> {
        Box::new(FILES.iter().map(|file| DirEntry {
            name: (*file).into(),
            file_type: FileType::File,
        }))
    }
}

/// One of [`FILES`].
#[derive(Debug)]
struct ServerFile {
    cpu: usize,
    index: usize,
}

impl ServerFile {
    /// `sched_server_write_common`.
    fn set(&self, buf: &[u8]) -> Result<(), FsError> {
        let value = super::sched_linux::kstrtoull10(buf)?;
        let (runtime, period) = match self.index {
            0 => (Some(value), None),
            _ => (None, Some(value)),
        };
        set_fair_server_params(self.cpu, runtime, period).map_err(|error| match error {
            ParamError::Invalid => FsError::InvalidData,
            ParamError::Busy => FsError::Busy,
        })
    }
}

impl FileOps for ServerFile {
    fn ino(&self) -> u64 {
        INO + 2 + 3 * self.cpu as u64 + self.index as u64
    }
    fn inode_attrs(&self) -> crate::InodeAttrs {
        super::debugfs_attrs()
    }
    fn read<'a>(&'a self, offset: u64, buf: &'a mut [u8]) -> FsFuture<'a, usize> {
        let (runtime, period) = fair_server_params(self.cpu).unwrap_or((0, 0));
        let value = [runtime, period][self.index];
        let text = alloc::format!("{value}\n");
        let n = super::copy_at(text.as_bytes(), offset, buf);
        Box::pin(async move { Ok(n) })
    }
    fn write<'a>(&'a self, _offset: u64, buf: &'a [u8]) -> FsFuture<'a, usize> {
        let result = self.set(buf).map(|()| buf.len());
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
#[path = "sched_server_tests.rs"]
mod tests;
