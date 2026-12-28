// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.
// Related Linux source: mm/swapfile.c (`swaps_proc_ops`).

//! `/proc/swaps`: the active swap areas, and a poll event for every
//! `swapon` and `swapoff`.
//!
//! Only areas `swapon(2)` activated have a file to name. The compressed-RAM
//! area of the `zram` boot option has none, and no size either, so it is not
//! listed.

use narf_lib::tcb_arena::TcbArc;
use alloc::boxed::Box;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::fmt::Write;
use core::sync::atomic::{AtomicU64, Ordering};

use super::{proc_attrs, slice_read, ProcFile};
use crate::swapfile::{self, SwapRow};
use crate::{FileOps, FileType, FsError, FsFuture, Mode, Stat, POLL_ERR, POLL_IN, POLL_PRI};

/// `swap_show`.
fn render(rows: &[SwapRow]) -> Vec<u8> {
    let mut out = String::from("Filename\t\t\t\tType\t\tSize\t\tUsed\t\tPriority\n");
    for row in rows {
        // `seq_file_path(swap, file, " \t\n\\")`.
        let mut name = String::new();
        for c in row.path.chars() {
            match c {
                ' ' | '\t' | '\n' | '\\' => {
                    let _ = write!(name, "\\{:03o}", c as u32);
                }
                c => name.push(c),
            }
        }
        let pad = 40usize.saturating_sub(name.len()).max(1);
        let kind = if row.is_device { "partition" } else { "file\t" };
        let tab = |kib: u64| if kib < 10_000_000 { "\t" } else { "" };
        let (size, used) = (row.pages * 4, row.used * 4);
        let _ = writeln!(
            out,
            "{name}{:pad$}{kind}\t{size}\t{}{used}\t{}{}",
            "",
            tab(size),
            tab(used),
            row.priority,
        );
    }
    out.into_bytes()
}

/// The registry entry.
#[derive(Debug)]
pub(super) struct SwapsNode;

impl ProcFile for SwapsNode {
    fn read(&self) -> Vec<u8> {
        render(&swapfile::rows())
    }

    /// `swaps_open`: each open file remembers the last change it was told of.
    fn open(&self, ino: u64, _write: bool) -> Result<Option<TcbArc<dyn FileOps>>, FsError> {
        Ok(Some(TcbArc::new(SwapsFile {
            ino,
            seen: AtomicU64::new(swapfile::changes()),
        })))
    }
}

struct SwapsFile {
    ino: u64,
    /// `seq->poll_event`.
    seen: AtomicU64,
}

impl FileOps for SwapsFile {
    fn ino(&self) -> u64 {
        self.ino
    }
    fn inode_attrs(&self) -> crate::InodeAttrs {
        proc_attrs()
    }
    fn read<'a>(&'a self, offset: u64, buf: &'a mut [u8]) -> FsFuture<'a, usize> {
        Box::pin(async move { slice_read(&SwapsNode.read(), offset, buf) })
    }
    fn write<'a>(&'a self, _offset: u64, _buf: &'a [u8]) -> FsFuture<'a, usize> {
        Box::pin(async { Err(FsError::ReadOnly) })
    }
    fn stat(&self) -> Stat {
        Stat {
            size: 0,
            blocks: 0,
            mode: Mode {
                file_type: FileType::File,
                perms: 0o444,
            },
            mtime_cycles: 0,
        }
    }

    /// `swaps_poll`.
    fn poll_readiness(&self) -> u32 {
        if self.seen.load(Ordering::Acquire) == swapfile::changes() {
            POLL_IN
        } else {
            POLL_IN | POLL_ERR | POLL_PRI
        }
    }
    fn arm_readiness(
        &self,
        id: u64,
        interest: u32,
        waker: &core::task::Waker,
    ) -> Option<core::task::Poll<u32>> {
        Some(swapfile::CHANGE_WAIT.arm(id, interest, waker, || self.poll_readiness()))
    }
    fn arm_readiness_persistent(
        &self,
        id: u64,
        interest: u32,
        waker: &core::task::Waker,
    ) -> Option<u32> {
        Some(swapfile::CHANGE_WAIT.arm_persistent(id, interest, waker, || self.poll_readiness()))
    }
    fn disarm_readiness(&self, id: u64) -> bool {
        swapfile::CHANGE_WAIT.disarm(id);
        true
    }
    fn acknowledge_poll_readiness(&self, readiness: u32) -> u32 {
        if readiness & (POLL_PRI | POLL_ERR) == 0 {
            return 0;
        }
        self.seen.store(swapfile::changes(), Ordering::Release);
        POLL_PRI | POLL_ERR
    }
}

mod tests {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    fn row(path: &str, is_device: bool, pages: u64, used: u64, priority: i32) -> SwapRow {
        SwapRow {
            path: String::from(path),
            is_device,
            pages,
            used,
            priority,
        }
    }

    /// Byte for byte what Linux prints: util-linux splits on white space, but
    /// other readers count tabs.
    fn smoke_swaps_format() -> TestResult {
        let rows = [
            row("/dev/vda2", true, 1024, 16, -1),
            row("/swap file", false, 2_500_000, 0, 5),
        ];
        let expected = concat!(
            "Filename\t\t\t\tType\t\tSize\t\tUsed\t\tPriority\n",
            "/dev/vda2                               partition\t4096\t\t64\t\t-1\n",
            "/swap\\040file                           file\t\t10000000\t0\t\t5\n",
        );
        if render(&rows) == expected.as_bytes() {
            TestResult::Pass
        } else {
            TestResult::Fail("/proc/swaps differs from swap_show")
        }
    }
    kernel_test_in!("filesystem/procfs/swaps", smoke_swaps_format);

    /// The name is padded to 40 columns, and by at least one space.
    fn smoke_swaps_long_name() -> TestResult {
        let long = "/a-directory-with-a-long-name/another-one/swapfile";
        let text = render(&[row(long, false, 1, 1, 0)]);
        let expected = alloc::format!("{long} file\t\t4\t\t4\t\t0\n");
        if text.ends_with(expected.as_bytes()) {
            TestResult::Pass
        } else {
            TestResult::Fail("a long name is not followed by one space")
        }
    }
    kernel_test_in!("filesystem/procfs/swaps", smoke_swaps_long_name);
}
