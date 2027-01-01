// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! `sched/llc_balancing/`: the switch and the values of cache-aware scheduling
//! ([`narf_scheduler::cache_aware`]), as Linux `kernel/sched/debug.c`
//! (`sched_init_debug`, `sched_cache_enable_fops`) makes them. All are 0644.
//!
//! `enabled` reads `%d` and takes what `kstrtobool` takes. The others are
//! `debugfs_create_u32` files: any number is stored, truncated to 32 bits.

use alloc::boxed::Box;
use alloc::string::String;
use narf_lib::tcb_arena::TcbArc;

use narf_scheduler::cache_aware::{self, Tunable, TUNABLES};

use crate::{DirEntry, DirOps, FileOps, FileType, FsError, FsFuture, Mode, Stat};

/// The directory's name in `sched/`.
pub(super) const NAME: &str = "llc_balancing";
/// The directory's inode number, past those of `sched/boost/`.
const INO: u64 = super::sched_boost::INO + (1 << 8);

/// `/sys/kernel/debug/sched/llc_balancing`.
#[derive(Debug)]
pub(super) struct LlcDir;

impl DirOps for LlcDir {
    fn ino(&self) -> u64 {
        INO
    }
    fn inode_attrs(&self) -> crate::InodeAttrs {
        super::debugfs_attrs()
    }
    fn lookup(&self, name: &str) -> Option<TcbArc<dyn FileOps>> {
        let file = if name == "enabled" {
            LlcFile {
                tunable: None,
                ino: INO + 1,
            }
        } else {
            let index = TUNABLES.iter().position(|t| t.name() == name)?;
            LlcFile {
                tunable: Some(TUNABLES[index]),
                ino: INO + 2 + index as u64,
            }
        };
        Some(TcbArc::new(file))
    }
    fn iter<'a>(&'a self) -> Box<dyn Iterator<Item = DirEntry> + 'a> {
        let names = core::iter::once("enabled").chain(TUNABLES.iter().map(|t| t.name()));
        Box::new(names.map(|name| DirEntry {
            name: name.into(),
            file_type: FileType::File,
        }))
    }
}

#[derive(Debug)]
struct LlcFile {
    /// `None` for `enabled`.
    tunable: Option<&'static Tunable>,
    ino: u64,
}

impl LlcFile {
    fn show(&self) -> String {
        match self.tunable {
            Some(tunable) => alloc::format!("{}\n", tunable.get()),
            None => alloc::format!("{}\n", u32::from(cache_aware::enabled())),
        }
    }

    fn store(&self, buf: &[u8]) -> Result<(), FsError> {
        match self.tunable {
            Some(tunable) => {
                tunable.set(super::sched_linux::attr_write(buf)? as u32);
                Ok(())
            }
            None => {
                if crate::sysfs::kstrtobool(buf)? {
                    cache_aware::enable();
                } else {
                    cache_aware::disable();
                }
                Ok(())
            }
        }
    }
}

impl FileOps for LlcFile {
    fn ino(&self) -> u64 {
        self.ino
    }
    fn inode_attrs(&self) -> crate::InodeAttrs {
        super::debugfs_attrs()
    }
    fn read<'a>(&'a self, offset: u64, buf: &'a mut [u8]) -> FsFuture<'a, usize> {
        let n = super::copy_at(self.show().as_bytes(), offset, buf);
        Box::pin(async move { Ok(n) })
    }
    fn write<'a>(&'a self, _offset: u64, buf: &'a [u8]) -> FsFuture<'a, usize> {
        let result = self.store(buf).map(|()| buf.len());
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
mod tests {
    use super::*;
    use crate::debugfs::sched_linux::tests::poll_once;
    use crate::debugfs::DebugFs;
    use crate::FsInstance;
    use narf_kernel_test::{kernel_test_in, TestResult};

    fn read(file: &TcbArc<dyn FileOps>) -> String {
        let mut buf = [0u8; 32];
        match poll_once(file.read(0, &mut buf)) {
            Some(Ok(n)) => String::from_utf8_lossy(&buf[..n]).into_owned(),
            _ => String::new(),
        }
    }

    fn write(file: &TcbArc<dyn FileOps>, text: &str) -> Option<Result<usize, FsError>> {
        poll_once(file.write(0, text.as_bytes()))
    }

    /// The directory has Linux's files, and each reads and sets the value of
    /// the scheduler.
    fn smoke_debugfs_sched_llc_balancing() -> TestResult {
        let Some(sched) = DebugFs::new().root().lookup_dir("sched") else {
            return TestResult::Fail("sched/ missing");
        };
        if !sched.iter().any(|entry| entry.name == NAME) {
            return TestResult::Fail("sched/ does not list llc_balancing/");
        }
        let Some(dir) = sched.lookup_dir(NAME) else {
            return TestResult::Fail("sched/llc_balancing/ missing");
        };
        const FILES: [&str; 6] = [
            "enabled",
            "aggr_tolerance",
            "epoch_period",
            "epoch_affinity_timeout",
            "overaggr_pct",
            "imb_pct",
        ];
        if !dir.iter().map(|entry| entry.name).eq(FILES) {
            return TestResult::Fail("not the files that sched_init_debug makes");
        }
        let Some(enabled) = dir.lookup("enabled") else {
            return TestResult::Fail("enabled missing");
        };
        let saved = cache_aware::enabled();
        let off = write(&enabled, "off\n") == Some(Ok(4))
            && read(&enabled) == "0\n"
            && !cache_aware::enabled();
        let on = write(&enabled, "1") == Some(Ok(1)) && read(&enabled) == "1\n";
        let refused = write(&enabled, "x") == Some(Err(FsError::InvalidData));
        if saved {
            cache_aware::enable();
        } else {
            cache_aware::disable();
        }
        if !off || !on || !refused || enabled.stat().mode.perms != 0o644 {
            return TestResult::Fail("enabled");
        }
        for tunable in TUNABLES {
            let Some(file) = dir.lookup(tunable.name()) else {
                return TestResult::Fail("a file is missing");
            };
            let saved = tunable.get();
            let shown = read(&file) == alloc::format!("{saved}\n");
            let set = write(&file, "0x7\n") == Some(Ok(4)) && tunable.get() == 7;
            let refused = write(&file, "-1") == Some(Err(FsError::InvalidData));
            tunable.set(saved);
            if !shown || !set || !refused {
                return TestResult::Fail("a value is not the scheduler's");
            }
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "filesystem/debugfs_sched",
        smoke_debugfs_sched_llc_balancing
    );
}
