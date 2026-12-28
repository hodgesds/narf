// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! `sched/boost/` through the debugfs tree.

use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec;
use narf_lib::tcb_arena::TcbArc;

use narf_kernel_test::{kernel_test_in, TestResult};
use narf_scheduler::{BoostTunable, BOOST_TUNABLES};

use crate::debugfs::sched_linux::tests::poll_once;
use crate::debugfs::DebugFs;
use crate::{FileOps, FileType, FsError, FsInstance};

fn read(file: &TcbArc<dyn FileOps>) -> String {
    let mut buf = vec![0u8; 32];
    match poll_once(file.read(0, &mut buf)) {
        Some(Ok(n)) => String::from_utf8_lossy(&buf[..n]).into_owned(),
        _ => String::new(),
    }
}

fn write(file: &TcbArc<dyn FileOps>, text: &str) -> Option<Result<usize, FsError>> {
    poll_once(file.write(0, text.as_bytes()))
}

/// The directory lists a file for each tunable. Each reads the value in effect,
/// takes both ends of its range, and refuses everything else without an effect.
fn smoke_debugfs_sched_boost_files() -> TestResult {
    let root = DebugFs::new().root();
    let Some(sched) = root.lookup_dir("sched") else {
        return TestResult::Fail("sched/ missing");
    };
    if !sched
        .iter()
        .any(|entry| entry.name == "boost" && entry.file_type == FileType::Dir)
    {
        return TestResult::Fail("sched/ does not list boost/");
    }
    let Some(dir) = sched.lookup_dir("boost") else {
        return TestResult::Fail("sched/boost/ missing");
    };
    if dir.iter().count() != BOOST_TUNABLES.len() || dir.lookup("policy").is_some() {
        return TestResult::Fail("sched/boost/ has the wrong entries");
    }
    for tunable in BOOST_TUNABLES {
        let Some(file) = dir.lookup(tunable.name()) else {
            return TestResult::Fail("a file is missing in sched/boost/");
        };
        let result = file_checks(tunable, &file);
        tunable.__reset();
        if let Err(reason) = result {
            return TestResult::Fail(reason);
        }
    }
    TestResult::Pass
}
kernel_test_in!("filesystem/debugfs_sched", smoke_debugfs_sched_boost_files);

fn file_checks(tunable: &BoostTunable, file: &TcbArc<dyn FileOps>) -> Result<(), &'static str> {
    if file.stat().mode.perms != 0o644 {
        return Err("a file of sched/boost/ is not 0644");
    }
    let before = alloc::format!("{}\n", tunable.get());
    if read(file) != before {
        return Err("a file of sched/boost/ does not read its value");
    }
    let (min, max) = tunable.range();
    let over = alloc::format!("{}\n", u64::from(max) + 1);
    // Fine in its low 32 bits, which is all that the u32 files look at.
    let wide = alloc::format!("{}\n", (1u64 << 32) + u64::from(min));
    for bad in [
        over.as_str(),
        wide.as_str(),
        "",
        "\n",
        "-1\n",
        "fast\n",
        "8 ms\n",
    ] {
        if write(file, bad) != Some(Err(FsError::InvalidData)) {
            return Err("a file of sched/boost/ took a bad value");
        }
    }
    if write(file, "99999999999999999999\n") != Some(Err(FsError::OutOfRange)) {
        return Err("an overflow is not ERANGE");
    }
    if read(file) != before {
        return Err("a refused write had an effect");
    }
    for good in [min, max] {
        let text = alloc::format!("{good}\n");
        if write(file, &text) != Some(Ok(text.len())) || read(file) != text {
            return Err("a file of sched/boost/ refused an end of its range");
        }
    }
    Ok(())
}
