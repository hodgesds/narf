// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! `sched/fair_server/` through the debugfs tree.

use alloc::string::String;
use alloc::vec;
use narf_lib::tcb_arena::TcbArc;

use narf_kernel_test::{kernel_test_in, TestResult};
use narf_scheduler::deadline::set_fair_server_params;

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

fn write(file: &TcbArc<dyn FileOps>, text: &str) -> Result<(), FsError> {
    match poll_once(file.write(0, text.as_bytes())) {
        Some(result) => result.map(|_| ()),
        None => Err(FsError::Unsupported),
    }
}

/// `sched_server_write_common` for CPU 0: both files show ns, and take what
/// Linux takes.
fn smoke_debugfs_sched_fair_server_files() -> TestResult {
    let root = DebugFs::new().root();
    let Some(dir) = root
        .lookup_dir("sched")
        .and_then(|sched| sched.lookup_dir("fair_server"))
    else {
        return TestResult::Fail("sched/fair_server/ missing");
    };
    let listed = dir
        .iter()
        .any(|entry| entry.name == "cpu0" && entry.file_type == FileType::Dir);
    if !listed || dir.lookup_dir("cpu00").is_some() || dir.lookup_dir("cpu99999").is_some() {
        return TestResult::Fail("sched/fair_server/ has the wrong directories");
    }
    let Some(cpu) = dir.lookup_dir("cpu0") else {
        return TestResult::Fail("sched/fair_server/cpu0/ missing");
    };
    let (Some(runtime), Some(period)) = (cpu.lookup("runtime"), cpu.lookup("period")) else {
        return TestResult::Fail("a file is missing in sched/fair_server/cpu0/");
    };
    let result = checks(&runtime, &period);
    let _ = set_fair_server_params(0, Some(50_000_000), Some(1_000_000_000));
    match result {
        Ok(()) => TestResult::Pass,
        Err(reason) => TestResult::Fail(reason),
    }
}
kernel_test_in!("filesystem/debugfs", smoke_debugfs_sched_fair_server_files);

fn checks(runtime: &TcbArc<dyn FileOps>, period: &TcbArc<dyn FileOps>) -> Result<(), &'static str> {
    if read(runtime) != "50000000\n" || read(period) != "1000000000\n" {
        return Err("a server has not 50 ms in 1000 ms");
    }
    let invalid = Err(FsError::InvalidData);
    if write(runtime, "1000000001") != invalid
        || write(runtime, "0x10") != invalid
        || write(period, "49999999") != invalid
        || write(period, "4194304001") != invalid
    {
        return Err("parameters that Linux refuses were taken");
    }
    if write(runtime, "20000000\n") != Ok(()) || write(period, "100000000") != Ok(()) {
        return Err("parameters that Linux takes were refused");
    }
    if read(runtime) != "20000000\n" || read(period) != "100000000\n" {
        return Err("the files do not show what was written");
    }
    if write(runtime, "0") != Ok(()) || read(runtime) != "0\n" {
        return Err("a server cannot be switched off");
    }
    if write(period, "99999") != invalid || write(period, "100000") != Ok(()) {
        return Err("the shortest period is not 100 us");
    }
    Ok(())
}
