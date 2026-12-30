// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! `dynamic_debug/control` in debugfs and procfs, after Linux 7.4-rc6
//! `lib/dynamic_debug.c` (`ddebug_proc_show`, `ddebug_proc_write`).

use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec;
use narf_lib::tcb_arena::TcbArc;

use narf_kernel_test::{kernel_test_in, TestResult};

use super::*;
use crate::debugfs::DebugFs;
use crate::procfs::{lookup_registry, ProcNodeSnapshot};
use crate::{FileOps, FsInstance};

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

/// The whole file, read in page-sized pieces.
fn read_all(file: &TcbArc<dyn FileOps>) -> Option<String> {
    let mut out = alloc::vec::Vec::new();
    let mut buf = vec![0u8; 4096];
    loop {
        match poll_once(file.read(out.len() as u64, &mut buf))? {
            Ok(0) => break,
            Ok(n) => out.extend_from_slice(&buf[..n]),
            Err(_) => return None,
        }
    }
    String::from_utf8(out).ok()
}

fn debugfs_control() -> Option<TcbArc<dyn FileOps>> {
    let lookup = || {
        DebugFs::new()
            .root()
            .lookup_dir("dynamic_debug")?
            .lookup("control")
    };
    lookup().or_else(|| {
        init_control();
        lookup()
    })
}

fn proc_control() -> Option<Arc<dyn ProcFile>> {
    let lookup = || match lookup_registry(&["dynamic_debug", "control"]) {
        Some(ProcNodeSnapshot::File(f)) => Some(f),
        _ => None,
    };
    lookup().or_else(|| {
        init_control();
        lookup()
    })
}

fn kt_fs_dyndbg_site() {
    narf_console::pr_debug!("kt fs dyndbg {}", 1);
}

fn site() -> Option<&'static dyndbg::Callsite> {
    kt_fs_dyndbg_site();
    dyndbg::callsites()
        .iter()
        .find(|s| s.format == "kt fs dyndbg {}\n")
}

/// Both control files exist (0644), read Linux's table, and a write to
/// either one changes a site's flags as the other then shows.
fn smoke_dyndbg_control_files() -> TestResult {
    let Some(debug) = debugfs_control() else {
        return TestResult::Fail("debugfs dynamic_debug/control missing");
    };
    let Some(proc) = proc_control() else {
        return TestResult::Fail("/proc/dynamic_debug/control missing");
    };
    if debug.stat().mode.perms != 0o644 || proc.perms() != 0o644 {
        return TestResult::Fail("control mode is not 0644");
    }
    let Some(site) = site() else {
        return TestResult::Fail("pr_debug! site not in narf.dyndbg");
    };
    let line = |flags: &str| {
        format!(
            "{}:{} [narf_filesystem]kt_fs_dyndbg_site ={flags} \"kt fs dyndbg {{}}\\n\"\n",
            site.file, site.line
        )
    };
    let Some(text) = read_all(&debug) else {
        return TestResult::Fail("debugfs control unreadable");
    };
    if !text.starts_with("# filename:lineno [module]function flags format\n")
        || !text.contains(&line("_"))
    {
        return TestResult::Fail("debugfs control text");
    }
    let query = b"module narf_filesystem func kt_fs_dyndbg_site +pmfl\n";
    if poll_once(debug.write(0, query)) != Some(Ok(query.len())) {
        return TestResult::Fail("debugfs control write");
    }
    let proc_text = String::from_utf8_lossy(&proc.read()).into_owned();
    if !proc_text.contains(&line("pmfl")) || !site.enabled() {
        return TestResult::Fail("proc control does not show the debugfs write");
    }
    kt_fs_dyndbg_site();
    let query = b"file dynamic_debug_tests.rs func kt_fs_dyndbg_site =_";
    if proc.write(query) != Ok(query.len()) || site.flags() != 0 {
        return TestResult::Fail("proc control write");
    }
    TestResult::Pass
}
kernel_test_in!("filesystem/dynamic_debug", smoke_dyndbg_control_files);

/// `ddebug_proc_write`'s errors: `EINVAL` for a bad query, `E2BIG` past
/// 4095 bytes; an empty write is 0.
fn smoke_dyndbg_control_write_errors() -> TestResult {
    let Some(site) = site() else {
        return TestResult::Fail("pr_debug! site not in narf.dyndbg");
    };
    if control_write(b"") != Ok(0) {
        return TestResult::Fail("empty write");
    }
    if control_write(b"func kt_fs_dyndbg_site +q") != Err(FsError::InvalidData)
        || control_write(b"func kt_fs_dyndbg_site") != Err(FsError::InvalidData)
        || site.enabled()
    {
        return TestResult::Fail("bad query accepted");
    }
    let long = vec![b' '; 4096];
    if control_write(&long) != Err(FsError::ArgumentListTooLong) {
        return TestResult::Fail("4096-byte write not E2BIG");
    }
    let mut max = vec![b' '; 4095];
    max[..2].copy_from_slice(b"+_");
    if control_write(&max) != Ok(4095) {
        return TestResult::Fail("4095-byte write refused");
    }
    // A query matching nothing still succeeds.
    if control_write(b"module no_such_module +p") != Ok(24) {
        return TestResult::Fail("unmatched query failed");
    }
    TestResult::Pass
}
kernel_test_in!(
    "filesystem/dynamic_debug",
    smoke_dyndbg_control_write_errors
);
