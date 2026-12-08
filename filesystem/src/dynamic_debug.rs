// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The dynamic debug control files and boot parameters, after Linux
//! 7.4-rc6 `lib/dynamic_debug.c`: `dynamic_debug/control` (0644) in
//! debugfs and in procfs (`dynamic_debug_init_control`), and the
//! `dyndbg=` / `<module>.dyndbg=` command-line parameters
//! (`dynamic_debug_init`). The callsite table, the query language and the
//! macros are [`narf_console::dynamic_debug`]'s.

use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;

use narf_console::dynamic_debug as dyndbg;

use crate::debugfs::{DebugDir, DebugFile};
use crate::procfs::ProcFile;
use crate::FsError;

/// `USER_BUF_PAGE - 1`: the longest write `ddebug_proc_write` takes.
const MAX_WRITE: usize = 4096 - 1;

/// `ddebug_proc_write`: run the written queries. `E2BIG` past 4095 bytes,
/// `EINVAL` when a query fails (the others still apply).
pub fn control_write(buf: &[u8]) -> Result<usize, FsError> {
    if buf.is_empty() {
        return Ok(0);
    }
    if buf.len() > MAX_WRITE {
        return Err(FsError::ArgumentListTooLong);
    }
    let text = String::from_utf8_lossy(buf);
    dyndbg::exec_queries(&text, None)
        .map(|_| buf.len())
        .map_err(|_| FsError::InvalidData)
}

/// `/proc/dynamic_debug/control`.
#[derive(Debug)]
struct ProcControl;

impl ProcFile for ProcControl {
    fn read(&self) -> Vec<u8> {
        dyndbg::control_text().into_bytes()
    }
    fn writable(&self) -> bool {
        true
    }
    fn write(&self, buf: &[u8]) -> Result<usize, FsError> {
        control_write(buf)
    }
}

/// `dynamic_debug_init`: the `t` flag's thread id, then the command
/// line's `dyndbg` parameters.
fn init_boot_params() {
    dyndbg::set_tid_hook(crate::procfs::current_tid);
    dyndbg::apply_boot_params(narf_boot::cmdline());
}

/// `dynamic_debug_init_control`: the two control files.
fn init_control() {
    if let Ok(dir) = DebugDir::root().create_dir("dynamic_debug") {
        let _ = dir.create_file(
            "control",
            DebugFile::show(0o644, |out| {
                out.push_str(&dyndbg::control_text());
                Ok(())
            })
            .store(|buf| control_write(buf).map(|_| ())),
        );
    }
    crate::procfs::register_proc("dynamic_debug/control", Arc::new(ProcControl));
}

pub(crate) fn register_initcalls() {
    use narf_init::{InitResult, Stage};
    narf_init::register(Stage::Early, "dynamic-debug", || {
        init_boot_params();
        InitResult::Ok
    });
    narf_init::register(Stage::Fs, "dynamic-debug-control", || {
        init_control();
        InitResult::Ok
    });
}

#[path = "dynamic_debug_tests.rs"]
mod tests;
