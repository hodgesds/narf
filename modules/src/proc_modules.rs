// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! /proc/modules adapter.
//!
//! Linux ref: `linux/kernel/module/procfs.c::m_show` (`procfs.c:74`)
//! and the format documented at `procfs.c:106`:
//!
//! ```text
//! <name> <size> <refcount> <holder1,holder2,> <state> 0x<addr> [(<taint>)]
//! ```
//!
//! The address column follows `/proc/kallsyms`' rule, as Linux's
//! `modules_open` does ("We use the same logic as for /proc/kallsyms"):
//! `kallsyms_show_value(file->f_cred)` is decided once, at open, against
//! the opener's credentials, and a reader it refuses sees
//! `0x0000000000000000` for every module. Printing the real base
//! unconditionally — the previous behaviour — handed every unprivileged
//! reader a kernel address the kallsyms policy was hiding.

extern crate alloc;

use alloc::boxed::Box;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use narf_lib::tcb_arena::TcbArc;

use narf_filesystem::procfs::kallsyms::{kallsyms_show_value, CAP_SYSLOG};
use narf_filesystem::{FileOps, FileType, FsError, FsFuture, Mode, Stat};
use narf_lib::tcb_arena::TcbArc;

use crate::loader::Module;

/// Render one module's `/proc/modules` line. No trailing newline.
/// `show_value` is the opener's `kallsyms_show_value` answer: when it is
/// false the address column is zero, exactly as `m_show` prints
/// `m->private ? NULL : mod->mem[MOD_TEXT].base`.
pub fn render_one(module: &Module, show_value: bool) -> String {
    let state_str = module.state.lock().as_str();
    let state_label = match state_str {
        "Live" => "Live",
        "Loading" => "Loading",
        "Going" => "Unloading",
        "Dead" => "Unloading",
        other => other,
    };
    // Linux prints a comma-terminated list of the modules holding this one,
    // or "-" when there are none (`kernel/module/procfs.c::m_show`). Now that
    // the loader records dependency edges these are real rather than a
    // placeholder dash.
    let names = crate::registry::holders_of(module.id);
    let holders = if names.is_empty() {
        String::from("-")
    } else {
        let mut s = String::new();
        for n in &names {
            s.push_str(n);
            s.push(',');
        }
        s
    };
    format!(
        "{} {} {} {} {} 0x{:016x}",
        module.name(),
        module.total_size(),
        module.refcount.snapshot(),
        holders,
        state_label,
        if show_value { module.base_addr() } else { 0 },
    )
}

/// Render every loaded module in the supplied list (the caller
/// snapshots the registry first). One module per line, no trailing
/// blank line. `show_value` is the opener's `kallsyms_show_value`
/// answer, as in [`render_one`].
pub fn render_all(mods: &[narf_lib::tcb_arena::TcbArc<Module>], show_value: bool) -> String {
    let mut out = String::new();
    for m in mods {
        out.push_str(&render_one(m, show_value));
        out.push('\n');
    }
    out
}

/// `ProcFile` adapter for `/proc/modules`. Pulls the registry
/// snapshot on every read.
#[derive(Debug)]
pub struct ProcModulesFile {
    snapshot: fn() -> Vec<narf_lib::tcb_arena::TcbArc<Module>>,
}

impl ProcModulesFile {
    pub const fn new(snapshot: fn() -> Vec<narf_lib::tcb_arena::TcbArc<Module>>) -> Self {
        Self { snapshot }
    }
}

impl narf_filesystem::procfs::ProcFile for ProcModulesFile {
    fn read(&self) -> Vec<u8> {
        // Only reachable by an in-kernel caller reading the registry
        // entry without opening it; open(2) always goes through `open`
        // below. Such a caller has no opener whose credentials could be
        // asked, so it gets the refused reader's view: zeroed addresses.
        render_all(&(self.snapshot)(), false).into_bytes()
    }

    fn open(&self, ino: u64, _write: bool) -> Result<Option<TcbArc<dyn FileOps>>, FsError> {
        // `modules_open`: `m->private = kallsyms_show_value(file->f_cred)
        // ? NULL : (void *)8ul`. This runs in the opener's context, so
        // `caller_capable` is the opener's credential.
        let show_value = kallsyms_show_value(|| narf_filesystem::caller_capable(CAP_SYSLOG));
        Ok(Some(TcbArc::new(ProcModulesOpenFile {
            ino,
            snapshot: self.snapshot,
            show_value,
        })))
    }
}

/// One open `/proc/modules`: the opener's `kallsyms_show_value` answer,
/// fixed at open as Linux fixes `m->private` in `modules_open`.
struct ProcModulesOpenFile {
    ino: u64,
    snapshot: fn() -> Vec<narf_lib::tcb_arena::TcbArc<Module>>,
    show_value: bool,
}

impl core::fmt::Debug for ProcModulesOpenFile {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ProcModulesOpenFile")
            .field("show_value", &self.show_value)
            .finish_non_exhaustive()
    }
}

impl FileOps for ProcModulesOpenFile {
    fn ino(&self) -> u64 {
        self.ino
    }
    fn read<'a>(&'a self, offset: u64, buf: &'a mut [u8]) -> FsFuture<'a, usize> {
        // Regenerated per read, as the shared adapter did: the module
        // list is short, and a module loaded between reads appearing in
        // a later read is seq_file's behaviour on a live list too.
        let body = render_all(&(self.snapshot)(), self.show_value).into_bytes();
        Box::pin(async move {
            let start = usize::try_from(offset).unwrap_or(usize::MAX);
            if start >= body.len() {
                return Ok(0);
            }
            let n = (body.len() - start).min(buf.len());
            buf[..n].copy_from_slice(&body[start..start + n]);
            Ok(n)
        })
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
}

/// Install `/proc/modules` against `narf-filesystem`'s procfs
/// registry. Called once at boot once the kernel is ready to surface
/// the file.
pub fn install_proc_modules() {
    use crate::registry;
    let f = alloc::sync::Arc::new(ProcModulesFile::new(registry::snapshot));
    narf_filesystem::procfs::register_proc("modules", f);
    // /proc/kallsyms module phase (#4161): the loader retained
    // each module's defined symtab; publish it under the same
    // show_value policy the kallsyms file applies.
    narf_filesystem::procfs::kallsyms::register_module_kallsym_provider(Some(module_kallsyms));
}

/// Every loaded module's retained symbols, for `/proc/kallsyms`.
pub fn module_kallsyms() -> Vec<narf_filesystem::procfs::kallsyms::ModuleKallsym> {
    let mut out = Vec::new();
    for module in crate::registry::snapshot() {
        for sym in &module.kallsyms {
            out.push(narf_filesystem::procfs::kallsyms::ModuleKallsym {
                addr: sym.addr,
                kind: sym.kind,
                name: String::from(sym.name.as_str()),
                module: String::from(module.name()),
            });
        }
    }
    out
}

/// Utility: surface a tainted-flag string (placeholder — NARF
/// doesn't taint today). Mirrors Linux's `module_flags` (`main.c:3892`).
pub fn taint_string(_module: &Module) -> String {
    String::new().to_string()
}
