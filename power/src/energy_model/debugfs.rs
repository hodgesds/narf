// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: NARF contributors
// Linux sources for portions of this file:
// - kernel/power/energy_model.c (GPL-2.0)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.0/kernel/power/energy_model.c
//   Original authors: Quentin Perret, Lukasz Luba
// Linux kernel credits: see LICENSES.md.
// Modified for NARF, 2026-12-28.

//! `/sys/kernel/debug/energy_model`: a directory for each performance domain,
//! named after the CPU that it was registered for, with `cpus`, `flags`, `id`
//! and a directory `ps:<kHz>` for each state.

use alloc::format;
use alloc::string::String;
use core::fmt::Write as _;

use narf_filesystem::debugfs::{DebugDir, DebugFile};
use narf_filesystem::FsError;

use super::{position, Domain, PerfState, DOMAINS};

/// `em_debug_init`.
pub(super) fn init() -> Option<DebugDir> {
    DebugDir::root().dir("energy_model")
}

/// A file that shows something of the domain of `cpu`.
fn file(cpu: u32, show: fn(&Domain, &mut String) -> core::fmt::Result) -> DebugFile {
    DebugFile::show(0o444, move |out| {
        let domains = DOMAINS.lock();
        let at = position(&domains, cpu).ok_or(FsError::NoDevice)?;
        show(&domains[at], out).map_err(|_| FsError::NoDevice)
    })
}

/// A file that shows a number of state `state` of the domain of `cpu`, as it is
/// now (`DEFINE_EM_DBG_SHOW`).
fn state_file(cpu: u32, state: usize, value: fn(&PerfState) -> u64) -> DebugFile {
    DebugFile::show(0o444, move |out| {
        let domains = DOMAINS.lock();
        let at = position(&domains, cpu).ok_or(FsError::NoDevice)?;
        let state = domains[at].model.states.get(state);
        let value = value(state.ok_or(FsError::NoDevice)?);
        writeln!(out, "{value}").map_err(|_| FsError::NoDevice)
    })
}

/// What a file shows of a performance state.
type StateValue = fn(&PerfState) -> u64;

/// The files of a performance state, in the order of `em_debug_create_ps`.
const STATE_FILES: [(&str, StateValue); 5] = [
    ("frequency", |state| state.frequency),
    ("power", |state| state.power),
    ("cost", |state| state.cost),
    ("performance", |state| state.performance),
    ("inefficient", |state| u64::from(state.inefficient)),
];

/// `em_debug_create_pd`. As in Linux, a file that cannot be made is not there,
/// and nothing else comes of it.
pub(super) fn create_domain(domain: &Domain) {
    let cpu = domain.cpu;
    let name = format!("cpu{cpu}");
    let Some(dir) = init().and_then(|root| root.create_dir(&name).ok()) else {
        return;
    };
    let _ = dir.create_file(
        "cpus",
        file(cpu, |domain, out| {
            writeln!(out, "{}", domain.model.cpus.list())
        }),
    );
    let _ = dir.create_file(
        "flags",
        file(cpu, |domain, out| writeln!(out, "{:#x}", domain.flags)),
    );
    let _ = dir.create_file(
        "id",
        file(cpu, |domain, out| writeln!(out, "{}", domain.id)),
    );
    for (at, state) in domain.model.states.iter().enumerate() {
        let Ok(dir) = dir.create_dir(&format!("ps:{}", state.frequency)) else {
            continue;
        };
        for (name, value) in STATE_FILES {
            let _ = dir.create_file(name, state_file(cpu, at, value));
        }
    }
}

/// The directory of the domain that was registered for `cpu` goes, after a test.
#[cfg(feature = "wake-test")]
pub(super) fn remove_domain(cpu: u32) {
    if let Some(root) = DebugDir::root().child("energy_model") {
        root.remove(&format!("cpu{cpu}"));
    }
}
