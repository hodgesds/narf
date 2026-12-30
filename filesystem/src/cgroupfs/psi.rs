// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Pressure Stall Information (PSI).
//!
//! Unlike the resource controllers, the `*.pressure` files are core v2
//! files present in every non-root cgroup (and `/proc/pressure/*`
//! system-wide) when PSI is enabled — they are not gated behind
//! `cgroup.subtree_control`. This module renders them; the core wires
//! the per-cgroup files (see `core_files_for` in `mod.rs`).
//!
//! The figures are the cgroup's pressure group in the scheduler
//! ([`narf_scheduler::psi`]): the root cgroup's is the system group, every
//! other cgroup's counts the tasks of its subtree. Membership changes reach
//! the scheduler through [`publish`].
//!
//! Linux ref: `kernel/sched/psi.c`,
//! `Documentation/accounting/psi.rst`.

use alloc::boxed::Box;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::Ordering;
use narf_lib::tcb_arena::TcbArc;

use narf_scheduler::psi::PsiGroup;
pub use narf_scheduler::psi::Resource;

use crate::{FileOps, FileType, FsError, FsFuture, Mode, Stat};

/// The cgroup interface filename for `resource`.
pub fn file_name(resource: Resource) -> &'static str {
    match resource {
        Resource::Cpu => "cpu.pressure",
        Resource::Memory => "memory.pressure",
        Resource::Io => "io.pressure",
    }
}

/// A new cgroup's pressure group: the system's for the root.
pub(super) fn new_group(root: bool) -> narf_lib::tcb_arena::TcbArc<PsiGroup> {
    if root {
        narf_scheduler::psi::system_group().clone()
    } else {
        PsiGroup::new()
    }
}

/// Tell the scheduler which groups process `pid`'s tasks count in: those of
/// `cg` and its ancestors below the root (`None`: the process is gone).
pub(super) fn publish(pid: u64, cg: Option<&Arc<super::Cgroup>>) {
    let groups = cg.map(|cg| {
        let mut groups = Vec::new();
        let mut cur = Some(cg);
        while let Some(c) = cur {
            if c.is_root() {
                break;
            }
            // `cgroup.pressure` 0: this level is not accounted, though
            // the levels around it still are (not hierarchical in Linux).
            if c.psi_enabled.load(Ordering::Acquire) {
                groups.push(c.psi.clone());
            }
            cur = c.parent.as_ref();
        }
        groups
    });
    narf_scheduler::psi::set_process_groups(pid, groups);
}

/// Re-publish every process in `cg`'s subtree after its `cgroup.pressure`
/// changed, so their stalls stop (or start) counting there
/// (`psi_cgroup_restart`).
pub(super) fn republish_subtree(cg: &Arc<super::Cgroup>) {
    let members: Vec<(u64, Arc<super::Cgroup>)> = narf_lib::sync::snapshot_pre_reserved(
        || super::TASK_CGROUP.lock(),
        |tasks| tasks.len(),
        |tasks, members| members.extend(tasks.iter().map(|(pid, c)| (*pid, Arc::clone(c)))),
    );
    for (pid, member) in members {
        let mut cur = Some(&member);
        while let Some(c) = cur {
            if Arc::ptr_eq(c, cg) {
                publish(pid, Some(&member));
                break;
            }
            cur = c.parent.as_ref();
        }
    }
}

/// Whether `cg`'s pressure files show: accounting is on, and this cgroup's
/// `cgroup.pressure` is 1. Linux hides them otherwise.
pub(super) fn files_visible(cg: &super::Cgroup) -> bool {
    narf_scheduler::psi::enabled() && cg.psi_enabled.load(Ordering::Acquire)
}

/// Render a pressure file's content for a cgroup.
pub fn render(cg: &super::Cgroup, resource: Resource) -> String {
    cg.psi.render(resource)
}

/// `/proc/pressure/<cpu|memory|io>` system-wide content.
pub fn proc_pressure(resource: Resource) -> alloc::vec::Vec<u8> {
    narf_scheduler::psi::system_group()
        .render(resource)
        .into_bytes()
}

/// The per-cgroup pressure interface filenames (present in every
/// non-root cgroup when PSI is enabled).
pub fn file_names() -> &'static [&'static str] {
    &["cpu.pressure", "memory.pressure", "io.pressure"]
}

/// Resolve a pressure filename to a `FileOps`, if it is one.
///
/// Takes the owning `Cgroup`, not just its inode: a `*.pressure` file is
/// chownable like any other cgroup attribute file, and its owner has to
/// live somewhere that outlives this handle. It shares the cgroup's
/// `file_owners` map, keyed by this file's own inode.
pub fn pressure_file(name: &str, cg: &Arc<super::Cgroup>) -> Option<TcbArc<dyn FileOps>> {
    if !files_visible(cg) {
        return None;
    }
    let (resource, stable_name) = match name {
        "cpu.pressure" => (Resource::Cpu, "cpu.pressure"),
        "memory.pressure" => (Resource::Memory, "memory.pressure"),
        "io.pressure" => (Resource::Io, "io.pressure"),
        _ => return None,
    };
    Some(TcbArc::new(PsiFile {
        resource,
        ino: cg.attr_ino(stable_name),
        cg: Arc::clone(cg),
    }))
}

/// A `*.pressure` interface file. Writable in Linux (poll triggers);
/// here read-only until trigger support lands.
#[derive(Debug)]
struct PsiFile {
    resource: Resource,
    ino: u64,
    /// Owning cgroup, for the shared `file_owners` map.
    cg: Arc<super::Cgroup>,
}

impl FileOps for PsiFile {
    // A `*.pressure` file must accept a chown like any other cgroup
    // attribute file. Inheriting the `Unsupported` FileOps default is what
    // left "Failed to adjust ownership of '.../memory.pressure', ignoring:
    // Operation not supported" in every boot — harmless where systemd says
    // "ignoring", fatal where it does not: `cg_set_access()` walks a
    // delegated subtree, so one rejecting file aborts delegation and
    // `systemd --user` exits 219/EXIT_CGROUP.
    fn owners(&self) -> (u32, u32) {
        self.cg.attr_owners(self.ino)
    }

    fn set_owners<'a>(&'a self, uid: u32, gid: u32) -> FsFuture<'a, ()> {
        self.cg.file_owners.lock().insert(self.ino, (uid, gid));
        Box::pin(async { Ok(()) })
    }

    fn ino(&self) -> u64 {
        self.ino
    }

    fn inode_attrs(&self) -> crate::InodeAttrs {
        crate::InodeAttrs {
            dev: super::cgroup_dev(),
            ..Default::default()
        }
    }

    fn read<'a>(&'a self, offset: u64, buf: &'a mut [u8]) -> FsFuture<'a, usize> {
        let content = render(&self.cg, self.resource);
        Box::pin(async move {
            let bytes = content.as_bytes();
            let start = offset as usize;
            if start >= bytes.len() {
                return Ok(0);
            }
            let slice = &bytes[start..];
            let n = slice.len().min(buf.len());
            buf[..n].copy_from_slice(&slice[..n]);
            Ok(n)
        })
    }

    fn write<'a>(&'a self, _offset: u64, _buf: &'a [u8]) -> FsFuture<'a, usize> {
        // PSI pressure-trigger writes (poll) are not yet supported.
        Box::pin(async move { Err(FsError::ReadOnly) })
    }

    // chmod, for the same reason as `set_owners` above: systemd adjusts a
    // delegated subtree with `fchmod_and_chown()`, which chmods FIRST and
    // reports the failure as "Failed to adjust ownership of
    // '.../memory.pressure': Operation not supported". Leaving `set_perms`
    // at its `Unsupported` default is what kept that message in every boot
    // even after the ownership fix — the chown was never reached.
    fn set_perms<'a>(&'a self, perms: u16) -> FsFuture<'a, ()> {
        self.cg.file_modes.lock().insert(self.ino, perms & 0o7777);
        Box::pin(async { Ok(()) })
    }

    fn set_xattr<'a>(&'a self, name: &'a str, value: &'a [u8], flags: u32) -> FsFuture<'a, ()> {
        let set = self.cg.set_xattr(self.ino, name, value, flags);
        Box::pin(async move { set })
    }

    fn get_xattr<'a>(&'a self, name: &'a str) -> FsFuture<'a, Vec<u8>> {
        let value = self.cg.xattr(self.ino, name);
        Box::pin(async move { value })
    }

    fn list_xattr<'a>(&'a self) -> FsFuture<'a, Vec<u8>> {
        let names = self.cg.xattr_names(self.ino);
        Box::pin(async move { Ok(names) })
    }

    fn remove_xattr<'a>(&'a self, name: &'a str) -> FsFuture<'a, ()> {
        let removed = self.cg.remove_xattr(self.ino, name);
        Box::pin(async move { removed })
    }

    fn stat(&self) -> Stat {
        let perms = self.cg.file_modes.lock().get(&self.ino).copied();
        match perms {
            Some(perms) => Stat {
                size: 0,
                blocks: 0,
                mode: Mode {
                    file_type: FileType::File,
                    perms,
                },
                mtime_cycles: 0,
            },
            None => Stat {
                size: 0,
                blocks: 0,
                mode: Mode::FILE_RO,
                mtime_cycles: 0,
            },
        }
    }
}

/// cgroup-v2 PSI pressure-trigger decision (#4117; Linux
/// kernel/sched/psi.c + Documentation/accounting/psi.rst): writing
/// `some 150000 1000000` to `memory.pressure` registers a trigger
/// that poll()s readable when stall time in the window exceeds the
/// threshold. Threshold/window domains and the trigger-fire rule
/// are decided here; the poll plumbing consumes them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PsiKind {
    Some,
    Full,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PsiTrigger {
    pub kind: PsiKind,
    /// Stall threshold in microseconds within the window.
    pub threshold_us: u64,
    /// Window in microseconds (Linux: 500ms..=10s).
    pub window_us: u64,
}

pub const PSI_WINDOW_MIN_US: u64 = 500_000;
pub const PSI_WINDOW_MAX_US: u64 = 10_000_000;

/// Parse a pressure-trigger write: `<some|full> <threshold_us>
/// <window_us>`. Linux refuses threshold >= window and windows
/// outside 0.5s..=10s.
pub fn psi_parse_trigger(text: &str) -> Option<PsiTrigger> {
    let mut fields = text.split_whitespace();
    let kind = match fields.next()? {
        "some" => PsiKind::Some,
        "full" => PsiKind::Full,
        _ => return None,
    };
    let threshold_us: u64 = fields.next()?.parse().ok()?;
    let window_us: u64 = fields.next()?.parse().ok()?;
    if fields.next().is_some() {
        return None;
    }
    if !(PSI_WINDOW_MIN_US..=PSI_WINDOW_MAX_US).contains(&window_us) {
        return None;
    }
    if threshold_us == 0 || threshold_us >= window_us {
        return None;
    }
    Some(PsiTrigger {
        kind,
        threshold_us,
        window_us,
    })
}

/// Trigger-fire rule: accumulated stall in the current window at or
/// past the threshold fires once, then re-arms for the next window
/// (Linux rate-limits to one notification per window).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PsiTriggerState {
    pub stall_in_window_us: u64,
    pub fired_this_window: bool,
    pub total_fires: u64,
}

impl PsiTriggerState {
    pub fn add_stall(&mut self, trigger: PsiTrigger, stall_us: u64) -> bool {
        self.stall_in_window_us = self.stall_in_window_us.saturating_add(stall_us);
        if !self.fired_this_window && self.stall_in_window_us >= trigger.threshold_us {
            self.fired_this_window = true;
            self.total_fires += 1;
            true
        } else {
            false
        }
    }

    pub fn roll_window(&mut self) {
        self.stall_in_window_us = 0;
        self.fired_this_window = false;
    }
}

/// PSI average computation shape: avg10/60/300 are exponential
/// averages of stall percentage; the fixed-point update Linux uses
/// (exp_10s etc.) is approximated here as a rational decay so the
/// reported value is monotonic in stall and bounded by 100.00.
pub fn psi_avg_update(
    current_centipercent: u64,
    stall_centipercent: u64,
    decay_num: u64,
    decay_den: u64,
) -> u64 {
    let kept = current_centipercent.saturating_mul(decay_num) / decay_den.max(1);
    let added =
        stall_centipercent.saturating_mul(decay_den - decay_num.min(decay_den)) / decay_den.max(1);
    (kept + added).min(10_000)
}

/// `cpu.pressure` has no `full` line on UP / non-SMP accounting in
/// older kernels; modern Linux reports full for cpu too. The
/// decision: full is reportable for memory/io always, cpu when
/// full accounting is enabled.
pub const fn psi_full_reportable(resource_is_cpu: bool, cpu_full_enabled: bool) -> bool {
    !resource_is_cpu || cpu_full_enabled
}

#[cfg(test)]
mod wave3_cgroup_psi_trigger_tests {
    use super::*;

    #[test]
    fn trigger_parse_domain() {
        let trigger = psi_parse_trigger("some 150000 1000000").unwrap();
        assert_eq!(trigger.kind, PsiKind::Some);
        assert_eq!(trigger.threshold_us, 150_000);
        assert!(psi_parse_trigger("full 100000 500000").is_some());
        assert_eq!(psi_parse_trigger("some 1000000 1000000"), None);
        assert_eq!(psi_parse_trigger("some 100 1000"), None);
        assert_eq!(psi_parse_trigger("bogus 100000 1000000"), None);
        assert_eq!(psi_parse_trigger("some 0 1000000"), None);
    }

    #[test]
    fn trigger_fires_once_per_window() {
        let trigger = psi_parse_trigger("some 150000 1000000").unwrap();
        let mut state = PsiTriggerState::default();
        assert!(!state.add_stall(trigger, 100_000));
        assert!(state.add_stall(trigger, 60_000));
        assert!(!state.add_stall(trigger, 500_000));
        state.roll_window();
        assert!(state.add_stall(trigger, 200_000));
        assert_eq!(state.total_fires, 2);
    }

    #[test]
    fn avg_bounded_and_full_rule() {
        assert!(psi_avg_update(0, 10_000, 9, 10) <= 10_000);
        assert_eq!(psi_avg_update(10_000, 10_000, 9, 10), 10_000);
        assert!(psi_full_reportable(false, false));
        assert!(!psi_full_reportable(true, false));
        assert!(psi_full_reportable(true, true));
    }
}
