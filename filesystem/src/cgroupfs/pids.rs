// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! `pids` controller — limit the number of processes in a subtree.
//!
//! The simplest real v2 controller: a counter plus a limit. The core
//! charges every ancestor on attach/detach, so each level's `current`
//! is the number of processes in that cgroup's subtree, and `max`
//! caps it. A fork is counted before the child is made (`pids_can_fork`), so
//! forks at the same moment cannot take the count past the limit. Moving tasks
//! in, or a lower limit, can. A process that has exited is counted until it is reaped
//! (`pids_release`), since it has its pid until then.
//!
//! Linux ref: `kernel/cgroup/pids.c` (v7.4),
//! `Documentation/admin-guide/cgroup-v2.rst` §"PID".
//!
//! Interface files:
//!   * `pids.current` (ro) — processes currently in the subtree
//!   * `pids.peak`    (ro) — high-water mark of `pids.current`
//!   * `pids.max`     (rw) — limit; `"max"` for unlimited
//!   * `pids.events`  (ro) — `max <n>`: times a fork was refused by the limit
//!     here or at a level below
//!   * `pids.events.local` (ro) — by the limit here

use alloc::format;
use alloc::string::String;
use core::any::Any;
use core::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, Ordering};
use core::sync::atomic::{AtomicU64, Ordering};
use narf_lib::tcb_arena::TcbArc;

use narf_lib::sync::IrqSafeSpinLock;

use super::controller::{Controller, ControllerState, ForkCharge};
use super::CssRef;
use crate::FsError;

const FILES: &[&str] = &[
    "pids.current",
    "pids.peak",
    "pids.max",
    "pids.events",
    "pids.events.local",
];

/// `PIDS_MAX`, `PID_MAX_LIMIT + 1`: no limit is as high.
const PIDS_MAX: u64 = 4 * 1024 * 1024 + 1;

#[derive(Debug)]
pub struct PidsController;

impl Controller for PidsController {
    fn name(&self) -> &'static str {
        "pids"
    }

    fn new_state(
        &self,
        _parent: Option<TcbArc<dyn ControllerState>>,
    ) -> TcbArc<dyn ControllerState> {
        TcbArc::new(PidsState {
            css: CssRef::new(),
            current: AtomicI64::new(0),
            peak: AtomicU64::new(0),
            limit: IrqSafeSpinLock::new(None),
            events_max: AtomicU64::new(0),
            events_local_max: AtomicU64::new(0),
            has_failed: AtomicBool::new(false),
        })
    }
}

#[derive(Debug)]
pub struct PidsState {
    css: CssRef,
    /// Below zero for a moment when a move and an exit take the same task out, before
    /// the move finds that out.
    current: AtomicI64,
    peak: AtomicU64,
    /// `pids.max`; `None` = "max" (unlimited).
    limit: IrqSafeSpinLock<Option<u64>>,
    /// `pids.events` `max` counter.
    events_max: AtomicU64,
    /// `pids.events.local` `max` counter.
    events_local_max: AtomicU64,
    /// A fork from here has failed (`PIDCG_FORKFAIL` is not 0).
    has_failed: AtomicBool,
}

impl PidsState {
    /// `pids_charge`. Returns the new count.
    fn charge(&self) -> u64 {
        let now = self.current.fetch_add(1, Ordering::AcqRel) + 1;
        u64::try_from(now).unwrap_or(0)
    }

    /// `pids_uncharge`.
    fn uncharge(&self) {
        self.current.fetch_sub(1, Ordering::AcqRel);
    }
}

/// `pids_max_write`: `max` or a number up to the most pids that there can be.
fn parse_max(buf: &[u8]) -> Result<Option<u64>, FsError> {
    let text = core::str::from_utf8(buf)
        .map_err(|_| FsError::InvalidData)?
        .trim();
    if text == "max" {
        return Ok(None);
    }
    // `kstrtoll(buf, 0, &limit)`.
    let (negative, digits) = match text.strip_prefix('-') {
        Some(digits) => (true, digits),
        None => (false, text),
    };
    let is_decimal = !digits.is_empty() && digits.bytes().all(|digit| digit.is_ascii_digit());
    let number = match crate::fsopts::kstrtou64(digits, 0) {
        Some(number) if i64::try_from(number).is_ok() => number,
        None if !is_decimal => return Err(FsError::InvalidData),
        _ => return Err(FsError::OutOfRange),
    };
    if (negative && number != 0) || number >= PIDS_MAX {
        return Err(FsError::InvalidData);
    }
    Ok(Some(number))
}

impl ControllerState for PidsState {
    fn files(&self) -> &'static [&'static str] {
        FILES
    }

    fn read(&self, file: &str) -> String {
        match file {
            "pids.current" => format!("{}\n", self.current.load(Ordering::Acquire).max(0)),
            "pids.peak" => format!("{}\n", self.peak.load(Ordering::Acquire)),
            "pids.max" => {
                let limit = *self.limit.lock();
                match limit {
                    None => "max\n".into(),
                    Some(n) => format!("{n}\n"),
                }
            }
            "pids.events" => format!("max {}\n", self.events_max.load(Ordering::Acquire)),
            "pids.events.local" => {
                format!("max {}\n", self.events_local_max.load(Ordering::Acquire))
            }
            _ => String::new(),
        }
    }

    fn write(&self, file: &str, buf: &[u8]) -> Result<(), FsError> {
        match file {
            "pids.max" => {
                let limit = parse_max(buf)?;
                *self.limit.lock() = limit;
                Ok(())
            }
            _ => Err(FsError::ReadOnly),
        }
    }

    fn writable(&self, file: &str) -> bool {
        file == "pids.max"
    }

    /// `pids_can_fork` → `pids_try_charge`: count the task, unless that takes
    /// this level past `pids.max`.
    fn can_fork(&self) -> ForkCharge {
        let now = self.charge();
        let limit = *self.limit.lock();
        if limit.is_some_and(|max| now > max) {
            self.uncharge();
            return ForkCharge::Refused;
        }
        self.peak.fetch_max(now, Ordering::AcqRel);
        ForkCharge::Counted
    }

    fn cancel_fork(&self) {
        self.uncharge();
    }

    /// It is counted already.
    fn on_fork(&self, _pid: u64) {}

    /// `pids_event`.
    fn fork_refused(&self, here: bool) -> &'static [&'static str] {
        if here {
            self.events_local_max.fetch_add(1, Ordering::Relaxed);
        }
        self.events_max.fetch_add(1, Ordering::Relaxed);
        if here {
            &["pids.events.local", "pids.events"]
        } else {
            &["pids.events"]
        }
    }

    /// "Only log the first time limit is hit."
    fn fork_failed(&self) -> bool {
        !self.has_failed.swap(true, Ordering::Relaxed)
    }

    fn on_attach(&self, _pid: u64) {
        let now = self.charge();
        self.peak.fetch_max(now, Ordering::AcqRel);
    }

    fn counts_zombies(&self) -> bool {
        true
    }

    /// `pids_release`.
    fn on_release(&self, _pid: u64) {
        self.uncharge();
    }

    fn on_detach(&self, _pid: u64) {
        self.uncharge();
    }

    fn css(&self) -> Option<&CssRef> {
        Some(&self.css)
    }

    fn as_any(&self) -> &dyn Any {
        self
    }
}

/// cgroup-v2 `pids` controller admission (#4117; Linux
/// kernel/cgroup/pids.c `pids_chain_can_fork`): a fork/clone is charged to
/// every ancestor; the first ancestor at its `pids.max` refuses with
/// `-EAGAIN` and bumps its `pids.events` max counter. `pids.max` is
/// a count or `max`; the root cgroup's limit is not enforced against
/// kernel threads. This is the decision the fork path must consult.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PidsLevel {
    /// Current task count charged at this level.
    pub current: u64,
    /// `pids.max`; `None` is `max` (unlimited).
    pub max: Option<u64>,
    pub is_root: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PidsForkVerdict {
    Admit,
    /// Index (from leaf) of the ancestor that refused; its events
    /// counter increments.
    RefuseEagain {
        level: usize,
    },
}

pub fn pids_chain_can_fork(
    levels_leaf_to_root: &[PidsLevel],
    kernel_thread: bool,
) -> PidsForkVerdict {
    for (index, level) in levels_leaf_to_root.iter().enumerate() {
        if kernel_thread && level.is_root {
            continue;
        }
        if let Some(max) = level.max {
            if level.current >= max {
                return PidsForkVerdict::RefuseEagain { level: index };
            }
        }
    }
    PidsForkVerdict::Admit
}

/// Parse a `pids.max` write: a non-negative count or `max`.
/// Zero is legal in Linux (no new tasks may fork into the cgroup).
pub fn pids_parse_max(text: &str) -> Option<Option<u64>> {
    let text = text.trim();
    if text == "max" {
        return Some(None);
    }
    text.parse::<u64>().ok().map(Some)
}

/// `pids.peak` tracking: peak is the high-water mark of current,
/// reset only by writing to it (Linux 6.x); the planner keeps the
/// update rule in one place.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PidsPeak {
    pub current: u64,
    pub peak: u64,
}

impl PidsPeak {
    pub fn charge(&mut self) {
        self.current += 1;
        self.peak = self.peak.max(self.current);
    }

    pub fn uncharge(&mut self) {
        self.current = self.current.saturating_sub(1);
    }

    /// Writing any value to `pids.peak` resets it to current.
    pub fn reset(&mut self) {
        self.peak = self.current;
    }
}

/// Migration charge decision: moving a task between cgroups charges
/// the destination chain and uncharges the source; if the
/// destination chain is at a limit the migration is refused and the
/// task stays (Linux charges before moving, rolls back on failure).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PidsMigrateVerdict {
    Admit,
    RefuseDestinationFull { level: usize },
}

pub fn pids_can_migrate(destination_leaf_to_root: &[PidsLevel]) -> PidsMigrateVerdict {
    match pids_chain_can_fork(destination_leaf_to_root, false) {
        PidsForkVerdict::Admit => PidsMigrateVerdict::Admit,
        PidsForkVerdict::RefuseEagain { level } => {
            PidsMigrateVerdict::RefuseDestinationFull { level }
        }
    }
}

#[cfg(test)]
mod wave3_cgroup_pids_tests {
    use super::*;

    fn level(current: u64, max: Option<u64>) -> PidsLevel {
        PidsLevel {
            current,
            max,
            is_root: false,
        }
    }

    #[test]
    fn fork_admission_walks_ancestors() {
        let chain = [level(5, Some(10)), level(100, Some(100)), level(0, None)];
        assert_eq!(
            pids_chain_can_fork(&chain, false),
            PidsForkVerdict::RefuseEagain { level: 1 }
        );
        let chain = [level(5, Some(10)), level(99, Some(100))];
        assert_eq!(pids_chain_can_fork(&chain, false), PidsForkVerdict::Admit);
    }

    #[test]
    fn zero_max_blocks_and_root_kernel_thread_exempt() {
        assert_eq!(
            pids_chain_can_fork(&[level(0, Some(0))], false),
            PidsForkVerdict::RefuseEagain { level: 0 }
        );
        let root = PidsLevel {
            current: 10,
            max: Some(10),
            is_root: true,
        };
        assert_eq!(pids_chain_can_fork(&[root], true), PidsForkVerdict::Admit);
        assert_eq!(
            pids_chain_can_fork(&[root], false),
            PidsForkVerdict::RefuseEagain { level: 0 }
        );
    }

    #[test]
    fn parse_and_peak() {
        assert_eq!(pids_parse_max("max"), Some(None));
        assert_eq!(pids_parse_max("0"), Some(Some(0)));
        assert_eq!(pids_parse_max("42"), Some(Some(42)));
        assert_eq!(pids_parse_max("-1"), None);
        let mut peak = PidsPeak::default();
        peak.charge();
        peak.charge();
        peak.uncharge();
        assert_eq!((peak.current, peak.peak), (1, 2));
        peak.reset();
        assert_eq!(peak.peak, 1);
    }

    #[test]
    fn migrate_uses_destination_chain() {
        assert_eq!(
            pids_can_migrate(&[level(1, Some(1))]),
            PidsMigrateVerdict::RefuseDestinationFull { level: 0 }
        );
        assert_eq!(
            pids_can_migrate(&[level(0, Some(1))]),
            PidsMigrateVerdict::Admit
        );
    }
}
