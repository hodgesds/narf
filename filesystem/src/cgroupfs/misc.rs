// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! `misc` controller — scalar resources keyed by name.
//!
//! A generic controller for resources that are neither memory-like nor
//! cpu-like (e.g. AMD SEV ASIDs, SGX EPC). Each resource is a named
//! scalar with a global `capacity`; cgroups set a per-key `max` and
//! account `current`. With no resources registered every file is empty
//! — the faithful v2 behaviour when the kernel exposes no misc keys.
//!
//! Linux ref: `kernel/cgroup/misc.c`,
//! `Documentation/admin-guide/cgroup-v2.rst` §"Misc".
//!
//! Interface files:
//!   * `misc.current` (ro) — `<key> <usage>` lines
//!   * `misc.peak`    (ro) — `<key> <high-water>` lines
//!   * `misc.max`     (rw) — `<key> <max>` lines; write `"key max"` to unset
//!   * `misc.capacity` (root, ro) — host capacity by key
//!   * `misc.events[.local]` (ro) — `<key>.max <n>` lines

use crate::tcb_map::TcbMap;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::any::Any;
use narf_lib::tcb_arena::TcbArc;

use narf_lib::sync::IrqSafeSpinLock;

use super::controller::{Controller, ControllerState};
use super::CssRef;
use crate::FsError;

const FILES: &[&str] = &[
    "misc.current",
    "misc.peak",
    "misc.max",
    "misc.capacity",
    "misc.events",
    "misc.events.local",
];

/// Global registry of misc resource keys → capacity. Populated by the
/// platform when it exposes a misc resource; empty otherwise.
static CAPACITY: IrqSafeSpinLock<TcbMap<&'static str, u64>> = IrqSafeSpinLock::new(TcbMap::new());

/// Register a misc resource and its total capacity (e.g.
/// `register_misc_resource("sev", 509)`). Call at boot.
pub fn register_misc_resource(key: &'static str, capacity: u64) {
    CAPACITY.lock().insert(key, capacity);
}

#[derive(Debug)]
pub struct MiscController;

impl Controller for MiscController {
    fn name(&self) -> &'static str {
        "misc"
    }

    fn new_state(
        &self,
        _parent: Option<TcbArc<dyn ControllerState>>,
    ) -> TcbArc<dyn ControllerState> {
        TcbArc::new(MiscState {
            css: CssRef::new(),
            max: IrqSafeSpinLock::new(crate::tcb_map::TcbMap::new()),
            current: IrqSafeSpinLock::new(crate::tcb_map::TcbMap::new()),
            peak: IrqSafeSpinLock::new(crate::tcb_map::TcbMap::new()),
        })
    }
}

#[derive(Debug)]
pub struct MiscState {
    css: CssRef,
    /// Per-key `max`. Absent key ⇒ "max" (capacity).
    max: IrqSafeSpinLock<crate::tcb_map::TcbMap<&'static str, u64>>,
    /// Per-key current usage.
    current: IrqSafeSpinLock<crate::tcb_map::TcbMap<&'static str, u64>>,
    /// Per-key high-water mark. NARF has no misc-resource charging seam yet,
    /// so registered resources truthfully remain at zero.
    peak: IrqSafeSpinLock<crate::tcb_map::TcbMap<&'static str, u64>>,
}

impl ControllerState for MiscState {
    fn files(&self) -> &'static [&'static str] {
        FILES
    }

    fn read(&self, file: &str) -> String {
        match file {
            "misc.current" => {
                let cur = self.current.lock();
                let mut s = String::new();
                for &key in CAPACITY.lock().keys() {
                    s.push_str(&format_line(key, cur.get(key).copied().unwrap_or(0)));
                }
                s
            }
            "misc.peak" => {
                let peak = self.peak.lock();
                let mut s = String::new();
                for &key in CAPACITY.lock().keys() {
                    s.push_str(&format_line(key, peak.get(key).copied().unwrap_or(0)));
                }
                s
            }
            "misc.max" => {
                let max = self.max.lock();
                let mut s = String::new();
                for &key in CAPACITY.lock().keys() {
                    match max.get(key) {
                        Some(value) => s.push_str(&format_line(key, *value)),
                        None => {
                            s.push_str(key);
                            s.push_str(" max\n");
                        }
                    }
                }
                s
            }
            "misc.capacity" => {
                let mut s = String::new();
                for (&key, &capacity) in CAPACITY.lock().iter() {
                    s.push_str(&format_line(key, capacity));
                }
                s
            }
            "misc.events" | "misc.events.local" => {
                let mut s = String::new();
                for &key in CAPACITY.lock().keys() {
                    s.push_str(key);
                    s.push_str(".max 0\n");
                }
                s
            }
            _ => String::new(),
        }
    }

    fn write(&self, file: &str, buf: &[u8]) -> Result<(), FsError> {
        if file != "misc.max" {
            return Err(FsError::ReadOnly);
        }
        let text = core::str::from_utf8(buf).map_err(|_| FsError::InvalidData)?;
        // "<key> <max>" — one resource per write line.
        let mut parts = text.split_whitespace();
        let key = parts.next().ok_or(FsError::InvalidData)?;
        let val = parts.next().ok_or(FsError::InvalidData)?;
        if parts.next().is_some() {
            return Err(FsError::InvalidData);
        }
        // Resolve to a registered &'static key.
        let canon = {
            let cap = CAPACITY.lock();
            cap.keys()
                .find(|k| **k == key)
                .copied()
                .ok_or(FsError::InvalidData)?
        };
        if val == "max" {
            self.max.lock().remove(canon);
        } else {
            let n = val.parse::<u64>().map_err(|_| FsError::InvalidData)?;
            self.max.lock().insert(canon, n);
        }
        Ok(())
    }

    fn writable(&self, file: &str) -> bool {
        file == "misc.max"
    }

    fn css(&self) -> Option<&CssRef> {
        Some(&self.css)
    }

    fn as_any(&self) -> &dyn Any {
        self
    }
}

fn format_line(key: &str, val: u64) -> String {
    let mut s = String::new();
    s.push_str(key);
    s.push(' ');
    s.push_str(&val.to_string());
    s.push('\n');
    s
}

/// Snapshot of registered misc resource keys (for diagnostics/tests).
#[doc(hidden)]
pub fn registered_keys() -> Vec<&'static str> {
    CAPACITY.lock().keys().copied().collect()
}

/// cgroup-v2 `misc` controller capacity accounting (#4117; Linux
/// kernel/cgroup/misc.c): scalar resources (e.g. `resctrl`-style
/// counts) with per-resource capacity at the root, `misc.max` per
/// cgroup, `misc.current`, `misc.events`. A charge is admitted only
/// if every ancestor has room; the root capacity is the hard ceiling
/// no child limit can raise.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MiscResourceAccount {
    pub current: u64,
    /// `misc.max` for this resource; `None` is `max`.
    pub max: Option<u64>,
    pub max_events: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MiscChargeVerdict {
    Admit,
    RefuseOverMax { level: usize },
    RefuseOverCapacity,
    RefuseUnknownResource,
}

pub fn misc_charge_verdict(
    levels_leaf_to_root: &[MiscResourceAccount],
    amount: u64,
    root_capacity: Option<u64>,
    resource_known: bool,
) -> MiscChargeVerdict {
    if !resource_known {
        return MiscChargeVerdict::RefuseUnknownResource;
    }
    if let Some(capacity) = root_capacity {
        let root_current = levels_leaf_to_root.last().map_or(0, |l| l.current);
        if root_current.saturating_add(amount) > capacity {
            return MiscChargeVerdict::RefuseOverCapacity;
        }
    }
    for (index, level) in levels_leaf_to_root.iter().enumerate() {
        if let Some(max) = level.max {
            if level.current.saturating_add(amount) > max {
                return MiscChargeVerdict::RefuseOverMax { level: index };
            }
        }
    }
    MiscChargeVerdict::Admit
}

/// Parse a `misc.max` / `misc.capacity` line: `<resource> <value|max>`.
pub fn misc_parse_limit_line(text: &str) -> Option<(&str, Option<u64>)> {
    let mut fields = text.split_whitespace();
    let resource = fields.next()?;
    let value = fields.next()?;
    if fields.next().is_some() {
        return None;
    }
    if value == "max" {
        Some((resource, None))
    } else {
        Some((resource, Some(value.parse().ok()?)))
    }
}

/// Setting `misc.max` below current usage is allowed in Linux (it
/// blocks new charges, does not evict); setting capacity below the
/// root's current total is refused `-EBUSY`-shape.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MiscSetVerdict {
    Admit,
    RefuseCapacityBelowCurrent,
}

pub fn misc_set_capacity_verdict(new_capacity: u64, root_current: u64) -> MiscSetVerdict {
    if new_capacity < root_current {
        MiscSetVerdict::RefuseCapacityBelowCurrent
    } else {
        MiscSetVerdict::Admit
    }
}

impl MiscResourceAccount {
    pub fn apply_charge(&mut self, amount: u64) {
        self.current += amount;
    }

    pub fn apply_uncharge(&mut self, amount: u64) {
        self.current = self.current.saturating_sub(amount);
    }

    pub fn note_refusal(&mut self) {
        self.max_events += 1;
    }
}

#[cfg(test)]
mod wave3_cgroup_misc_tests {
    use super::*;

    fn acct(current: u64, max: Option<u64>) -> MiscResourceAccount {
        MiscResourceAccount {
            current,
            max,
            max_events: 0,
        }
    }

    #[test]
    fn charge_walks_ancestors_and_capacity() {
        let chain = [acct(3, Some(10)), acct(90, Some(100))];
        assert_eq!(
            misc_charge_verdict(&chain, 5, Some(1000), true),
            MiscChargeVerdict::Admit
        );
        assert_eq!(
            misc_charge_verdict(&chain, 11, Some(1000), true),
            MiscChargeVerdict::RefuseOverMax { level: 0 }
        );
        assert_eq!(
            misc_charge_verdict(&chain, 5, Some(94), true),
            MiscChargeVerdict::RefuseOverCapacity
        );
        assert_eq!(
            misc_charge_verdict(&chain, 1, None, false),
            MiscChargeVerdict::RefuseUnknownResource
        );
    }

    #[test]
    fn parse_and_capacity_set() {
        assert_eq!(misc_parse_limit_line("foo 42"), Some(("foo", Some(42))));
        assert_eq!(misc_parse_limit_line("foo max"), Some(("foo", None)));
        assert_eq!(misc_parse_limit_line("foo"), None);
        assert_eq!(
            misc_set_capacity_verdict(10, 20),
            MiscSetVerdict::RefuseCapacityBelowCurrent
        );
        assert_eq!(misc_set_capacity_verdict(20, 20), MiscSetVerdict::Admit);
    }

    #[test]
    fn accounting_transitions() {
        let mut account = acct(0, Some(10));
        account.apply_charge(4);
        account.apply_uncharge(10);
        assert_eq!(account.current, 0);
        account.note_refusal();
        assert_eq!(account.max_events, 1);
    }
}
