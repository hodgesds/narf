// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! `dmem` controller — device-memory (GPU/accelerator) accounting.
//!
//! Linux ref: `kernel/cgroup/dmem.c`,
//! `Documentation/admin-guide/cgroup-v2.rst` §"Device Memory".
//!
//! Interface files, one `<region> <bytes>` row per registered
//! device-memory region:
//!   * `dmem.capacity` (ro) — region size in bytes
//!   * `dmem.current`  (ro) — charged bytes
//!   * `dmem.min` / `dmem.low` (rw) — protection, `max` or bytes
//!   * `dmem.max`      (rw) — hard limit, `max` or bytes
//!   * `dmem.events`   (ro) — `<region> max <n>` limit-hit count
//!
//! With no region registered every file is empty and the
//! controller is still advertised in `cgroup.controllers` — the
//! faithful v2 behaviour on a machine with no device memory, the
//! same posture as the `rdma` controller (#4117). Limits for a
//! registered region are stored and reported; charging is not
//! claimed: NARF has no device-memory allocation seam yet (GPU
//! contexts refuse by name in checkpoint/restore for the same
//! reason), so `dmem.current` truthfully stays at zero, events
//! stay at zero, and a stored min/low/max is not an enforced one.
//! A write naming an unregistered region is refused, never stored
//! inert.

extern crate alloc;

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
    "dmem.capacity",
    "dmem.current",
    "dmem.min",
    "dmem.low",
    "dmem.max",
    "dmem.events",
];

/// Registered device-memory regions: name -> capacity bytes.
/// Populated by a GPU/accelerator driver at probe; empty on
/// machines without one.
static REGIONS: IrqSafeSpinLock<TcbMap<&'static str, u64>> = IrqSafeSpinLock::new(TcbMap::new());

/// Register a device-memory region so the `dmem.*` files carry
/// its row. Call at probe.
pub fn register_dmem_region(name: &'static str, capacity: u64) {
    REGIONS.lock().insert(name, capacity);
}

/// Parse one `dmem.min`/`low`/`max` write line:
/// `<region> <bytes|max>`. Pure, for fixture tests; region
/// existence is the caller's check. `None` value is `max`.
pub fn parse_dmem_limit_line(text: &str) -> Option<(&str, Option<u64>)> {
    let mut parts = text.split_whitespace();
    let region = parts.next()?;
    let value = parts.next()?;
    if parts.next().is_some() {
        return None;
    }
    if value == "max" {
        return Some((region, None));
    }
    Some((region, Some(value.parse::<u64>().ok()?)))
}

#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
struct DmemLimits {
    min: Option<u64>,
    low: Option<u64>,
    max: Option<u64>,
}

#[derive(Debug)]
pub struct DmemController;

impl Controller for DmemController {
    fn name(&self) -> &'static str {
        "dmem"
    }

    fn new_state(
        &self,
        _parent: Option<TcbArc<dyn ControllerState>>,
    ) -> TcbArc<dyn ControllerState> {
        TcbArc::new(DmemState {
            css: CssRef::new(),
            limits: IrqSafeSpinLock::new(TcbMap::new()),
        })
    }
}

#[derive(Debug)]
pub struct DmemState {
    css: CssRef,
    limits: IrqSafeSpinLock<TcbMap<&'static str, DmemLimits>>,
}

impl ControllerState for DmemState {
    fn files(&self) -> &'static [&'static str] {
        FILES
    }

    fn read(&self, file: &str) -> String {
        let regions = REGIONS.lock();
        let mut s = String::new();
        for (&region, &capacity) in regions.iter() {
            match file {
                "dmem.capacity" => {
                    s.push_str(region);
                    s.push(' ');
                    s.push_str(&capacity.to_string());
                    s.push('\n');
                }
                // No charging seam yet: usage and limit hits
                // truthfully stay zero.
                "dmem.current" => {
                    s.push_str(region);
                    s.push_str(" 0\n");
                }
                "dmem.events" => {
                    s.push_str(region);
                    s.push_str(" max 0\n");
                }
                "dmem.min" | "dmem.low" | "dmem.max" => {
                    let limits = self.limits.lock().get(region).copied().unwrap_or_default();
                    let value = match file {
                        "dmem.min" => limits.min,
                        "dmem.low" => limits.low,
                        _ => limits.max,
                    };
                    s.push_str(region);
                    s.push(' ');
                    s.push_str(&value.map_or_else(|| "max".to_string(), |n| n.to_string()));
                    s.push('\n');
                }
                _ => return String::new(),
            }
        }
        s
    }

    fn write(&self, file: &str, buf: &[u8]) -> Result<(), FsError> {
        if !matches!(file, "dmem.min" | "dmem.low" | "dmem.max") {
            return Err(FsError::ReadOnly);
        }
        let text = core::str::from_utf8(buf).map_err(|_| FsError::InvalidData)?;
        let (region, value) = parse_dmem_limit_line(text.trim()).ok_or(FsError::InvalidData)?;
        let canon = {
            let regions = REGIONS.lock();
            *regions
                .keys()
                .find(|k| **k == region)
                .ok_or(FsError::InvalidData)?
        };
        let mut limits = self.limits.lock();
        let entry = limits.get_or_insert(canon, Default::default());
        match file {
            "dmem.min" => entry.min = value,
            "dmem.low" => entry.low = value,
            _ => entry.max = value,
        }
        Ok(())
    }

    fn writable(&self, file: &str) -> bool {
        matches!(file, "dmem.min" | "dmem.low" | "dmem.max")
    }

    fn css(&self) -> Option<&CssRef> {
        Some(&self.css)
    }

    fn as_any(&self) -> &dyn Any {
        self
    }
}

/// Snapshot of registered region names (diagnostics/tests).
#[doc(hidden)]
pub fn registered_regions() -> Vec<&'static str> {
    REGIONS.lock().keys().copied().collect()
}

#[cfg(any(test, feature = "kernel-test"))]
mod tests {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    fn smoke_cgroup_dmem_limit_parse() -> TestResult {
        if parse_dmem_limit_line("gpu0 1048576") != Some(("gpu0", Some(1048576))) {
            return TestResult::Fail("dmem limit bytes parse wrong");
        }
        if parse_dmem_limit_line("gpu0 max") != Some(("gpu0", None)) {
            return TestResult::Fail("dmem limit max parse wrong");
        }
        for bad in ["gpu0", "gpu0 -1", "gpu0 1 2", "gpu0 bogus", ""] {
            if parse_dmem_limit_line(bad).is_some() {
                return TestResult::Fail("dmem bad limit line accepted");
            }
        }
        // Unregistered region: write refused, no inert row.
        let state = DmemState {
            css: CssRef::new(),
            limits: IrqSafeSpinLock::new(TcbMap::new()),
        };
        if state.write("dmem.max", b"no_such_gpu0 1\n").is_ok() {
            return TestResult::Fail("unregistered dmem region accepted");
        }
        if state.read("dmem.max").contains("no_such_gpu0") {
            return TestResult::Fail("inert dmem row published");
        }
        if state.write("dmem.current", b"gpu0 1\n").is_ok() {
            return TestResult::Fail("dmem.current accepted a write");
        }
        TestResult::Pass
    }
    kernel_test_in!("filesystem/cgroupfs/dmem", smoke_cgroup_dmem_limit_parse);
}

/// cgroup-v2 `dmem` controller charge decision (#4117; Linux
/// kernel/cgroup/dmem.c): device-memory regions with
/// `dmem.capacity`, `dmem.min`, `dmem.low`, `dmem.current`,
/// `dmem.max`, `dmem.events`. min/low are protection (reclaim
/// preference), max is the hard limit; a charge is refused when it
/// would exceed any ancestor's max or the region capacity.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DmemAccount {
    pub current: u64,
    pub min: u64,
    pub low: u64,
    pub max: Option<u64>,
    pub max_events: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DmemChargeVerdict {
    Admit,
    RefuseOverMax { level: usize },
    RefuseOverCapacity,
    RefuseUnknownRegion,
}

pub fn dmem_charge_verdict(
    levels_leaf_to_root: &[DmemAccount],
    amount: u64,
    region_capacity: u64,
    region_known: bool,
) -> DmemChargeVerdict {
    if !region_known {
        return DmemChargeVerdict::RefuseUnknownRegion;
    }
    let root_current = levels_leaf_to_root.last().map_or(0, |l| l.current);
    if root_current.saturating_add(amount) > region_capacity {
        return DmemChargeVerdict::RefuseOverCapacity;
    }
    for (index, level) in levels_leaf_to_root.iter().enumerate() {
        if let Some(max) = level.max {
            if level.current.saturating_add(amount) > max {
                return DmemChargeVerdict::RefuseOverMax { level: index };
            }
        }
    }
    DmemChargeVerdict::Admit
}

/// Effective protection, same shape as memory.min/low: bounded by
/// the parent's effective value and by current usage, low at least
/// min. Device memory cannot be protected beyond what is charged.
pub fn dmem_effective_protection(own: DmemAccount, parent_min: u64, parent_low: u64) -> (u64, u64) {
    let min = own.min.min(parent_min).min(own.current);
    let low = own
        .low
        .min(parent_low.max(parent_min))
        .min(own.current)
        .max(min);
    (min, low)
}

/// Reclaimable device memory at this level under normal pressure:
/// usage above effective low.
pub fn dmem_reclaimable(account: DmemAccount, parent_min: u64, parent_low: u64) -> u64 {
    let (_, low) = dmem_effective_protection(account, parent_min, parent_low);
    account.current.saturating_sub(low)
}

impl DmemAccount {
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
mod wave3_cgroup_dmem_charge_tests {
    use super::*;

    fn acct(current: u64, max: Option<u64>) -> DmemAccount {
        DmemAccount {
            current,
            max,
            ..Default::default()
        }
    }

    #[test]
    fn charge_matrix() {
        let chain = [acct(100, Some(1000)), acct(900, Some(1000))];
        assert_eq!(
            dmem_charge_verdict(&chain, 50, 10_000, true),
            DmemChargeVerdict::Admit
        );
        assert_eq!(
            dmem_charge_verdict(&chain, 200, 10_000, true),
            DmemChargeVerdict::RefuseOverMax { level: 1 }
        );
        assert_eq!(
            dmem_charge_verdict(&chain, 50, 920, true),
            DmemChargeVerdict::RefuseOverCapacity
        );
        assert_eq!(
            dmem_charge_verdict(&chain, 1, 10_000, false),
            DmemChargeVerdict::RefuseUnknownRegion
        );
    }

    #[test]
    fn protection_and_reclaimable() {
        let account = DmemAccount {
            current: 500,
            min: 300,
            low: 400,
            ..Default::default()
        };
        assert_eq!(dmem_effective_protection(account, 200, 250), (200, 250));
        assert_eq!(dmem_reclaimable(account, 200, 250), 250);
        let small = DmemAccount {
            current: 100,
            min: 300,
            low: 400,
            ..Default::default()
        };
        assert_eq!(dmem_effective_protection(small, 1000, 1000), (100, 100));
    }

    #[test]
    fn transitions() {
        let mut account = acct(0, None);
        account.apply_charge(64);
        account.apply_uncharge(128);
        assert_eq!(account.current, 0);
        account.note_refusal();
        assert_eq!(account.max_events, 1);
    }
}
