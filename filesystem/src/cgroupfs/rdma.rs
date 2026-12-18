// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! `rdma` controller — per-device RDMA resource limits.
//!
//! Linux ref: `kernel/cgroup/rdma.c`,
//! `Documentation/admin-guide/cgroup-v2.rst` §"RDMA".
//!
//! Interface files:
//!   * `rdma.current` (ro) — `<dev> hca_handle=<n> hca_object=<n>`
//!   * `rdma.max`     (rw) — same shape; write
//!     `"<dev> hca_handle=<n|max> [hca_object=<n|max>]"`
//!
//! With no RDMA device registered both files are empty and the
//! controller is still advertised in `cgroup.controllers` —
//! the faithful v2 behaviour on a machine with no RDMA hardware,
//! and what docker/podman device-cgroup setups probe for
//! (#4117). Limits for a registered device are stored and
//! reported; charging is not claimed: NARF has no RDMA
//! allocation seam yet, so `rdma.current` truthfully stays at
//! zero and a stored max is not an enforced one (the misc
//! controller's stated posture). A write naming an
//! unregistered device is refused, never stored inert.

extern crate alloc;

use alloc::collections::BTreeMap;
use alloc::string::{String, ToString};
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::any::Any;

use narf_lib::sync::IrqSafeSpinLock;

use super::controller::{Controller, ControllerState};
use crate::FsError;

const FILES: &[&str] = &["rdma.current", "rdma.max"];

/// Registered RDMA device names (e.g. `mlx5_0`). Populated by
/// an RDMA driver at probe; empty on machines without one.
static DEVICES: IrqSafeSpinLock<BTreeMap<&'static str, ()>> = IrqSafeSpinLock::new(BTreeMap::new());

/// Register an RDMA device name so `rdma.current`/`rdma.max`
/// carry its row. Call at probe.
pub fn register_rdma_device(name: &'static str) {
    DEVICES.lock().insert(name, ());
}

/// One device's stored limits: `None` is `max` (unlimited).
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct RdmaLimits {
    pub hca_handle: Option<u64>,
    pub hca_object: Option<u64>,
}

/// Parse one `rdma.max` write line:
/// `<dev> hca_handle=<n|max> [hca_object=<n|max>]` in either
/// order, at least one resource. Returns the device name and
/// the fields present (`Some(None)` = set to `max`). Pure, for
/// fixture tests; device existence is the caller's check.
pub fn parse_rdma_max_line(text: &str) -> Option<(&str, Option<Option<u64>>, Option<Option<u64>>)> {
    let mut parts = text.split_whitespace();
    let dev = parts.next()?;
    let mut handle = None;
    let mut object = None;
    for part in parts {
        let (key, val) = part.split_once('=')?;
        let parsed = if val == "max" {
            None
        } else {
            Some(val.parse::<u64>().ok()?)
        };
        match key {
            "hca_handle" if handle.is_none() => handle = Some(parsed),
            "hca_object" if object.is_none() => object = Some(parsed),
            _ => return None,
        }
    }
    if handle.is_none() && object.is_none() {
        return None;
    }
    Some((dev, handle, object))
}

fn format_row(dev: &str, handle: &str, object: &str) -> String {
    let mut s = String::new();
    s.push_str(dev);
    s.push_str(" hca_handle=");
    s.push_str(handle);
    s.push_str(" hca_object=");
    s.push_str(object);
    s.push('\n');
    s
}

#[derive(Debug)]
pub struct RdmaController;

impl Controller for RdmaController {
    fn name(&self) -> &'static str {
        "rdma"
    }

    fn new_state(&self, _parent: Option<Arc<dyn ControllerState>>) -> Arc<dyn ControllerState> {
        Arc::new(RdmaState {
            max: IrqSafeSpinLock::new(BTreeMap::new()),
        })
    }
}

#[derive(Debug)]
pub struct RdmaState {
    /// Per-device stored limits. Absent device ⇒ both `max`.
    max: IrqSafeSpinLock<BTreeMap<&'static str, RdmaLimits>>,
}

impl ControllerState for RdmaState {
    fn files(&self) -> &'static [&'static str] {
        FILES
    }

    fn read(&self, file: &str) -> String {
        match file {
            // No charging seam yet: usage truthfully stays zero.
            "rdma.current" => {
                let mut s = String::new();
                for &dev in DEVICES.lock().keys() {
                    s.push_str(&format_row(dev, "0", "0"));
                }
                s
            }
            "rdma.max" => {
                let max = self.max.lock();
                let mut s = String::new();
                for &dev in DEVICES.lock().keys() {
                    let limits = max.get(dev).copied().unwrap_or_default();
                    let handle = limits
                        .hca_handle
                        .map_or_else(|| "max".to_string(), |n| n.to_string());
                    let object = limits
                        .hca_object
                        .map_or_else(|| "max".to_string(), |n| n.to_string());
                    s.push_str(&format_row(dev, &handle, &object));
                }
                s
            }
            _ => String::new(),
        }
    }

    fn write(&self, file: &str, buf: &[u8]) -> Result<(), FsError> {
        if file != "rdma.max" {
            return Err(FsError::ReadOnly);
        }
        let text = core::str::from_utf8(buf).map_err(|_| FsError::InvalidData)?;
        let (dev, handle, object) = parse_rdma_max_line(text.trim()).ok_or(FsError::InvalidData)?;
        // Resolve to a registered device; an unregistered name
        // is refused, never stored as an inert row.
        let canon = {
            let devices = DEVICES.lock();
            *devices
                .keys()
                .find(|k| **k == dev)
                .ok_or(FsError::InvalidData)?
        };
        let mut max = self.max.lock();
        let limits = max.entry(canon).or_default();
        if let Some(handle) = handle {
            limits.hca_handle = handle;
        }
        if let Some(object) = object {
            limits.hca_object = object;
        }
        Ok(())
    }

    fn writable(&self, file: &str) -> bool {
        file == "rdma.max"
    }

    fn as_any(&self) -> &dyn Any {
        self
    }
}

/// Snapshot of registered RDMA device names (diagnostics/tests).
#[doc(hidden)]
pub fn registered_devices() -> Vec<&'static str> {
    DEVICES.lock().keys().copied().collect()
}

#[cfg(any(test, feature = "kernel-test"))]
mod tests {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    fn smoke_cgroup_rdma_max_parse() -> TestResult {
        if parse_rdma_max_line("mlx5_0 hca_handle=100 hca_object=max")
            != Some(("mlx5_0", Some(Some(100)), Some(None)))
        {
            return TestResult::Fail("rdma.max full line parse wrong");
        }
        if parse_rdma_max_line("mlx5_0 hca_object=7") != Some(("mlx5_0", None, Some(Some(7)))) {
            return TestResult::Fail("rdma.max single-field parse wrong");
        }
        for bad in [
            "mlx5_0",
            "mlx5_0 hca_handle=",
            "mlx5_0 hca_handle=-1",
            "mlx5_0 bogus=1",
            "mlx5_0 hca_handle=1 hca_handle=2",
            "",
        ] {
            if parse_rdma_max_line(bad).is_some() {
                return TestResult::Fail("rdma.max bad line accepted");
            }
        }
        // Unregistered device: write refused, files stay empty
        // of its row (no inert stored limit).
        let state = RdmaState {
            max: IrqSafeSpinLock::new(BTreeMap::new()),
        };
        if state
            .write("rdma.max", b"no_such_dev0 hca_handle=1\n")
            .is_ok()
        {
            return TestResult::Fail("unregistered rdma device accepted");
        }
        if state.read("rdma.max").contains("no_such_dev0") {
            return TestResult::Fail("inert rdma row published");
        }
        TestResult::Pass
    }
    kernel_test_in!("filesystem/cgroupfs/rdma", smoke_cgroup_rdma_max_parse);
}
