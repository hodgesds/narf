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

use crate::tcb_map::TcbMap;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::any::Any;
use narf_lib::tcb_arena::TcbArc;

use narf_lib::sync::IrqSafeSpinLock;

use super::controller::{Controller, ControllerState};
use super::CssRef;
use crate::FsError;

const FILES: &[&str] = &["rdma.current", "rdma.max"];

/// Registered RDMA device names (e.g. `mlx5_0`). Populated by
/// an RDMA driver at probe; empty on machines without one.
static DEVICES: IrqSafeSpinLock<TcbMap<&'static str, ()>> = IrqSafeSpinLock::new(TcbMap::new());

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

    fn new_state(
        &self,
        _parent: Option<TcbArc<dyn ControllerState>>,
    ) -> TcbArc<dyn ControllerState> {
        TcbArc::new(RdmaState {
            css: CssRef::new(),
            max: IrqSafeSpinLock::new(TcbMap::new()),
        })
    }
}

#[derive(Debug)]
pub struct RdmaState {
    css: CssRef,
    /// Per-device stored limits. Absent device ⇒ both `max`.
    max: IrqSafeSpinLock<TcbMap<&'static str, RdmaLimits>>,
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
        let limits = max.get_or_insert(canon, Default::default());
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

    fn css(&self) -> Option<&CssRef> {
        Some(&self.css)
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
            css: CssRef::new(),
            max: IrqSafeSpinLock::new(TcbMap::new()),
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

/// cgroup-v2 `rdma` controller charge decision (#4117; Linux
/// kernel/cgroup/rdma.c): per-device `hca_handle` and `hca_object`
/// limits in `rdma.max`, usage in `rdma.current`. Creating a QP/CQ/MR
/// charges hca_object, opening a device context charges hca_handle;
/// a charge that would exceed any ancestor's limit is refused
/// `-ENOSPC`-shape and counted in `rdma.events`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RdmaAccount {
    pub handle_current: u64,
    pub object_current: u64,
    pub handle_max: Option<u64>,
    pub object_max: Option<u64>,
    pub max_events: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RdmaResource {
    Handle,
    Object,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RdmaChargeVerdict {
    Admit,
    RefuseOverMax {
        level: usize,
        resource: RdmaResource,
    },
    RefuseUnknownDevice,
}

pub fn rdma_charge_verdict(
    levels_leaf_to_root: &[RdmaAccount],
    resource: RdmaResource,
    device_known: bool,
) -> RdmaChargeVerdict {
    if !device_known {
        return RdmaChargeVerdict::RefuseUnknownDevice;
    }
    for (index, level) in levels_leaf_to_root.iter().enumerate() {
        let (current, max) = match resource {
            RdmaResource::Handle => (level.handle_current, level.handle_max),
            RdmaResource::Object => (level.object_current, level.object_max),
        };
        if let Some(max) = max {
            if current >= max {
                return RdmaChargeVerdict::RefuseOverMax {
                    level: index,
                    resource,
                };
            }
        }
    }
    RdmaChargeVerdict::Admit
}

impl RdmaAccount {
    pub fn apply_charge(&mut self, resource: RdmaResource) {
        match resource {
            RdmaResource::Handle => self.handle_current += 1,
            RdmaResource::Object => self.object_current += 1,
        }
    }

    pub fn apply_uncharge(&mut self, resource: RdmaResource) {
        match resource {
            RdmaResource::Handle => self.handle_current = self.handle_current.saturating_sub(1),
            RdmaResource::Object => self.object_current = self.object_current.saturating_sub(1),
        }
    }

    pub fn note_refusal(&mut self) {
        self.max_events += 1;
    }
}

/// Whether a device may be registered for rdma accounting: Linux
/// registers a device only with a name and a parent cgroup root;
/// duplicate registration is refused so limits are not split across
/// two accounts for one HCA.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RdmaRegisterVerdict {
    Admit,
    RefuseDuplicate,
    RefuseBadName,
}

pub fn rdma_register_verdict(name: &str, already_registered: bool) -> RdmaRegisterVerdict {
    if name.is_empty() || name.bytes().any(|b| b.is_ascii_whitespace() || b == b'/') {
        RdmaRegisterVerdict::RefuseBadName
    } else if already_registered {
        RdmaRegisterVerdict::RefuseDuplicate
    } else {
        RdmaRegisterVerdict::Admit
    }
}

#[cfg(test)]
mod wave3_cgroup_rdma_charge_tests {
    use super::*;

    fn acct(handle: u64, object: u64) -> RdmaAccount {
        RdmaAccount {
            handle_current: handle,
            object_current: object,
            handle_max: Some(2),
            object_max: Some(100),
            max_events: 0,
        }
    }

    #[test]
    fn charge_matrix() {
        let chain = [acct(1, 50), acct(2, 60)];
        assert_eq!(
            rdma_charge_verdict(&chain, RdmaResource::Object, true),
            RdmaChargeVerdict::Admit
        );
        assert_eq!(
            rdma_charge_verdict(&chain, RdmaResource::Handle, true),
            RdmaChargeVerdict::RefuseOverMax {
                level: 1,
                resource: RdmaResource::Handle
            }
        );
        assert_eq!(
            rdma_charge_verdict(&chain, RdmaResource::Handle, false),
            RdmaChargeVerdict::RefuseUnknownDevice
        );
    }

    #[test]
    fn transitions_and_register() {
        let mut account = acct(0, 0);
        account.apply_charge(RdmaResource::Handle);
        account.apply_charge(RdmaResource::Object);
        account.apply_uncharge(RdmaResource::Handle);
        assert_eq!((account.handle_current, account.object_current), (0, 1));
        assert_eq!(
            rdma_register_verdict("mlx5_0", false),
            RdmaRegisterVerdict::Admit
        );
        assert_eq!(
            rdma_register_verdict("mlx5_0", true),
            RdmaRegisterVerdict::RefuseDuplicate
        );
        assert_eq!(
            rdma_register_verdict("", false),
            RdmaRegisterVerdict::RefuseBadName
        );
    }
}
