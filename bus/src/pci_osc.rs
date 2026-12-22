// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! PCI host bridge `_OSC` grants: which PCIe features firmware let the
//! OS take over, per ACPI PCI root (Linux `drivers/acpi/pci_root.c`,
//! `negotiate_os_control` → `host_bridge->native_*`).
//!
//! The ACPI boot path runs the `_OSC` handshake once per root bridge
//! (`narf_aml::pci_osc`) and records the granted control mask here,
//! keyed by the root's segment and bus-number range, before the
//! `pcieport` driver probes. [`crate::pcie_port`] then turns on AER,
//! native hot-plug and DPC only where the root's grant allows it, the
//! way Linux `get_port_device_capability` reads `native_aer`,
//! `native_pcie_hotplug` and `native_dpc`.
//!
//! - No negotiation ran (a DT boot, or no ACPI namespace): every feature
//!   is native, as before, the same as Linux on non-ACPI hosts.
//! - Negotiation ran but a port sits under no recorded root, or its root
//!   refused, failed or has no `_OSC`: firmware keeps control, so the
//!   mask is zero (Linux leaves `osc_control_set` at zero in all three
//!   cases).
//! - `pcie_ports=native` overrides firmware and grants everything
//!   (Linux `pcie_ports_native`); `pcie_ports=dpc-native` adds DPC alone
//!   (`pcie_ports_dpc_native`), reported as the DPC control bit.

extern crate alloc;

use alloc::vec::Vec;
use narf_lib::sync::IrqSafeSpinLock;

/// `_OSC` Control Field bits for the PCI host bridge UUID (PCI
/// Firmware Spec 3.3 section 4.5.1; Linux `OSC_PCI_*_CONTROL`).
pub mod control {
    /// PCI Express native hot-plug.
    pub const NATIVE_HOTPLUG: u32 = 1 << 0;
    /// SHPC native hot-plug.
    pub const SHPC_HOTPLUG: u32 = 1 << 1;
    /// PCI Express native power management events.
    pub const PME: u32 = 1 << 2;
    /// PCI Express Advanced Error Reporting.
    pub const AER: u32 = 1 << 3;
    /// PCI Express Capability Structure control.
    pub const PCIE_CAPABILITY: u32 = 1 << 4;
    /// Latency Tolerance Reporting.
    pub const LTR: u32 = 1 << 5;
    /// Downstream Port Containment.
    pub const DPC: u32 = 1 << 7;
    /// Every control bit, used when the OS owns everything.
    pub const ALL: u32 = u32::MAX;
}

/// One ACPI PCI root's recorded grant.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct RootGrant {
    pub segment: u16,
    pub bus_start: u8,
    pub bus_end: u8,
    /// Granted `_OSC` control mask; zero when firmware keeps control.
    pub control: u32,
}

/// The `pcie_ports=` boot option, as far as `_OSC` is concerned.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub enum PortsOverride {
    /// Follow firmware's grant.
    #[default]
    None,
    /// `pcie_ports=native`: every feature, whatever firmware said.
    Native,
    /// `pcie_ports=dpc-native`: DPC even without AER control.
    DpcNative,
}

impl PortsOverride {
    /// Parse the value of `pcie_ports=`.
    pub fn parse(value: Option<&str>) -> Self {
        match value {
            Some("native") => Self::Native,
            Some("dpc-native") => Self::DpcNative,
            _ => Self::None,
        }
    }
}

#[derive(Debug)]
struct OscState {
    negotiated: bool,
    over: PortsOverride,
    roots: Vec<RootGrant>,
}

static STATE: IrqSafeSpinLock<OscState> = IrqSafeSpinLock::new(OscState {
    negotiated: false,
    over: PortsOverride::None,
    roots: Vec::new(),
});

/// Apply the `pcie_ports=` boot option.
pub fn set_override(over: PortsOverride) {
    STATE.lock().over = over;
}

/// Record one root's grant (replacing an earlier record for the same
/// segment and start bus). The first record marks negotiation as done:
/// from then on a port's features follow its root's grant.
pub fn record_root(grant: RootGrant) {
    let mut state = STATE.lock();
    state.negotiated = true;
    state
        .roots
        .retain(|r| !(r.segment == grant.segment && r.bus_start == grant.bus_start));
    state.roots.push(grant);
}

/// Every recorded root grant, for diagnostics and tests.
pub fn roots() -> Vec<RootGrant> {
    STATE.lock().roots.clone()
}

/// The root whose range holds `(segment, bus)`: the narrowest match,
/// i.e. the highest start bus, so a `_BBN`-only root open to bus 255
/// gives way to a later root that starts above it.
pub fn root_for(roots: &[RootGrant], segment: u16, bus: u8) -> Option<RootGrant> {
    roots
        .iter()
        .filter(|r| r.segment == segment && r.bus_start <= bus && bus <= r.bus_end)
        .max_by_key(|r| r.bus_start)
        .copied()
}

/// The control mask in force for a port at `(segment, bus)`, as a
/// pure decision: everything when no negotiation ran or the override
/// is set, else the owning root's grant, else nothing.
pub fn control_for(
    negotiated: bool,
    over: PortsOverride,
    roots: &[RootGrant],
    segment: u16,
    bus: u8,
) -> u32 {
    if !negotiated || over == PortsOverride::Native {
        return control::ALL;
    }
    let granted = root_for(roots, segment, bus).map_or(0, |r| r.control);
    if over == PortsOverride::DpcNative {
        granted | control::DPC
    } else {
        granted
    }
}

/// The control mask in force for the port at `addr`.
pub fn native_control(addr: crate::BusAddr) -> u32 {
    let state = STATE.lock();
    match addr {
        crate::BusAddr::Pcie(a) => {
            control_for(state.negotiated, state.over, &state.roots, a.segment, a.bus)
        }
        // Not a PCIe function: no _OSC applies.
        _ => control::ALL,
    }
}

/// Test hook: clear all recorded state, returning what was there so
/// the caller can put it back.
#[doc(hidden)]
pub fn __take_state_for_test() -> (bool, PortsOverride, Vec<RootGrant>) {
    let mut state = STATE.lock();
    let saved = (
        state.negotiated,
        state.over,
        core::mem::take(&mut state.roots),
    );
    state.negotiated = false;
    state.over = PortsOverride::None;
    saved
}

/// Test hook: restore state taken by [`__take_state_for_test`].
#[doc(hidden)]
pub fn __restore_state_for_test(saved: (bool, PortsOverride, Vec<RootGrant>)) {
    let mut state = STATE.lock();
    state.negotiated = saved.0;
    state.over = saved.1;
    state.roots = saved.2;
}

#[cfg(any(test, feature = "kernel-test"))]
mod tests {
    use narf_kernel_test::{kernel_test_in, TestResult};

    use super::*;

    fn smoke_pci_osc_control_lookup() -> TestResult {
        let roots = [
            RootGrant {
                segment: 0,
                bus_start: 0,
                bus_end: 0x7f,
                control: control::AER | control::PCIE_CAPABILITY,
            },
            RootGrant {
                segment: 0,
                bus_start: 0x80,
                bus_end: 0xff,
                control: 0,
            },
            // A `_BBN`-only root on segment 1, open to bus 255, and a
            // second root above it.
            RootGrant {
                segment: 1,
                bus_start: 0,
                bus_end: 0xff,
                control: control::NATIVE_HOTPLUG,
            },
            RootGrant {
                segment: 1,
                bus_start: 0x40,
                bus_end: 0xff,
                control: control::AER,
            },
        ];
        if control_for(false, PortsOverride::None, &roots, 0, 0x80) != control::ALL {
            return TestResult::Fail("no negotiation must leave every feature native");
        }
        if control_for(true, PortsOverride::Native, &roots, 0, 0x80) != control::ALL {
            return TestResult::Fail("pcie_ports=native must override a refusal");
        }
        if control_for(true, PortsOverride::None, &roots, 0, 0x10)
            != control::AER | control::PCIE_CAPABILITY
        {
            return TestResult::Fail("port under the first root must get its grant");
        }
        if control_for(true, PortsOverride::None, &roots, 0, 0x90) != 0 {
            return TestResult::Fail("port under the refusing root must get nothing");
        }
        if control_for(true, PortsOverride::None, &roots, 1, 0x10) != control::NATIVE_HOTPLUG {
            return TestResult::Fail("bus below the second root belongs to the first");
        }
        if control_for(true, PortsOverride::None, &roots, 1, 0x41) != control::AER {
            return TestResult::Fail("the narrower root must win the overlap");
        }
        if control_for(true, PortsOverride::None, &roots, 2, 0) != 0 {
            return TestResult::Fail("a port under no recorded root must get nothing");
        }
        if control_for(true, PortsOverride::DpcNative, &roots, 0, 0x90) != control::DPC {
            return TestResult::Fail("dpc-native must add DPC to a refusal");
        }
        let parsed = [
            PortsOverride::parse(Some("native")),
            PortsOverride::parse(Some("dpc-native")),
            PortsOverride::parse(Some("compat")),
            PortsOverride::parse(None),
        ];
        if parsed
            != [
                PortsOverride::Native,
                PortsOverride::DpcNative,
                PortsOverride::None,
                PortsOverride::None,
            ]
        {
            return TestResult::Fail("pcie_ports= parse drifted");
        }
        TestResult::Pass
    }
    kernel_test_in!("bus/pci_osc", smoke_pci_osc_control_lookup);
}
