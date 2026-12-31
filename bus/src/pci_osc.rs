// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! PCI host bridge `_OSC` grants: which PCIe features firmware let the
//! OS take over, per ACPI PCI root (Linux `drivers/acpi/pci_root.c`,
//! `negotiate_os_control` → `host_bridge->native_*`).
//!
//! The ACPI boot path runs the `_OSC` handshake once per present root
//! bridge (`narf_aml::pci_osc`) and records the outcome here, keyed by
//! the root's segment and bus-number range, before the `pcieport` driver
//! probes. [`crate::pcie_port`], the AER and hot-plug interrupt walks
//! and the ASPM/LTR setup then follow the root's grant, the way Linux
//! reads `native_aer`, `native_pcie_hotplug`, `native_pme`, `native_ltr`
//! and `no_aspm`.
//!
//! - No negotiation ran (a DT boot, or no ACPI namespace): every feature
//!   is native, as before, the same as Linux on non-ACPI hosts.
//! - A root that refused, failed or has no `_OSC`: firmware keeps every
//!   feature on its ports (Linux leaves `osc_control_set` at zero) and
//!   ASPM stays as firmware set it (`no_aspm`).
//! - A port under no recorded root (a VMD domain, a root whose ids the
//!   namespace doesn't expose as Names): every feature native, as before.
//!   LINUX-GAP: Linux gives VMD child ports the parent root's flags.
//! - `pcie_ports=native` adds the port services (hot-plug, PME, AER,
//!   DPC) to a root's grant but not LTR, `pcie_ports=dpc-native` adds
//!   DPC alone, `pcie_ports=compat` turns the port services off but
//!   leaves LTR as it was, as Linux `pcie_port_setup`, on ACPI and DT
//!   boots alike.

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
    /// What `pcie_ports=native` takes over (Linux
    /// `OSC_PCIE_PORT_SERVICE_CONTROLS`); LTR and the rest stay with
    /// the `_OSC` grant.
    pub const PORT_SERVICES: u32 = NATIVE_HOTPLUG | PME | AER | DPC;
}

/// One ACPI PCI root's recorded outcome.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct RootGrant {
    pub segment: u16,
    pub bus_start: u8,
    pub bus_end: u8,
    /// Granted `_OSC` control mask; zero when firmware keeps control.
    pub control: u32,
    /// The negotiation succeeded (Linux: no `no_aspm`), so the OS may
    /// program ASPM and link power below this root.
    pub os_controls: bool,
}

/// The `pcie_ports=` boot option (Linux `pcie_port_setup`; every
/// occurrence applies, matched by prefix).
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct PortsOverride {
    /// `pcie_ports=compat`: no PCIe port services at all (LTR is not a
    /// port service and keeps its usual owner).
    pub compat: bool,
    /// `pcie_ports=native`: the port services (hot-plug, PME, AER, DPC)
    /// whatever firmware said; LTR still follows `_OSC`.
    pub native: bool,
    /// `pcie_ports=dpc-native`: DPC even without AER control.
    pub dpc_native: bool,
}

impl PortsOverride {
    /// Parse every value given to `pcie_ports=`.
    pub fn parse<'a>(values: impl IntoIterator<Item = &'a str>) -> Self {
        let mut over = Self::default();
        for v in values {
            if v.starts_with("compat") {
                over.compat = true;
            } else if v.starts_with("native") {
                over.native = true;
            } else if v.starts_with("dpc-native") {
                over.dpc_native = true;
            }
        }
        over
    }
}

#[derive(Debug)]
struct OscState {
    negotiated: bool,
    over: PortsOverride,
    roots: narf_lib::tcb_arena::TcbVec<RootGrant>,
}

static STATE: IrqSafeSpinLock<OscState> = IrqSafeSpinLock::new(OscState {
    negotiated: false,
    over: PortsOverride {
        compat: false,
        native: false,
        dpc_native: false,
    },
    roots: narf_lib::tcb_arena::TcbVec::new(),
});

/// Apply the `pcie_ports=` boot option.
pub fn set_override(over: PortsOverride) {
    STATE.lock().over = over;
}

/// `pcie_ports_disabled`: no function has the port driver.
pub fn ports_disabled() -> bool {
    STATE.lock().over.compat
}

/// Read `pcie_ports=` from the kernel command line and apply it. Called
/// by the ACPI `_OSC` pass and by `pcieport` registration, so the option
/// holds on DT boots too (Linux `pcie_port_setup` is
/// platform-independent). Idempotent.
pub fn apply_cmdline_override() -> PortsOverride {
    let over = PortsOverride::parse(narf_boot::args().values("pcie_ports"));
    set_override(over);
    over
}

/// Record one root's outcome. The first record marks negotiation as
/// done: from then on a port's features follow its root.
pub fn record_root(grant: RootGrant) {
    let mut state = STATE.lock();
    state.negotiated = true;
    state.roots.push(grant);
}

/// Every recorded root grant, for diagnostics and tests.
pub fn roots() -> Vec<RootGrant> {
    STATE.lock().roots.iter().copied().collect()
}

/// The root whose range holds `(segment, bus)`: the narrowest match,
/// i.e. the highest start bus and then the lowest end, so a `_BBN`-only
/// root open to bus 255 gives way to a root that starts above it.
pub fn root_for(roots: &[RootGrant], segment: u16, bus: u8) -> Option<RootGrant> {
    roots
        .iter()
        .filter(|r| r.segment == segment && r.bus_start <= bus && bus <= r.bus_end)
        .min_by_key(|r| (core::cmp::Reverse(r.bus_start), r.bus_end))
        .copied()
}

/// The control mask in force for a port at `(segment, bus)`, as a
/// pure decision (see the module docs for the cases).
pub fn control_for(
    negotiated: bool,
    over: PortsOverride,
    roots: &[RootGrant],
    segment: u16,
    bus: u8,
) -> u32 {
    let root = if negotiated {
        root_for(roots, segment, bus)
    } else {
        None
    };
    let base = root.map_or(control::ALL, |r| r.control);
    if over.compat {
        // Linux: compat only stops portdrv; `native_ltr` and the other
        // host-bridge flags stay as negotiated.
        return base & !control::PORT_SERVICES;
    }
    let Some(root) = root else {
        return control::ALL;
    };
    let mut granted = root.control;
    if over.native {
        granted |= control::PORT_SERVICES;
    }
    if over.dpc_native {
        granted |= control::DPC;
    }
    granted
}

/// Whether the OS may program ASPM and link power at `(segment, bus)`:
/// not when the owning root's negotiation failed (Linux `no_aspm`).
///
/// LINUX-GAP: Linux's `pcie_no_aspm` is global (one failed root turns
/// ASPM off everywhere) and also follows the FADT "ASPM not supported"
/// flag; NARF applies it per root and doesn't read the FADT flag.
pub fn aspm_for(negotiated: bool, roots: &[RootGrant], segment: u16, bus: u8) -> bool {
    !negotiated || root_for(roots, segment, bus).is_none_or(|r| r.os_controls)
}

/// The control mask in force for the PCIe function at `addr`.
pub fn native_control(addr: crate::BusAddr) -> u32 {
    let state = STATE.lock();
    match addr {
        crate::BusAddr::Pcie(a) => {
            control_for(state.negotiated, state.over, &state.roots, a.segment, a.bus)
        }
        // Not a PCIe function: no _OSC applies.
        crate::BusAddr::Mmio(_) => control::ALL,
    }
}

/// Whether the OS may program ASPM and link power below `addr`.
pub fn aspm_allowed(addr: crate::BusAddr) -> bool {
    let state = STATE.lock();
    match addr {
        crate::BusAddr::Pcie(a) => aspm_for(state.negotiated, &state.roots, a.segment, a.bus),
        crate::BusAddr::Mmio(_) => true,
    }
}

#[cfg(any(test, feature = "kernel-test"))]
mod tests {
    use narf_kernel_test::{kernel_test_in, TestResult};

    use super::*;

    fn root(segment: u16, bus_start: u8, bus_end: u8, control: u32, os: bool) -> RootGrant {
        RootGrant {
            segment,
            bus_start,
            bus_end,
            control,
            os_controls: os,
        }
    }

    fn smoke_pci_osc_control_lookup() -> TestResult {
        let none = PortsOverride::default();
        let roots = [
            root(0, 0, 0x7f, control::AER | control::PCIE_CAPABILITY, true),
            // Refused, failed or without _OSC.
            root(0, 0x80, 0xff, 0, false),
            // A `_BBN`-only root on segment 1, open to bus 255, and a
            // second root above it.
            root(1, 0, 0xff, control::NATIVE_HOTPLUG, true),
            root(1, 0x40, 0xff, control::AER, true),
        ];
        if control_for(false, none, &roots, 0, 0x80) != control::ALL {
            return TestResult::Fail("no negotiation must leave every feature native");
        }
        let native = PortsOverride::parse(["native"]);
        if control_for(true, native, &roots, 0, 0x80) != control::PORT_SERVICES {
            return TestResult::Fail("pcie_ports=native must add the port services, not LTR");
        }
        if control_for(false, native, &roots, 0, 0x80) != control::ALL {
            return TestResult::Fail("pcie_ports=native leaves a DT boot native");
        }
        if control_for(true, none, &roots, 0, 0x10) != control::AER | control::PCIE_CAPABILITY {
            return TestResult::Fail("port under the first root must get its grant");
        }
        if control_for(true, none, &roots, 0, 0x90) != 0 {
            return TestResult::Fail("port under the refusing root must get nothing");
        }
        if control_for(true, none, &roots, 1, 0x10) != control::NATIVE_HOTPLUG {
            return TestResult::Fail("bus below the second root belongs to the first");
        }
        if control_for(true, none, &roots, 1, 0x41) != control::AER {
            return TestResult::Fail("the narrower root must win the overlap");
        }
        if control_for(true, none, &roots, 2, 0) != control::ALL {
            return TestResult::Fail("a port under no recorded root must stay native");
        }
        let dpc = PortsOverride::parse(["dpc-native"]);
        if control_for(true, dpc, &roots, 0, 0x90) != control::DPC {
            return TestResult::Fail("dpc-native must add DPC to a refusal");
        }
        let compat = PortsOverride::parse(["compat"]);
        if control_for(false, compat, &roots, 0, 0) & control::PORT_SERVICES != 0
            || control_for(true, compat, &roots, 0, 0x10) & control::PORT_SERVICES != 0
        {
            return TestResult::Fail("compat must turn every port service off");
        }
        if control_for(false, compat, &roots, 0, 0) & control::LTR == 0 {
            return TestResult::Fail("compat must leave LTR native on a DT boot");
        }
        let ltr_root = [root(
            0,
            0,
            0xff,
            control::LTR | control::PCIE_CAPABILITY,
            true,
        )];
        if control_for(true, native, &ltr_root, 0, 0)
            != control::LTR | control::PCIE_CAPABILITY | control::PORT_SERVICES
        {
            return TestResult::Fail("pcie_ports=native must keep a granted LTR");
        }
        if aspm_for(true, &roots, 0, 0x90) || !aspm_for(true, &roots, 0, 0x10) {
            return TestResult::Fail("ASPM must follow the root's negotiation");
        }
        if !aspm_for(false, &roots, 0, 0x90) || !aspm_for(true, &roots, 2, 0) {
            return TestResult::Fail("ASPM stays native without negotiation or a root");
        }
        let both = PortsOverride::parse(["native", "dpc-native"]);
        if !(both.native && both.dpc_native && !both.compat)
            || PortsOverride::parse(["nativeX"]) != native
            || PortsOverride::parse(["bogus"]) != none
        {
            return TestResult::Fail("pcie_ports= parse drifted from pcie_port_setup");
        }
        TestResult::Pass
    }
    kernel_test_in!("bus/pci_osc", smoke_pci_osc_control_lookup);
}
