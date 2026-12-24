// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Cisco VIC (enic) Ethernet driver — explicit refusal marker.
//!
//! The datapath is not yet wired to probe (#3948 slice 1 landed the
//! grounded wire formats in [`crate::wire`]; the firmware
//! OPEN/INIT/ENABLE bring-up over BAR/MMIO/DMA is the next slice).
//! There is no TX/RX path yet, so probe declines every device with
//! `ProbeError::NotForThisDriver` *before touching the hardware*, so
//! the device is never presented as bound and stays available to the
//! next claimant in the bus arbitration walk (bus spec §9.3).
//!
//! References: `linux/drivers/net/ethernet/cisco/enic/`

extern crate alloc;

use narf_bus::{BusDevice, BusDeviceCap, ProbeError};
use narf_capabilities::{Cap, Write};

const ENIC_PCI_VENDOR: u16 = 0x1137; // Cisco Systems
const ENIC_PCI_DEVICE_VIC: u16 = 0x0043;

/// Probe entry — installed via `bus::register_pci_driver`.
///
/// Explicit refusal until the bring-up slice lands (#3948): this
/// always declines with
/// `NotForThisDriver`. The dispatcher returns the device to the
/// candidate list and attempts the next-most-specific match. No BAR
/// is mapped and no reset is issued — declining must not disturb
/// hardware another driver may later claim.
pub fn probe(_device: BusDevice, _cap: Cap<BusDeviceCap, Write>) -> Result<(), ProbeError> {
    Err(ProbeError::NotForThisDriver)
}

pub fn register_pci_driver() {
    narf_bus::register_pci_driver(narf_bus::PciMatch {
        name: "enic",
        kind: narf_bus::MatchKind::VendorDevice {
            vendor: ENIC_PCI_VENDOR,
            device: ENIC_PCI_DEVICE_VIC,
        },
        probe,
    });
}

mod tests {
    use narf_kernel_test::{kernel_test_in, TestResult};

    use super::{register_pci_driver, ENIC_PCI_DEVICE_VIC, ENIC_PCI_VENDOR};

    fn smoke_enic_registers_refusal_match() -> TestResult {
        use narf_bus::driver_match::__reset_for_test;
        use narf_bus::{registered_pci_drivers, MatchKind};
        __reset_for_test();
        register_pci_driver();
        let registered = registered_pci_drivers();
        let matched = registered.iter().any(|m| {
            m.name == "enic"
                && matches!(
                    m.kind,
                    MatchKind::VendorDevice { vendor, device }
                        if vendor == ENIC_PCI_VENDOR && device == ENIC_PCI_DEVICE_VIC
                )
        });
        if !matched {
            return TestResult::Fail("enic did not register its refusal match");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/net/enic", smoke_enic_registers_refusal_match);

    /// Synthetic device; the config address is never dereferenced —
    /// both probes in the fall-through smoke are pure and allocate
    /// nothing (refusal-only, no datapath in either build).
    fn fake_device() -> narf_bus::BusDevice {
        use narf_bus::{BusAddr, BusDevice, BusKind, DeviceId, PcieAddr};
        let addr = PcieAddr::new(0, 0x7e, 0, 0);
        BusDevice {
            addr: BusAddr::Pcie(addr),
            id: DeviceId {
                vendor: ENIC_PCI_VENDOR,
                device: ENIC_PCI_DEVICE_VIC,
                class: 0x020000,
                subsystem_vendor: 0,
                subsystem_id: 0,
            },
            kind: BusKind::Pcie {
                addr,
                cfg_phys: narf_memory::PhysAddr::new(0),
            },
        }
    }

    static FALLBACK_ATTEMPTED: core::sync::atomic::AtomicBool =
        core::sync::atomic::AtomicBool::new(false);

    fn fallback_probe(
        _device: narf_bus::BusDevice,
        _cap: narf_capabilities::Cap<narf_bus::BusDeviceCap, narf_capabilities::Write>,
    ) -> Result<(), narf_bus::ProbeError> {
        FALLBACK_ATTEMPTED.store(true, core::sync::atomic::Ordering::SeqCst);
        Ok(())
    }

    struct RegistryRestore(alloc::vec::Vec<narf_bus::BusDevice>);

    impl Drop for RegistryRestore {
        fn drop(&mut self) {
            narf_bus::registry::install(core::mem::take(&mut self.0));
        }
    }

    fn smoke_enic_probe_refuses_and_falls_through() -> TestResult {
        use core::sync::atomic::Ordering;
        use narf_bus::driver_match::__reset_for_test;
        use narf_bus::{bootstrap_registry_authority, bound_pci_devices, probe_all_pci};

        let _restore = RegistryRestore(narf_bus::snapshot());
        __reset_for_test();
        register_pci_driver();
        narf_bus::registry::install(alloc::vec![fake_device()]);
        let authority = bootstrap_registry_authority();

        // Phase A: only the refusal is registered — the device must
        // stay unbound (never presented as a working NIC).
        let bound = match probe_all_pci(&authority) {
            Ok(n) => n,
            Err(_) => return TestResult::Fail("probe_all lost the bootstrap authority"),
        };
        if bound != 0 || bound_pci_devices() != 0 {
            return TestResult::Fail("enic bound a device it must refuse");
        }

        // Phase B: a second claimant at the same specificity,
        // registered after enic — the refused device must fall
        // through to it. Any error other than `NotForThisDriver`
        // would end the walk and this bind would never happen.
        FALLBACK_ATTEMPTED.store(false, Ordering::SeqCst);
        narf_bus::register_pci_driver(narf_bus::PciMatch {
            name: "enic-fallback-test",
            kind: narf_bus::MatchKind::VendorDevice {
                vendor: ENIC_PCI_VENDOR,
                device: ENIC_PCI_DEVICE_VIC,
            },
            probe: fallback_probe,
        });
        let bound = match probe_all_pci(&authority) {
            Ok(n) => n,
            Err(_) => {
                return TestResult::Fail("probe_all lost the bootstrap authority (fall-through)");
            }
        };
        if bound != 1 {
            return TestResult::Fail("refused device did not fall through to the next claimant");
        }
        if !FALLBACK_ATTEMPTED.load(Ordering::SeqCst) {
            return TestResult::Fail("fallback claimant was never attempted after enic declined");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/net/enic",
        smoke_enic_probe_refuses_and_falls_through
    );
}

/// enic packet-filter decision: directed unicast plus multicast entries
/// must fit the filter table, promiscuous mode wins over all-multicast, and
/// all-multicast wins over directed filtering, matching the order the
/// bring-up planner programs PACKET_FILTER.
#[allow(dead_code)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EnicPacketFilterInput {
    /// promiscuous.
    pub promiscuous: bool,
    /// all multicast.
    pub all_multicast: bool,
    /// unicast entries.
    pub unicast_entries: u32,
    /// multicast entries.
    pub multicast_entries: u32,
    /// filter capacity.
    pub filter_capacity: u32,
}

/// Outcome of the packet-filter programming decision core.
#[allow(dead_code)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EnicPacketFilterDecision {
    /// EnablePromiscuous.
    EnablePromiscuous,
    /// EnableAllMulticast.
    EnableAllMulticast,
    /// EnableDirected.
    EnableDirected,
    /// RefuseCapacity.
    RefuseCapacity,
}

/// Decide the enic packet filter outcome. Rules are ordered: the first
/// matching guard wins, so refusal and deferral states take precedence over
/// the admitting outcome.
#[allow(dead_code)]
pub fn decide_enic_packet_filter(input: EnicPacketFilterInput) -> EnicPacketFilterDecision {
    if input
        .unicast_entries
        .saturating_add(input.multicast_entries)
        > input.filter_capacity
    {
        return EnicPacketFilterDecision::RefuseCapacity;
    }
    if input.promiscuous {
        return EnicPacketFilterDecision::EnablePromiscuous;
    }
    if input.all_multicast {
        return EnicPacketFilterDecision::EnableAllMulticast;
    }
    EnicPacketFilterDecision::EnableDirected
}

/// Stable numeric code for logging and fixture comparison.
#[allow(dead_code)]
pub fn enic_packet_filter_decision_code(decision: EnicPacketFilterDecision) -> u32 {
    match decision {
        EnicPacketFilterDecision::EnablePromiscuous => 0,
        EnicPacketFilterDecision::EnableAllMulticast => 1,
        EnicPacketFilterDecision::EnableDirected => 2,
        EnicPacketFilterDecision::RefuseCapacity => 3,
    }
}

/// Whether the decision refuses the request outright.
#[allow(dead_code)]
pub fn enic_packet_filter_is_refusal(decision: EnicPacketFilterDecision) -> bool {
    matches!(decision, EnicPacketFilterDecision::RefuseCapacity)
}

#[cfg(feature = "kernel-test")]
mod enic_packet_filter_wave3700_tests {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    fn smoke_enic_packet_filter_wave3700() -> TestResult {
        if decide_enic_packet_filter(EnicPacketFilterInput {
            promiscuous: true,
            all_multicast: true,
            unicast_entries: 10,
            multicast_entries: 10,
            filter_capacity: 16,
        }) != EnicPacketFilterDecision::RefuseCapacity
        {
            return TestResult::Fail("enic-packet-filter decision wrong");
        }
        if decide_enic_packet_filter(EnicPacketFilterInput {
            promiscuous: true,
            all_multicast: true,
            unicast_entries: 1,
            multicast_entries: 1,
            filter_capacity: 16,
        }) != EnicPacketFilterDecision::EnablePromiscuous
        {
            return TestResult::Fail("enic-packet-filter decision wrong");
        }
        if decide_enic_packet_filter(EnicPacketFilterInput {
            promiscuous: false,
            all_multicast: true,
            unicast_entries: 1,
            multicast_entries: 1,
            filter_capacity: 16,
        }) != EnicPacketFilterDecision::EnableAllMulticast
        {
            return TestResult::Fail("enic-packet-filter decision wrong");
        }
        if decide_enic_packet_filter(EnicPacketFilterInput {
            promiscuous: false,
            all_multicast: false,
            unicast_entries: 1,
            multicast_entries: 2,
            filter_capacity: 16,
        }) != EnicPacketFilterDecision::EnableDirected
        {
            return TestResult::Fail("enic-packet-filter decision wrong");
        }
        if enic_packet_filter_decision_code(EnicPacketFilterDecision::EnablePromiscuous) != 0 {
            return TestResult::Fail("enic-packet-filter decision code wrong");
        }
        if !enic_packet_filter_is_refusal(EnicPacketFilterDecision::RefuseCapacity) {
            return TestResult::Fail("enic-packet-filter refusal class wrong");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/net/enic/src", smoke_enic_packet_filter_wave3700);
}
