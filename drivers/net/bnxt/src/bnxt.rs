// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Broadcom NetXtreme-C/E (bnxt) Ethernet driver — explicit refusal marker.
//!
//! The datapath is not yet wired to probe (#3949 slice 1 landed the
//! grounded HWRM admission formats in [`crate::wire`]; the mailbox
//! transport is the next slice). There is no TX/RX path yet, so
//! probe declines every device with
//! `ProbeError::NotForThisDriver` *before touching the hardware*, so
//! the device is never presented as bound and stays available to the
//! next claimant in the bus arbitration walk (bus spec §9.3).
//!
//! References: `linux/drivers/net/ethernet/broadcom/bnxt/`

extern crate alloc;

use narf_bus::{BusDevice, BusDeviceCap, ProbeError};
use narf_capabilities::{Cap, Write};

const BNXT_PCI_VENDOR: u16 = 0x14E4;
const BNXT_PCI_DEVICE_BCM57414: u16 = 0x16D7;

/// Probe entry — installed via `bus::register_pci_driver`.
///
/// Explicit refusal until the transport slice lands (#3949): this
/// always declines with
/// `NotForThisDriver`. The dispatcher returns the device to the
/// candidate list and attempts the next-most-specific match. No BAR
/// is mapped and no reset is pulsed — declining must not disturb
/// hardware another driver may later claim.
pub fn probe(_device: BusDevice, _cap: Cap<BusDeviceCap, Write>) -> Result<(), ProbeError> {
    Err(ProbeError::NotForThisDriver)
}

pub fn register_pci_driver() {
    narf_bus::register_pci_driver(narf_bus::PciMatch {
        name: "bnxt",
        kind: narf_bus::MatchKind::VendorDevice {
            vendor: BNXT_PCI_VENDOR,
            device: BNXT_PCI_DEVICE_BCM57414,
        },
        probe,
    });
}

mod tests {
    use narf_kernel_test::{kernel_test_in, TestResult};

    use super::{register_pci_driver, BNXT_PCI_DEVICE_BCM57414, BNXT_PCI_VENDOR};

    fn smoke_bnxt_registers_refusal_match() -> TestResult {
        use narf_bus::driver_match::__reset_for_test;
        use narf_bus::{registered_pci_drivers, MatchKind};
        __reset_for_test();
        register_pci_driver();
        let registered = registered_pci_drivers();
        let matched = registered.iter().any(|m| {
            m.name == "bnxt"
                && matches!(
                    m.kind,
                    MatchKind::VendorDevice { vendor, device }
                        if vendor == BNXT_PCI_VENDOR && device == BNXT_PCI_DEVICE_BCM57414
                )
        });
        if !matched {
            return TestResult::Fail("bnxt did not register its refusal match");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/net/bnxt", smoke_bnxt_registers_refusal_match);

    /// Synthetic device; the config address is never dereferenced —
    /// both probes in the fall-through smoke are pure and allocate
    /// nothing (refusal-only, no datapath in either build).
    fn fake_device() -> narf_bus::BusDevice {
        use narf_bus::{BusAddr, BusDevice, BusKind, DeviceId, PcieAddr};
        let addr = PcieAddr::new(0, 0x7e, 0, 0);
        BusDevice {
            addr: BusAddr::Pcie(addr),
            id: DeviceId {
                vendor: BNXT_PCI_VENDOR,
                device: BNXT_PCI_DEVICE_BCM57414,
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

    fn smoke_bnxt_probe_refuses_and_falls_through() -> TestResult {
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
            return TestResult::Fail("bnxt bound a device it must refuse");
        }

        // Phase B: a second claimant at the same specificity,
        // registered after bnxt — the refused device must fall
        // through to it. Any error other than `NotForThisDriver`
        // would end the walk and this bind would never happen.
        FALLBACK_ATTEMPTED.store(false, Ordering::SeqCst);
        narf_bus::register_pci_driver(narf_bus::PciMatch {
            name: "bnxt-fallback-test",
            kind: narf_bus::MatchKind::VendorDevice {
                vendor: BNXT_PCI_VENDOR,
                device: BNXT_PCI_DEVICE_BCM57414,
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
            return TestResult::Fail("fallback claimant was never attempted after bnxt declined");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/net/bnxt",
        smoke_bnxt_probe_refuses_and_falls_through
    );
}
