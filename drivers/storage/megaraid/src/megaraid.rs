// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Broadcom/LSI MegaRAID SAS driver — NOT YET IMPLEMENTED.
//!
//! Interim state (issue #935): no megaraid HBA support exists in this
//! crate. `probe` declines every device with
//! `ProbeError::NotForThisDriver` without touching the hardware, so
//! the bus dispatcher (bus spec §9.3) offers the device to the next
//! claimant instead of counting it bound. Previously this crate
//! registered no PCI match at all while
//! its header claimed it exposed logical volumes and its boot log
//! claimed the driver was registered — a masking stub.
//!
//! The full #935 endpoint (real implementations, or clearly-labelled
//! absence, for MPT3SAS, MegaRAID and SmartPQI) is a separate lane;
//! this crate stays a labelled absence until then. This mirrors the
//! MPT3SAS interim state already on main.
//!
//! References: `linux/drivers/scsi/megaraid/`

use narf_bus::{BusDevice, BusDeviceCap};
use narf_capabilities::{Cap, Write};

/// LSI Logic PCI vendor ID.
pub const MEGARAID_PCI_VENDOR: u16 = 0x1000;
/// MegaRAID SAS device ID (the primary id the module build registers).
pub const MEGARAID_PCI_DEVICE: u16 = 0x005B;

/// The refusal `probe` returns for every device. Split out so the
/// fixture can pin it without minting a device cap: declining with
/// `NotForThisDriver` returns the device to the candidate list
/// (bus spec §9.3); any other error would end the attempts for it.
const fn refusal() -> narf_bus::ProbeError {
    narf_bus::ProbeError::NotForThisDriver
}

/// Decline the device without touching it.
///
/// NOT IMPLEMENTED (issue #935): no queue setup, no logical-volume
/// enumeration, no block device. Deliberately no BAR mapping and no
/// MMIO here: a probe that touches hardware it will not drive is
/// worse than absent.
pub fn probe(
    _device: BusDevice,
    _cap: Cap<BusDeviceCap, Write>,
) -> Result<(), narf_bus::ProbeError> {
    Err(refusal())
}

pub fn register_pci_driver() {
    narf_bus::register_pci_driver(narf_bus::PciMatch {
        name: "megaraid",
        kind: narf_bus::MatchKind::VendorDevice {
            vendor: MEGARAID_PCI_VENDOR,
            device: MEGARAID_PCI_DEVICE,
        },
        probe,
    });
}

#[cfg(any(test, feature = "kernel-test"))]
mod tests {
    use narf_kernel_test::{kernel_test_in, TestResult};

    use super::*;

    fn smoke_megaraid_probe_declines_without_binding() -> TestResult {
        if MEGARAID_PCI_VENDOR != 0x1000 || MEGARAID_PCI_DEVICE != 0x005B {
            return TestResult::Fail("megaraid PCI id drift");
        }
        if !matches!(refusal(), narf_bus::ProbeError::NotForThisDriver) {
            return TestResult::Fail("megaraid probe must decline with NotForThisDriver");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/storage/megaraid",
        smoke_megaraid_probe_declines_without_binding
    );
}

/// MFI DCMD admission core for the RAID remainder: firmware must be ready,
/// the command queue must have a free slot, a zero opcode is refused, and a
/// controller with no logical drives reports that state instead of issuing
/// enumeration commands into the void.
#[allow(dead_code)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MegaraidDcmdGateInput {
    /// fw ready.
    pub fw_ready: bool,
    /// opcode.
    pub opcode: u32,
    /// queue depth.
    pub queue_depth: u32,
    /// outstanding.
    pub outstanding: u32,
    /// logical drives.
    pub logical_drives: u32,
}

/// Outcome of the DCMD issue admission decision core.
#[allow(dead_code)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MegaraidDcmdGateDecision {
    /// IssueDcmd.
    IssueDcmd,
    /// DeferFirmware.
    DeferFirmware,
    /// DeferQueue.
    DeferQueue,
    /// NoLogicalDrives.
    NoLogicalDrives,
    /// RefuseOpcode.
    RefuseOpcode,
}

/// Decide the megaraid dcmd gate outcome. Rules are ordered: the first
/// matching guard wins, so refusal and deferral states take precedence over
/// the admitting outcome.
#[allow(dead_code)]
pub fn decide_megaraid_dcmd_gate(input: MegaraidDcmdGateInput) -> MegaraidDcmdGateDecision {
    if !input.fw_ready {
        return MegaraidDcmdGateDecision::DeferFirmware;
    }
    if input.opcode == 0 {
        return MegaraidDcmdGateDecision::RefuseOpcode;
    }
    if input.outstanding >= input.queue_depth {
        return MegaraidDcmdGateDecision::DeferQueue;
    }
    if input.logical_drives == 0 {
        return MegaraidDcmdGateDecision::NoLogicalDrives;
    }
    MegaraidDcmdGateDecision::IssueDcmd
}

/// Stable numeric code for logging and fixture comparison.
#[allow(dead_code)]
pub fn megaraid_dcmd_gate_decision_code(decision: MegaraidDcmdGateDecision) -> u32 {
    match decision {
        MegaraidDcmdGateDecision::IssueDcmd => 0,
        MegaraidDcmdGateDecision::DeferFirmware => 1,
        MegaraidDcmdGateDecision::DeferQueue => 2,
        MegaraidDcmdGateDecision::NoLogicalDrives => 3,
        MegaraidDcmdGateDecision::RefuseOpcode => 4,
    }
}

/// Whether the decision refuses the request outright.
#[allow(dead_code)]
pub fn megaraid_dcmd_gate_is_refusal(decision: MegaraidDcmdGateDecision) -> bool {
    matches!(decision, MegaraidDcmdGateDecision::RefuseOpcode)
}

#[cfg(feature = "kernel-test")]
mod megaraid_dcmd_gate_wave3700_tests {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    fn smoke_megaraid_dcmd_gate_wave3700() -> TestResult {
        if decide_megaraid_dcmd_gate(MegaraidDcmdGateInput {
            fw_ready: false,
            opcode: 1,
            queue_depth: 16,
            outstanding: 0,
            logical_drives: 1,
        }) != MegaraidDcmdGateDecision::DeferFirmware
        {
            return TestResult::Fail("megaraid-dcmd-gate decision wrong");
        }
        if decide_megaraid_dcmd_gate(MegaraidDcmdGateInput {
            fw_ready: true,
            opcode: 0,
            queue_depth: 16,
            outstanding: 0,
            logical_drives: 1,
        }) != MegaraidDcmdGateDecision::RefuseOpcode
        {
            return TestResult::Fail("megaraid-dcmd-gate decision wrong");
        }
        if decide_megaraid_dcmd_gate(MegaraidDcmdGateInput {
            fw_ready: true,
            opcode: 1,
            queue_depth: 16,
            outstanding: 16,
            logical_drives: 1,
        }) != MegaraidDcmdGateDecision::DeferQueue
        {
            return TestResult::Fail("megaraid-dcmd-gate decision wrong");
        }
        if decide_megaraid_dcmd_gate(MegaraidDcmdGateInput {
            fw_ready: true,
            opcode: 1,
            queue_depth: 16,
            outstanding: 0,
            logical_drives: 0,
        }) != MegaraidDcmdGateDecision::NoLogicalDrives
        {
            return TestResult::Fail("megaraid-dcmd-gate decision wrong");
        }
        if decide_megaraid_dcmd_gate(MegaraidDcmdGateInput {
            fw_ready: true,
            opcode: 1,
            queue_depth: 16,
            outstanding: 0,
            logical_drives: 2,
        }) != MegaraidDcmdGateDecision::IssueDcmd
        {
            return TestResult::Fail("megaraid-dcmd-gate decision wrong");
        }
        if megaraid_dcmd_gate_decision_code(MegaraidDcmdGateDecision::IssueDcmd) != 0 {
            return TestResult::Fail("megaraid-dcmd-gate decision code wrong");
        }
        if !megaraid_dcmd_gate_is_refusal(MegaraidDcmdGateDecision::RefuseOpcode) {
            return TestResult::Fail("megaraid-dcmd-gate refusal class wrong");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/storage/megaraid/src",
        smoke_megaraid_dcmd_gate_wave3700
    );
}
