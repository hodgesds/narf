// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Inherited-state reset audit and probe policy (#4268).
//!
//! Enumeration parks inherited bus mastering and MSI/MSI-X/PME
//! delivery (#4158), but parking is not a reset: a function the
//! previous kernel (Linux, across kexec) left armed may still
//! hold programmed rings, queues and firmware state. No driver
//! may adopt that state. For the reset-first classes — storage
//! (0x01), network (0x02), display (0x03) — a function observed
//! armed at enumeration after a kexec may only be probed by a driver
//! with a reset declaration:
//!
//! * [`ResetDeclaration::DriverResets`] — the driver's probe
//!   resets the function before programming it (NVMe's
//!   controller reset);
//! * [`ResetDeclaration::BusResetRequired`] — the bus runs
//!   `pci_reset_function` (FLR/AF-FLR/PM/bus, in method order)
//!   and re-parks mastering/interrupts before probe;
//! * [`ResetDeclaration::NoDma`] — the driver never enables
//!   mastering, so inherited rings cannot be adopted.
//!
//! An undeclared driver is refused for that function (the next
//! candidate is tried). The same gate applies on re-probe: the
//! armed evidence is retained, so a detach/rebind cycle cannot
//! launder inherited state into an adopt-by-accident probe.
//!
//! On a firmware boot ([`narf_boot::after_kexec`] is false) the gate
//! only records. Firmware may leave bus mastering on, as for a disk
//! controller that it read the kernel from, but no kernel programmed the
//! function, parking has stopped its DMA, and the PCI core in Linux
//! resets nothing before a probe. So every driver probes as it did
//! before the gate.
//!
//! Every enumerated PCIe function gets an [`AuditRecord`]:
//! inherited armed state, park result, DMA-drain verdict
//! (PCIe Transactions Pending after mastering clears), the
//! binding driver and its declaration, probe count and the
//! policy verdict. [`audit_snapshot`] / [`audit_counts`] expose
//! it for diagnostics and the kexec quiesce path.

use alloc::vec::Vec;

use narf_lib::sync::IrqSafeSpinLock;

use crate::addr::BusAddr;
use crate::device::BusDevice;

/// A driver's reset posture toward inherited device state.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum ResetDeclaration {
    /// Probe resets the function before programming it.
    DriverResets,
    /// Bus must reset the function before probe.
    BusResetRequired,
    /// Driver never enables bus mastering.
    NoDma,
}

/// In-flight DMA drain evidence after mastering was parked.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum DrainVerdict {
    /// Not checked (clean boot, or park failed first).
    NotChecked,
    /// Transactions Pending read clear.
    Drained,
    /// Transactions Pending still set at the poll bound.
    PendingTimeout,
    /// No PCIe capability: drain cannot be observed this way.
    NotPcie,
}

/// Policy verdict recorded for a function.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum AuditVerdict {
    /// Nothing inherited armed; nothing to decide yet.
    Clean,
    /// Armed, probed by a reset-first declared driver.
    ResetFirstDeclared,
    /// Armed, bus reset performed before probe.
    BusResetDone,
    /// Armed, undeclared driver refused.
    RefusedUndeclared,
    /// Armed, drain never completed; probe refused.
    RefusedDrain,
    /// Clean boot, probed by an undeclared driver.
    UndeclaredCleanBoot,
    /// Armed, but no kernel handed over: probed as it is.
    FirmwareArmed,
}

/// One function's audit record.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct AuditRecord {
    pub addr: BusAddr,
    pub class: u32,
    /// Bus mastering was set when first observed (and parked).
    pub inherited_mastering: bool,
    /// MSI/MSI-X/PME delivery was armed when first observed.
    pub inherited_interrupts: bool,
    /// Parking read back clear.
    pub parked: bool,
    pub drain: DrainVerdict,
    pub driver: Option<&'static str>,
    pub declaration: Option<ResetDeclaration>,
    pub probes: u32,
    pub verdict: AuditVerdict,
}

impl AuditRecord {
    /// Anything inherited armed.
    pub fn armed(&self) -> bool {
        self.inherited_mastering || self.inherited_interrupts
    }
}

/// Reset-first base classes: storage, network, display.
pub fn reset_first_class(class: u32) -> bool {
    matches!((class >> 16) & 0xff, 0x01..=0x03)
}

static DECLARATIONS: IrqSafeSpinLock<
    narf_lib::tcb_arena::TcbVec<(&'static str, ResetDeclaration)>,
> = IrqSafeSpinLock::new(narf_lib::tcb_arena::TcbVec::new());
static RECORDS: IrqSafeSpinLock<narf_lib::tcb_arena::TcbVec<AuditRecord>> =
    IrqSafeSpinLock::new(narf_lib::tcb_arena::TcbVec::new());

/// Audited in-tree declarations. NVMe resets its controller in
/// probe (`CC.EN` cycle, reset hooks registered alongside);
/// GPU and wifi/wired drivers get a bus reset before probe on
/// an armed function rather than a claim about their internals —
/// a driver that resets itself can override with
/// [`register_reset_declaration`].
const BUILTIN: &[(&str, ResetDeclaration)] = &[
    ("nvme", ResetDeclaration::DriverResets),
    ("nvme-class", ResetDeclaration::DriverResets),
    ("amdgpu", ResetDeclaration::BusResetRequired),
    ("amdgpu-class", ResetDeclaration::BusResetRequired),
    ("intel_gpu", ResetDeclaration::BusResetRequired),
    ("nvidia", ResetDeclaration::BusResetRequired),
    ("nvidia-class", ResetDeclaration::BusResetRequired),
    ("ath9k", ResetDeclaration::BusResetRequired),
    ("ath10k", ResetDeclaration::BusResetRequired),
    ("ath11k", ResetDeclaration::BusResetRequired),
    ("ath12k", ResetDeclaration::BusResetRequired),
    ("atheros", ResetDeclaration::BusResetRequired),
    ("iwlwifi", ResetDeclaration::BusResetRequired),
    ("mt76", ResetDeclaration::BusResetRequired),
    ("rtw", ResetDeclaration::BusResetRequired),
    ("brcm", ResetDeclaration::BusResetRequired),
    ("e1000", ResetDeclaration::BusResetRequired),
    ("igb", ResetDeclaration::BusResetRequired),
    ("igc", ResetDeclaration::BusResetRequired),
    ("ixgbe", ResetDeclaration::BusResetRequired),
    ("i40e", ResetDeclaration::BusResetRequired),
    ("bnxt", ResetDeclaration::BusResetRequired),
    ("cxgb4", ResetDeclaration::BusResetRequired),
    ("enic", ResetDeclaration::BusResetRequired),
    ("mlx4", ResetDeclaration::BusResetRequired),
    ("mlx5", ResetDeclaration::BusResetRequired),
    ("aqc1xx", ResetDeclaration::BusResetRequired),
];

/// Register (or replace) driver `name`'s reset declaration.
pub fn register_reset_declaration(name: &'static str, declaration: ResetDeclaration) {
    let mut g = DECLARATIONS.lock();
    if let Some(pos) = g.iter().position(|e| e.0 == name) {
        g[pos] = (name, declaration);
    } else {
        g.push((name, declaration));
    }
}

/// Driver `name`'s declaration: registered first, then builtin.
pub fn declaration_of(name: &str) -> Option<ResetDeclaration> {
    if let Some(d) = DECLARATIONS
        .lock()
        .iter()
        .find(|e| e.0 == name)
        .map(|e| e.1)
    {
        return Some(d);
    }
    BUILTIN.iter().find(|e| e.0 == name).map(|e| e.1)
}

/// Record enumeration-time inherited state. First observation
/// wins for armed evidence (a later re-park of a clean function
/// must not erase it); park success accumulates.
pub fn record_inherited(
    device: &BusDevice,
    mastering_was_armed: bool,
    interrupts_were_armed: bool,
    parked: bool,
    drain: DrainVerdict,
) {
    let mut g = RECORDS.lock();
    if let Some(r) = g.iter_mut().find(|r| r.addr == device.addr) {
        r.inherited_mastering |= mastering_was_armed;
        r.inherited_interrupts |= interrupts_were_armed;
        r.parked = parked;
        if drain != DrainVerdict::NotChecked {
            r.drain = drain;
        }
        return;
    }
    g.push(AuditRecord {
        addr: device.addr,
        class: device.id.class,
        inherited_mastering: mastering_was_armed,
        inherited_interrupts: interrupts_were_armed,
        parked,
        drain,
        driver: None,
        declaration: None,
        probes: 0,
        verdict: AuditVerdict::Clean,
    });
}

/// The audit record for `addr`, if the function was enumerated.
pub fn record_of(addr: BusAddr) -> Option<AuditRecord> {
    RECORDS.lock().iter().find(|r| r.addr == addr).copied()
}

/// All audit records, enumeration order.
pub fn audit_snapshot() -> Vec<AuditRecord> {
    narf_lib::sync::tcb_vec_snapshot_pre_reserved(&RECORDS)
}

/// `(total, armed, refused)` audit counts for diagnostics.
pub fn audit_counts() -> (usize, usize, usize) {
    let g = RECORDS.lock();
    let armed = g.iter().filter(|r| r.armed()).count();
    let refused = g
        .iter()
        .filter(|r| {
            matches!(
                r.verdict,
                AuditVerdict::RefusedUndeclared | AuditVerdict::RefusedDrain
            )
        })
        .count();
    (g.len(), armed, refused)
}

/// What `probe_all` must do before probing `device` with
/// driver `name`.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum GateDecision {
    /// Probe may proceed.
    Allow,
    /// Bus resets (and re-parks) first, then probe may proceed.
    AllowAfterBusReset,
    /// Undeclared driver on an armed reset-first function, or
    /// drain never completed: do not probe with this driver.
    Refuse,
}

/// The probe gate (#4268). Pure policy over the audit record;
/// records the verdict and the would-be driver.
pub fn probe_gate(device: &BusDevice, name: &'static str) -> GateDecision {
    gate(device, name, narf_boot::after_kexec())
}

/// [`probe_gate`], told whether another kernel handed over.
fn gate(device: &BusDevice, name: &'static str, after_kexec: bool) -> GateDecision {
    let declaration = declaration_of(name);
    let mut g = RECORDS.lock();
    let Some(r) = g.iter_mut().find(|r| r.addr == device.addr) else {
        // Never enumerated through the parking path (synthetic /
        // test devices): no inherited evidence, probe as before.
        return GateDecision::Allow;
    };
    if !after_kexec || !r.armed() || !reset_first_class(r.class) {
        if !r.armed() {
            if declaration.is_none() {
                r.verdict = AuditVerdict::UndeclaredCleanBoot;
            }
        } else if !after_kexec {
            r.verdict = AuditVerdict::FirmwareArmed;
        }
        r.driver = Some(name);
        r.declaration = declaration;
        return GateDecision::Allow;
    }
    if r.drain == DrainVerdict::PendingTimeout {
        r.verdict = AuditVerdict::RefusedDrain;
        return GateDecision::Refuse;
    }
    match declaration {
        Some(ResetDeclaration::DriverResets) | Some(ResetDeclaration::NoDma) => {
            r.verdict = AuditVerdict::ResetFirstDeclared;
            r.driver = Some(name);
            r.declaration = declaration;
            GateDecision::Allow
        }
        Some(ResetDeclaration::BusResetRequired) => {
            r.driver = Some(name);
            r.declaration = declaration;
            GateDecision::AllowAfterBusReset
        }
        None => {
            r.verdict = AuditVerdict::RefusedUndeclared;
            GateDecision::Refuse
        }
    }
}

/// Record that the bus reset for `addr` completed (or failed).
pub fn note_bus_reset(addr: BusAddr, ok: bool) {
    let mut g = RECORDS.lock();
    if let Some(r) = g.iter_mut().find(|r| r.addr == addr) {
        r.verdict = if ok {
            AuditVerdict::BusResetDone
        } else {
            AuditVerdict::RefusedUndeclared
        };
        if ok {
            // Reset + re-park: inherited state is gone, but the
            // armed evidence stays for re-probe policy.
            r.parked = true;
            r.drain = DrainVerdict::Drained;
        }
    }
}

/// Record a completed probe attempt (bind or failure).
pub fn note_probe(addr: BusAddr) {
    let mut g = RECORDS.lock();
    if let Some(r) = g.iter_mut().find(|r| r.addr == addr) {
        r.probes = r.probes.saturating_add(1);
    }
}

#[cfg(feature = "kernel-test")]
mod tests {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    fn device(dev: u8, class: u32) -> BusDevice {
        let addr = crate::addr::PcieAddr::new(0x7f47, 0, dev, 0);
        BusDevice {
            addr: BusAddr::Pcie(addr),
            id: crate::device::DeviceId {
                vendor: 0x1234,
                device: 0x5678,
                class,
                subsystem_vendor: 0,
                subsystem_id: 0,
            },
            kind: crate::BusKind::Pcie {
                addr,
                cfg_phys: narf_memory::PhysAddr::new(0),
            },
        }
    }

    fn audit_gate_policy() -> TestResult {
        // Armed display function: undeclared refused, declared
        // bus-reset allowed-after-reset, driver-resets allowed.
        let gpu = device(1, 0x03_00_00);
        record_inherited(&gpu, true, true, true, DrainVerdict::Drained);
        if gate(&gpu, "audit-undeclared", true) != GateDecision::Refuse {
            return TestResult::Fail("undeclared armed GPU not refused");
        }
        if record_of(gpu.addr).map(|r| r.verdict) != Some(AuditVerdict::RefusedUndeclared) {
            return TestResult::Fail("refusal verdict not recorded");
        }
        if gate(&gpu, "amdgpu", true) != GateDecision::AllowAfterBusReset {
            return TestResult::Fail("amdgpu not bus-reset gated");
        }
        note_bus_reset(gpu.addr, true);
        if record_of(gpu.addr).map(|r| r.verdict) != Some(AuditVerdict::BusResetDone) {
            return TestResult::Fail("bus reset verdict not recorded");
        }
        // Re-probe: armed evidence retained, gate still applies.
        if gate(&gpu, "audit-undeclared", true) != GateDecision::Refuse {
            return TestResult::Fail("re-probe gate laundered armed state");
        }
        // Armed NVMe: driver-resets declaration allows.
        let nvme = device(2, 0x01_08_02);
        record_inherited(&nvme, true, false, true, DrainVerdict::Drained);
        if gate(&nvme, "nvme-class", true) != GateDecision::Allow {
            return TestResult::Fail("nvme-class not allowed");
        }
        // Clean network function: undeclared probes, recorded.
        let nic = device(3, 0x02_00_00);
        record_inherited(&nic, false, false, true, DrainVerdict::NotChecked);
        if gate(&nic, "audit-undeclared", true) != GateDecision::Allow {
            return TestResult::Fail("clean boot undeclared refused");
        }
        if record_of(nic.addr).map(|r| r.verdict) != Some(AuditVerdict::UndeclaredCleanBoot) {
            return TestResult::Fail("clean undeclared verdict missing");
        }
        // Drain timeout refuses even a declared driver.
        let stuck = device(4, 0x02_80_00);
        record_inherited(&stuck, true, false, true, DrainVerdict::PendingTimeout);
        if gate(&stuck, "ath11k", true) != GateDecision::Refuse {
            return TestResult::Fail("drain timeout not refused");
        }
        // Non-reset-first class armed: allowed, still audited.
        let other = device(5, 0x0c_03_30);
        record_inherited(&other, true, true, true, DrainVerdict::Drained);
        if gate(&other, "audit-undeclared", true) != GateDecision::Allow {
            return TestResult::Fail("non-reset class refused");
        }
        // A firmware boot: the same armed functions probe without a
        // reset, whatever the driver declares and the drain says.
        for (function, name) in [
            (&gpu, "audit-undeclared"),
            (&gpu, "amdgpu"),
            (&stuck, "audit-undeclared"),
        ] {
            if gate(function, name, false) != GateDecision::Allow {
                return TestResult::Fail("firmware-armed function not probed as it is");
            }
            if record_of(function.addr).map(|r| r.verdict) != Some(AuditVerdict::FirmwareArmed) {
                return TestResult::Fail("firmware-armed verdict not recorded");
            }
        }
        // The refusal below is counted from the kexec verdict.
        if gate(&gpu, "audit-undeclared", true) != GateDecision::Refuse {
            return TestResult::Fail("armed GPU not refused after kexec");
        }
        let (total, armed, refused) = audit_counts();
        if total < 5 || armed < 4 || refused < 1 {
            return TestResult::Fail("audit counts wrong");
        }
        TestResult::Pass
    }
    kernel_test_in!("bus", audit_gate_policy);
}
