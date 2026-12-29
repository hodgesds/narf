// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Where the errors of an AER interrupt come from: what the root port said when
//! it came, and which functions below the port have an error on record.
//!
//! A root port notes the requester of the first error only, until its status is
//! cleared. So the interrupt handler takes both registers off the port at once
//! and leaves the rest to the worker of [`crate::pcie_port`], as Linux's
//! `aer_irq` does with its `aer_fifo` (`drivers/pci/pcie/aer.c`). Of errors that
//! came together the port says just that there were more. Whose they are is in
//! the registers of the functions (`find_source_device`).

use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};

use narf_lib::sync::IrqSafeSpinLock;

use crate::pci_cfg::{self, exp, port_type};
use crate::pcie_aer::{find_aer_cap_offset, regs, root_sts, source_id_to_addr};
use crate::{BusAddr, BusDevice, BusKind};

/// Interrupts that the worker has not looked at yet (Linux
/// `AER_ERROR_SOURCES_MAX`).
const DEPTH: usize = 128;

/// `AER_ERR_STATUS_MASK`: the port received an error.
const RECEIVED: u32 = root_sts::ERR_COR_RECEIVED
    | root_sts::MULTIPLE_ERR_COR_RECEIVED
    | root_sts::ERR_FATAL_NONFATAL_RECEIVED
    | root_sts::MULTIPLE_ERR_FATAL_NONFATAL_RECEIVED;

/// `PCI_EXP_AER_FLAGS`: the function reports errors of one kind or another.
const REPORTS: u16 = 0x000f;

/// Errors lost because the worker was too many interrupts behind.
pub static AER_SOURCES_LOST_COUNT: AtomicU64 = AtomicU64::new(0);

/// What a root port said about an error (Linux `struct aer_err_source`).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) struct ErrorSource {
    pub(crate) root: BusAddr,
    /// Root Error Status.
    pub(crate) status: u32,
    /// Error Source Identification.
    pub(crate) id: u32,
}

/// The errors taken off the root ports, the oldest first.
struct Sources(IrqSafeSpinLock<Waiting>);

struct Waiting {
    ring: [Option<ErrorSource>; DEPTH],
    first: usize,
    count: usize,
}

static SOURCES: Sources = Sources::new();

impl Sources {
    const fn new() -> Self {
        Self(IrqSafeSpinLock::new(Waiting {
            ring: [None; DEPTH],
            first: 0,
            count: 0,
        }))
    }

    /// Note what `take` reads and clears, if there is anything. Locked for all of
    /// it: the interrupt handler and the worker may look at one port at the same
    /// time, and only one of them is to have its error.
    fn note(&self, take: impl FnOnce() -> Option<ErrorSource>) {
        let mut waiting = self.0.lock();
        let Some(source) = take() else {
            return;
        };
        if waiting.count == DEPTH {
            AER_SOURCES_LOST_COUNT.fetch_add(1, Ordering::Relaxed);
            return;
        }
        let end = (waiting.first + waiting.count) % DEPTH;
        waiting.ring[end] = Some(source);
        waiting.count += 1;
    }

    fn next(&self) -> Option<ErrorSource> {
        let mut waiting = self.0.lock();
        waiting.count = waiting.count.checked_sub(1)?;
        let first = waiting.first;
        waiting.first = (first + 1) % DEPTH;
        waiting.ring[first].take()
    }
}

/// Take the errors of the root port `root` off its registers, so that it has room
/// for the next. `aer` is where its AER capability is. For the interrupt handler
/// too.
pub(crate) fn latch(root: &BusDevice, aer: u16) {
    let register = |offset: usize| u64::from(aer) + offset as u64;
    SOURCES.note(|| {
        let status = pci_cfg::read32(root, register(regs::ROOT_ERROR_STATUS))?;
        // All ones is a port that does not answer.
        if status & RECEIVED == 0 || status == u32::MAX {
            return None;
        }
        let id = pci_cfg::read32(root, register(regs::ERROR_SOURCE_IDENTIFICATION))?;
        pci_cfg::write32(root, register(regs::ROOT_ERROR_STATUS), status);
        Some(ErrorSource {
            root: root.addr,
            status,
            id,
        })
    });
}

/// The oldest error nobody has dealt with yet.
pub(crate) fn next() -> Option<ErrorSource> {
    SOURCES.next()
}

/// Where the AER capability of `device` is.
pub(crate) fn capability(device: &BusDevice) -> Option<u16> {
    let BusKind::Pcie { cfg_phys, .. } = device.kind else {
        return None;
    };
    // Only a window that the ECAM map has is walked.
    crate::ecam::ptr_for(cfg_phys, 0x100)?;
    // SAFETY: the mapped window of an enumerated function; the walk is bounded.
    unsafe { find_aer_cap_offset(cfg_phys.raw()) }
}

/// Whether `device` has an error on record that it does not mask.
fn recorded(device: &BusDevice, correctable: bool) -> bool {
    let Some(aer) = capability(device) else {
        return false;
    };
    let (status, mask) = if correctable {
        (regs::CORRECTABLE_ERROR_STATUS, regs::CORRECTABLE_ERROR_MASK)
    } else {
        (
            regs::UNCORRECTABLE_ERROR_STATUS,
            regs::UNCORRECTABLE_ERROR_MASK,
        )
    };
    let read = |offset: usize| pci_cfg::read32(device, u64::from(aer) + offset as u64);
    match (read(status), read(mask)) {
        (Some(status), Some(mask)) => status != u32::MAX && status & !mask != 0,
        _ => false,
    }
}

/// `is_error_source`: whether a function is one that an error came from. The port
/// named the requester `id`, which `is_named` says is this one, and had more
/// than one error if `several`. `on_record` looks at the function itself.
fn is_source(id: u16, is_named: bool, several: bool, on_record: impl FnOnce() -> bool) -> bool {
    // Some ports lose the bus number, so 0 tells nothing.
    if id >> 8 != 0 {
        if is_named {
            return true;
        }
        if !several {
            return false;
        }
    }
    on_record()
}

/// `find_source_device`: the root port or the functions below it that the error
/// came from.
pub(crate) fn find(root: &BusDevice, id: u16, several: bool, correctable: bool) -> Vec<BusDevice> {
    let Some(port) = pci_cfg::pcie_addr(root) else {
        return Vec::new();
    };
    let named = source_id_to_addr(port.segment, id);
    let mut found = Vec::new();
    let below = pci_cfg::subordinates(root);
    for device in core::iter::once(root).chain(&below) {
        let on_record = || {
            let reports = pci_cfg::pcie_read16(device, exp::DEVCTL).unwrap_or(0) & REPORTS != 0;
            reports && recorded(device, correctable)
        };
        if is_source(id, device.addr == named, several, on_record) {
            found.push(*device);
            if !several {
                break;
            }
        }
    }
    found
}

/// Whether there is still something to recover `device` from. The recovery of
/// another function may have dealt with it. As in `aer_get_device_error_info`, a
/// function behind a link that failed is not asked.
pub(crate) fn still_failed(device: &BusDevice, fatal: bool) -> bool {
    let is_port = matches!(
        pci_cfg::pcie_type(device),
        Some(port_type::ROOT_PORT | port_type::DOWNSTREAM | port_type::RC_EC)
    );
    (fatal && !is_port) || recorded(device, false)
}

/// After a recovery, forget the errors of `device` that led to it:
/// `pcie_clear_device_status` and `pci_aer_clear_nonfatal_status`.
pub(crate) fn clear_after_recovery(device: &BusDevice) {
    if let Some(status) = pci_cfg::pcie_read16(device, exp::DEVSTA) {
        pci_cfg::pcie_write16(device, exp::DEVSTA, status);
    }
    let Some(aer) = capability(device) else {
        return;
    };
    let register = |offset: usize| u64::from(aer) + offset as u64;
    let status = pci_cfg::read32(device, register(regs::UNCORRECTABLE_ERROR_STATUS));
    let severity = pci_cfg::read32(device, register(regs::UNCORRECTABLE_ERROR_SEVERITY));
    if let (Some(status), Some(severity)) = (status, severity) {
        let nonfatal = status & !severity;
        if status != u32::MAX && nonfatal != 0 {
            pci_cfg::write32(device, register(regs::UNCORRECTABLE_ERROR_STATUS), nonfatal);
        }
    }
}

#[cfg(any(test, feature = "kernel-test"))]
mod tests {
    use narf_kernel_test::{kernel_test_in, TestResult};

    use super::*;

    /// Each error keeps the requester that the port named for it, though the
    /// worker comes later, and one too many is counted and not mixed up.
    fn smoke_aer_errors_wait_for_the_worker() -> TestResult {
        static SOURCES: Sources = Sources::new();
        let error = |id: u32| ErrorSource {
            root: BusAddr::Pcie(crate::PcieAddr::new(0, 0, 1, 0)),
            status: root_sts::ERR_FATAL_NONFATAL_RECEIVED,
            id,
        };
        while SOURCES.next().is_some() {}
        SOURCES.note(|| None);
        if SOURCES.next().is_some() {
            return TestResult::Fail("a port without an error left one");
        }
        // Twice, so that the ring goes round.
        for round in 0..2u32 {
            let lost = AER_SOURCES_LOST_COUNT.load(Ordering::Relaxed);
            for id in 0..DEPTH as u32 - 1 {
                SOURCES.note(|| Some(error((round << 16) | id)));
            }
            for id in 0..DEPTH as u32 - 1 {
                if SOURCES.next() != Some(error((round << 16) | id)) {
                    return TestResult::Fail("an error lost its requester or its turn");
                }
            }
            for id in 0..DEPTH as u32 + 1 {
                SOURCES.note(|| Some(error(id)));
            }
            if AER_SOURCES_LOST_COUNT.load(Ordering::Relaxed) != lost + 1 {
                return TestResult::Fail("an error without room was not counted");
            }
            for id in 0..DEPTH as u32 {
                if SOURCES.next() != Some(error(id)) {
                    return TestResult::Fail("an error without room changed another");
                }
            }
        }
        if SOURCES.next().is_some() {
            return TestResult::Fail("an error was left");
        }
        TestResult::Pass
    }
    kernel_test_in!("bus/pcie_aer", smoke_aer_errors_wait_for_the_worker);

    /// One error is the named requester's. Of several, and without a bus number,
    /// the functions' own records count.
    fn smoke_aer_source_selection() -> TestResult {
        let on_record = |yes: bool| move || yes;
        if !is_source(0x0100, true, false, on_record(false))
            || is_source(0x0100, false, false, on_record(true))
        {
            return TestResult::Fail("a single error is the named function's and no other's");
        }
        if !is_source(0x0100, true, true, on_record(false))
            || !is_source(0x0100, false, true, on_record(true))
            || is_source(0x0100, false, true, on_record(false))
        {
            return TestResult::Fail("of several errors each function with one is a source");
        }
        if is_source(0x0008, true, false, on_record(false))
            || !is_source(0x0008, false, false, on_record(true))
        {
            return TestResult::Fail("a requester without a bus number was taken at its word");
        }
        TestResult::Pass
    }
    kernel_test_in!("bus/pcie_aer", smoke_aer_source_selection);
}
