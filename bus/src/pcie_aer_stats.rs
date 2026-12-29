// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Per-function AER error statistics (`aer_dev_correctable`,
//! `aer_dev_fatal`, `aer_dev_nonfatal`, `aer_rootport_total_err_*`).
//!
//! Linux: `struct aer_info` counters, `pci_dev_aer_stats_incr`,
//! `pci_rootport_aer_stats_incr`, `aer_stats_dev_attr` /
//! `aer_stats_rootport_attr` and `aer_stats_attrs_are_visible`
//! (`drivers/pci/pcie/aer.c`). The counters exist for every function with
//! an AER capability (`pci_aer_init` allocates `aer_info`); the root-port
//! totals are visible on Root Ports and Root Complex Event Collectors.
//!
//! [`crate::pcie_aer::collect_events`] and [`crate::pcie_aer::service_root_ports`]
//! feed them as they consume latched status.

use alloc::string::String;

use narf_lib::sync::IrqSafeSpinLock;

use crate::addr::BusAddr;
use crate::device::{BusDevice, BusKind};
use crate::pcie_aer::UeSeverity;

/// `AER_MAX_TYPEOF_COR_ERRS`.
const MAX_COR: usize = 16;
/// `AER_MAX_TYPEOF_UNCOR_ERRS`.
const MAX_UNCOR: usize = 32;

/// `aer_correctable_error_string[]`.
const COR_STRINGS: [Option<&str>; MAX_COR] = [
    Some("RxErr"),
    None,
    None,
    None,
    None,
    None,
    Some("BadTLP"),
    Some("BadDLLP"),
    Some("Rollover"),
    None,
    None,
    None,
    Some("Timeout"),
    Some("NonFatalErr"),
    Some("CorrIntErr"),
    Some("HeaderOF"),
];

/// `aer_uncorrectable_error_string[]`.
const UNCOR_STRINGS: [Option<&str>; MAX_UNCOR] = [
    Some("Undefined"),
    None,
    None,
    None,
    Some("DLP"),
    Some("SDES"),
    None,
    None,
    None,
    None,
    None,
    None,
    Some("TLP"),
    Some("FCP"),
    Some("CmpltTO"),
    Some("CmpltAbrt"),
    Some("UnxCmplt"),
    Some("RxOF"),
    Some("MalfTLP"),
    Some("ECRC"),
    Some("UnsupReq"),
    Some("ACSViol"),
    Some("UncorrIntErr"),
    Some("BlockedTLP"),
    Some("AtomicOpBlocked"),
    Some("TLPBlockedErr"),
    Some("PoisonTLPBlocked"),
    Some("DMWrReqBlocked"),
    Some("IDECheck"),
    Some("MisIDETLP"),
    Some("PCRC_CHECK"),
    Some("TLPXlatBlocked"),
];

/// `struct aer_info`'s statistics.
#[derive(Copy, Clone, Debug)]
struct AerInfo {
    dev_cor_errs: [u64; MAX_COR],
    dev_fatal_errs: [u64; MAX_UNCOR],
    dev_nonfatal_errs: [u64; MAX_UNCOR],
    dev_total_cor_errs: u64,
    dev_total_fatal_errs: u64,
    dev_total_nonfatal_errs: u64,
    rootport_total_cor_errs: u64,
    rootport_total_fatal_errs: u64,
    rootport_total_nonfatal_errs: u64,
}

const ZERO: AerInfo = AerInfo {
    dev_cor_errs: [0; MAX_COR],
    dev_fatal_errs: [0; MAX_UNCOR],
    dev_nonfatal_errs: [0; MAX_UNCOR],
    dev_total_cor_errs: 0,
    dev_total_fatal_errs: 0,
    dev_total_nonfatal_errs: 0,
    rootport_total_cor_errs: 0,
    rootport_total_fatal_errs: 0,
    rootport_total_nonfatal_errs: 0,
};

static STATS: IrqSafeSpinLock<narf_lib::tcb_arena::TcbVec<(BusAddr, AerInfo)>> =
    IrqSafeSpinLock::new(narf_lib::tcb_arena::TcbVec::new());

fn with_info(addr: BusAddr, f: impl FnOnce(&mut AerInfo)) {
    let mut g = STATS.lock();
    match g.iter_mut().find(|(a, _)| *a == addr) {
        Some((_, info)) => f(info),
        None => {
            let mut info = ZERO;
            f(&mut info);
            g.push((addr, info));
        }
    }
}

fn snapshot(addr: BusAddr) -> AerInfo {
    STATS
        .lock()
        .iter()
        .find(|(a, _)| *a == addr)
        .map_or(ZERO, |(_, i)| *i)
}

/// Severity of one device error record (`info->severity`).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum AerSeverity {
    Correctable,
    NonFatal,
    Fatal,
}

impl AerSeverity {
    /// Uncorrectable severity from the classifier; `None` for no error.
    pub fn from_ue(s: UeSeverity) -> Option<Self> {
        match s {
            UeSeverity::None => None,
            UeSeverity::NonFatal => Some(AerSeverity::NonFatal),
            UeSeverity::Severe => Some(AerSeverity::Fatal),
        }
    }
}

/// `pci_dev_aer_stats_incr`: one error record of `severity` on the
/// function at `addr`, with its latched `status` and the `mask` register;
/// every unmasked status bit below the counter width counts once.
pub fn record_device(addr: BusAddr, severity: AerSeverity, status: u32, mask: u32) {
    let status = status & !mask;
    with_info(addr, |info| {
        let (counter, max): (&mut [u64], usize) = match severity {
            AerSeverity::Correctable => {
                info.dev_total_cor_errs += 1;
                (&mut info.dev_cor_errs, MAX_COR)
            }
            AerSeverity::NonFatal => {
                info.dev_total_nonfatal_errs += 1;
                (&mut info.dev_nonfatal_errs, MAX_UNCOR)
            }
            AerSeverity::Fatal => {
                info.dev_total_fatal_errs += 1;
                (&mut info.dev_fatal_errs, MAX_UNCOR)
            }
        };
        for (i, c) in counter.iter_mut().enumerate().take(max) {
            if status & (1 << i) != 0 {
                *c += 1;
            }
        }
    });
}

/// `pci_rootport_aer_stats_incr`: one consumed Root Error Status value
/// of the root port at `addr`.
pub fn record_rootport(addr: BusAddr, root_status: u32) {
    const COR_RCV: u32 = 0x01;
    const UNCOR_RCV: u32 = 0x04;
    const FATAL_RCV: u32 = 0x40;
    if root_status & (COR_RCV | UNCOR_RCV) == 0 {
        return;
    }
    with_info(addr, |info| {
        if root_status & COR_RCV != 0 {
            info.rootport_total_cor_errs += 1;
        }
        if root_status & UNCOR_RCV != 0 {
            if root_status & FATAL_RCV != 0 {
                info.rootport_total_fatal_errs += 1;
            } else {
                info.rootport_total_nonfatal_errs += 1;
            }
        }
    });
}

/// Whether the function has an AER capability (`pdev->aer_info`).
pub fn has_aer(device: &BusDevice) -> bool {
    let BusKind::Pcie { cfg_phys, .. } = device.kind else {
        return false;
    };
    // Only a config window the ECAM map covers is walked (a function
    // without one, such as a test fixture, has no AER).
    if crate::ecam::ptr_for(cfg_phys, 0x100).is_none() {
        return false;
    }
    // SAFETY: the function's mapped ECAM window (checked above); the walk
    // only reads extended capability headers inside its 4 KiB.
    unsafe { crate::pcie_aer::find_aer_cap_offset(cfg_phys.raw()).is_some() }
}

/// Whether the root-port totals are visible (Root Port or RCEC).
pub fn is_rootport(device: &BusDevice) -> bool {
    matches!(
        crate::pci_cfg::pcie_type(device),
        Some(crate::pci_cfg::port_type::ROOT_PORT | crate::pci_cfg::port_type::RC_EC)
    )
}

fn show(stats: &[u64], strings: &[Option<&str>], array: &str, total: &str, n: u64) -> String {
    let mut out = String::new();
    for (i, &count) in stats.iter().enumerate() {
        match strings.get(i).copied().flatten() {
            Some(name) => out.push_str(&alloc::format!("{name} {count}\n")),
            None if count != 0 => out.push_str(&alloc::format!("{array}_bit[{i}] {count}\n")),
            None => {}
        }
    }
    out.push_str(&alloc::format!("TOTAL_{total} {n}\n"));
    out
}

/// `aer_dev_correctable_show`.
pub fn dev_correctable(addr: BusAddr) -> String {
    let i = snapshot(addr);
    show(
        &i.dev_cor_errs,
        &COR_STRINGS,
        "dev_cor_errs",
        "ERR_COR",
        i.dev_total_cor_errs,
    )
}

/// `aer_dev_fatal_show`.
pub fn dev_fatal(addr: BusAddr) -> String {
    let i = snapshot(addr);
    show(
        &i.dev_fatal_errs,
        &UNCOR_STRINGS,
        "dev_fatal_errs",
        "ERR_FATAL",
        i.dev_total_fatal_errs,
    )
}

/// `aer_dev_nonfatal_show`.
pub fn dev_nonfatal(addr: BusAddr) -> String {
    let i = snapshot(addr);
    show(
        &i.dev_nonfatal_errs,
        &UNCOR_STRINGS,
        "dev_nonfatal_errs",
        "ERR_NONFATAL",
        i.dev_total_nonfatal_errs,
    )
}

/// `aer_rootport_total_err_{cor,fatal,nonfatal}` values.
pub fn rootport_totals(addr: BusAddr) -> (u64, u64, u64) {
    let i = snapshot(addr);
    (
        i.rootport_total_cor_errs,
        i.rootport_total_fatal_errs,
        i.rootport_total_nonfatal_errs,
    )
}

/// Drop the counters of a removed function.
pub(crate) fn forget(addr: BusAddr) {
    STATS.lock().retain(|(a, _)| *a != addr);
}
