// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Firmware naming of PCI functions: the ACPI `_DSM` device name
//! (function 7 of the PCI Firmware `_DSM`) behind `label` / `acpi_index`.
//!
//! Linux: `device_has_acpi_name`, `dsm_get_label`, `acpi_attr_is_visible`
//! (`drivers/pci/pci-label.c`). The bus crate does not evaluate AML; the
//! ACPI namespace owner installs [`set_acpi_name_hook`].

use alloc::string::String;

use narf_lib::sync::IrqSafeSpinLock;

use crate::addr::BusAddr;
use crate::device::BusDevice;

/// `_DSM` function 7 of a function's ACPI companion, decoded as
/// `dsm_get_label` reads it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AcpiName {
    /// Element 0 when the package is two elements with an integer first
    /// (`acpi_index`), else `None`.
    pub index: Option<u64>,
    /// Element 1 when it is a string, or a UTF-16LE buffer converted to
    /// UTF-8 (`label`), else `None`.
    pub label: Option<String>,
}

/// `None` when the companion does not implement `_DSM` function 7
/// (`device_has_acpi_name` false); otherwise the evaluated name, with
/// both fields `None` when the evaluation fails.
pub type AcpiNameHook = fn(&BusDevice) -> Option<AcpiName>;

static HOOK: IrqSafeSpinLock<Option<AcpiNameHook>> = IrqSafeSpinLock::new(None);

/// Each function's evaluated name: the `_DSM` runs once per function,
/// not on every populate or read.
static NAMES: IrqSafeSpinLock<narf_lib::tcb_arena::TcbVec<(BusAddr, Option<AcpiName>)>> =
    IrqSafeSpinLock::new(narf_lib::tcb_arena::TcbVec::new());

/// Install the ACPI `_DSM` device-name provider.
pub fn set_acpi_name_hook(hook: AcpiNameHook) {
    *HOOK.lock() = Some(hook);
    NAMES.lock().clear();
}

/// The function's ACPI device name (see [`AcpiNameHook`]), evaluated on
/// first use once the provider is installed and kept until the function
/// goes. Firmware's `_DSM` answer is static.
pub fn acpi_name(d: &BusDevice) -> Option<AcpiName> {
    if let Some((_, name)) = NAMES.lock().iter().find(|(a, _)| *a == d.addr) {
        return name.clone();
    }
    let hook = (*HOOK.lock())?;
    // Evaluated with no lock held: AML may take its own.
    let name = hook(d);
    let mut g = NAMES.lock();
    if !g.iter().any(|(a, _)| *a == d.addr) {
        g.push((d.addr, name.clone()));
    }
    name
}

/// The function is gone (`pci_destroy_dev`).
pub(crate) fn forget(addr: BusAddr) {
    NAMES.lock().retain(|(a, _)| *a != addr);
}

/// `utf16s_to_utf8s(…, UTF16_LITTLE_ENDIAN, …)` for `dsm_label_utf16s_to_utf8s`:
/// every whole UTF-16 unit of `buf`, stopping at a NUL, invalid surrogates
/// dropped.
pub fn utf16le_to_string(buf: &[u8]) -> String {
    let units = buf
        .chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .take_while(|&u| u != 0);
    char::decode_utf16(units).filter_map(Result::ok).collect()
}

#[cfg(feature = "kernel-test")]
mod tests {
    use super::*;
    use core::sync::atomic::{AtomicUsize, Ordering};
    use narf_kernel_test::{kernel_test_in, TestResult};

    fn fixture(dev: u8) -> BusDevice {
        let addr = crate::addr::PcieAddr::new(0x7f46, 0, dev, 0);
        BusDevice {
            addr: BusAddr::Pcie(addr),
            id: crate::device::DeviceId {
                vendor: 0x1b36,
                device: 0x0005,
                class: 0x00ff00,
                subsystem_vendor: 0,
                subsystem_id: 0,
            },
            kind: crate::BusKind::Pcie {
                addr,
                // Unmapped: every config read is absent.
                cfg_phys: narf_memory::PhysAddr::new(0),
            },
        }
    }

    static CALLS: AtomicUsize = AtomicUsize::new(0);

    fn counting(_: &BusDevice) -> Option<AcpiName> {
        CALLS.fetch_add(1, Ordering::Relaxed);
        Some(AcpiName {
            index: Some(3),
            label: None,
        })
    }

    /// The `_DSM` device name is evaluated once per function, however
    /// often a populate or a read asks, and again only after the function
    /// is gone and back.
    fn smoke_pci_dsm_name_evaluated_once() -> TestResult {
        let saved_hook = *HOOK.lock();
        let saved_names = core::mem::take(&mut *NAMES.lock());
        *HOOK.lock() = Some(counting);
        CALLS.store(0, Ordering::Relaxed);
        let d = fixture(1);
        let r = (|| {
            for _ in 0..3 {
                if acpi_name(&d).and_then(|n| n.index) != Some(3) {
                    return Err("hook answer not returned");
                }
            }
            if CALLS.load(Ordering::Relaxed) != 1 {
                return Err("_DSM evaluated more than once");
            }
            forget(d.addr);
            let _ = acpi_name(&d);
            if CALLS.load(Ordering::Relaxed) != 2 {
                return Err("a re-added function kept the old answer");
            }
            Ok(())
        })();
        *HOOK.lock() = saved_hook;
        *NAMES.lock() = saved_names;
        match r {
            Ok(()) => TestResult::Pass,
            Err(e) => TestResult::Fail(e),
        }
    }
    kernel_test_in!("bus/pci_sysfs", smoke_pci_dsm_name_evaluated_once);
}
