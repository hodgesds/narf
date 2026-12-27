// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/ethernet/aquantia/atlantic/. See LICENSES.md.

//! Loadable-module entry points of the AQC1xx family: the `aq_pci_tbl`
//! registration and the probe / exit glue around the shared driver.
//!
//! The module runs the same Linux-ported code as the built-in driver —
//! `aq_pci_probe` (`pci.rs`), the `aq_nic` state machine (`nic.rs`), the
//! vectors and rings (`vec.rs`, `ring.rs`), `aq_main.c` (`netdev.rs`) and
//! both register backends (`hw_atl/` A0/B0/B1 with FW 1.x / 2.x, `hw_atl2/`
//! with the A2 firmware) — over the module backend of the OS facade
//! (`os/module/`). This file only turns the KABI's C callbacks into the
//! driver's calls:
//!
//! - `narf_module_init` (`narf_driver!`) registers every `aq_pci_tbl` id
//!   (`module_pci_driver(aq_pci_ops)`); a refused row fails the load and
//!   the loader withdraws the rows already registered;
//! - each probe parks the function (`narf_pci_prepare_probe`), keeps its
//!   DMA pinned across a teardown that cannot prove a drain, runs
//!   `aq_pci_probe` and, on success, starts the device's 1 ms poller (the
//!   module executor's heartbeat);
//! - a bound function's `aq_pci_ops.shutdown` is registered with
//!   `narf_pci_register_shutdown` (`aq_pci_shutdown` at power-off arms WoL
//!   and drops to D3hot, as built in), and its `aq_pci_ops.remove` with
//!   `narf_pci_register_remove` (`aq_pci_remove` when the kernel unbinds
//!   the function, as `pci_device_remove` does);
//! - the macro-generated `narf_module_exit` (via the `exit:` hook) is
//!   `pci_unregister_driver`: `aq_pci_remove` for
//!   every bound function, then the executor stops, and a function whose
//!   descriptor engines read back disabled releases its DMA.

use core::sync::atomic::Ordering;

use crate::hw::{read_reg_bit, RegIo, AQ_HW_QUEUES, PCI_VENDOR_ID_AQUANTIA};
use crate::hw_atl::llh_internal::{
    RDM_DESCDEN_ADR, RDM_DESCDEN_MSK, RDM_DESCDEN_SHIFT, TDM_DESCDEN_ADR, TDM_DESCDEN_MSK,
    TDM_DESCDEN_SHIFT,
};
use crate::os::module::{ffi, rt};
use crate::os::narf_bus::{BusDevice, ProbeError};
use crate::os::narf_capabilities::Cap;
use crate::pci::{AqFamily, AQ_PCI_TBL};

/// `-ENODEV`: the bus offers the function to the next driver.
const ENODEV: i32 = -19;

/// The probe every `aq_pci_tbl` row registers (`aq_pci_ops.probe`).
extern "C" fn aq_pci_probe_thunk(dev_token: u64, _reserved: u64) -> i32 {
    let device = match BusDevice::from_token(dev_token) {
        Ok(d) => d,
        Err(e) => return e,
    };
    // SAFETY: a fresh probe token; nothing else runs on it yet.
    if let Err(e) = ffi::rc(unsafe { ffi::narf_pci_prepare_probe(dev_token) }) {
        return e;
    }
    // Rings are handed to the device below; until a remove proves the
    // engines stopped, a teardown quarantines the DMA instead of freeing it.
    // SAFETY: the probe's own token.
    if let Err(e) = ffi::rc(unsafe { ffi::narf_dma_retain_on_teardown(dev_token, 1) }) {
        return e;
    }
    rt::begin_probe(dev_token);
    let probed = crate::pci::aq_pci_probe(device, Cap::device(dev_token));
    let ok = probed.is_ok() && rt::spawn_poller(dev_token).is_ok();
    if ok {
        // `aq_pci_ops.shutdown` and `aq_pci_ops.remove`.
        let _ = crate::os::module::ctl_pci::register_shutdown(dev_token, aq_pci_shutdown_thunk);
        let _ = crate::os::module::ctl_pci::register_remove(dev_token, aq_pci_remove_thunk);
    }
    rt::end_probe(dev_token, ok);
    rt::run();
    match probed {
        Ok(()) if ok => 0,
        Ok(()) => -5,
        Err(ProbeError::NoMemory) => -12,
        Err(_) => ENODEV,
    }
}

/// `aq_pci_ops.shutdown` (`narf_pci_register_shutdown`'s callback, run
/// by `device_shutdown()`): `aq_pci_shutdown` for the bound function the
/// token names, `state` 1 being `SYSTEM_POWER_OFF`.
extern "C" fn aq_pci_shutdown_thunk(token: u64, state: u32) -> i32 {
    let state = if state == 1 {
        crate::os::narf_bus::SystemState::PowerOff
    } else {
        crate::os::narf_bus::SystemState::Restart
    };
    for family in [AqFamily::Atl, AqFamily::Atl2] {
        let mut i = 0;
        while let Some(nic) = crate::pci::family_entry(family, i) {
            i += 1;
            let bound = !nic.removed.load(Ordering::Acquire)
                && nic.pdev.as_ref().is_some_and(|p| p.device.token == token);
            if bound {
                crate::pci::aq_pci_shutdown(&nic, state);
                rt::run();
                return 0;
            }
        }
    }
    0
}

/// `aq_pci_ops.remove` (`narf_pci_register_remove`'s callback, run by the
/// kernel's `pci_device_remove` when the function goes while the module
/// stays): `aq_pci_remove` for the function the token names; a function
/// whose descriptor engines read back disabled releases its DMA, as at
/// module exit.
extern "C" fn aq_pci_remove_thunk(token: u64) -> i32 {
    for family in [AqFamily::Atl, AqFamily::Atl2] {
        let mut i = 0;
        while let Some(nic) = crate::pci::family_entry(family, i) {
            i += 1;
            let bound = !nic.removed.load(Ordering::Acquire)
                && nic.pdev.as_ref().is_some_and(|p| p.device.token == token);
            if !bound {
                continue;
            }
            crate::pci::aq_pci_remove_nic(&nic);
            if dma_engines_idle(&nic.lock().hw) {
                // SAFETY: the function's descriptor engines are stopped and
                // bus mastering is off (`pci_disable_device`).
                let _ = unsafe { ffi::narf_dma_retain_on_teardown(token, 0) };
            }
            // If this function anchored DMA attribution, move the
            // anchor to a still-bound successor (or clear it):
            // new buffers must not charge to a removed device.
            rt::note_removed(token);
            rt::release_anchor(token, bound_successor(token));
            rt::run();
            // The dropped tasks returned their buffers to the DMA
            // cache; free this function's share now, not at exit.
            crate::os::narf_io::drain_cache_dev(token);
            return 0;
        }
    }
    0
}

/// Another still-bound function's token, for DMA-anchor
/// succession when the anchored function is removed.
fn bound_successor(except: u64) -> Option<u64> {
    for family in [AqFamily::Atl, AqFamily::Atl2] {
        let mut i = 0;
        while let Some(nic) = crate::pci::family_entry(family, i) {
            i += 1;
            if nic.removed.load(Ordering::Acquire) {
                continue;
            }
            if let Some(token) = nic.pdev.as_ref().map(|p| p.device.token) {
                if token != except {
                    return Some(token);
                }
            }
        }
    }
    None
}

/// `module_pci_driver(aq_pci_ops)`: every `aq_pci_tbl` id, under its
/// board name (`hw_atl_boards[]`). The first refused row is the load's
/// error.
pub fn register() -> i32 {
    for &did in AQ_PCI_TBL.iter() {
        let name = crate::pci::name_for(did).unwrap_or(crate::hw::AQ_CFG_DRV_NAME);
        // SAFETY: `name` is live for the call; the probe thunk is module
        // text, withdrawn with the module's matches at unload.
        let r = unsafe {
            ffi::narf_register_pci_driver(
                name.as_ptr(),
                name.len(),
                PCI_VENDOR_ID_AQUANTIA,
                did,
                aq_pci_probe_thunk as usize,
            )
        };
        if r != 0 {
            return r;
        }
    }
    0
}

/// Every descriptor engine of the function reads back disabled
/// (`tdm_tx_desc_en` / `rdm_rx_desc_en` of each queue).
fn dma_engines_idle(regs: &dyn RegIo) -> bool {
    (0..AQ_HW_QUEUES as u32).all(|q| {
        read_reg_bit(regs, TDM_DESCDEN_ADR(q), TDM_DESCDEN_MSK, TDM_DESCDEN_SHIFT) == 0
            && read_reg_bit(regs, RDM_DESCDEN_ADR(q), RDM_DESCDEN_MSK, RDM_DESCDEN_SHIFT) == 0
    })
}

/// `pci_unregister_driver` → `aq_pci_remove` for every bound function, then
/// the module's tasks are dropped. A function whose engines are proven
/// stopped releases its DMA; otherwise the kernel quarantines it.
/// Called by the macro-generated `narf_module_exit` (`exit:` hook).
pub fn exit() {
    for family in [AqFamily::Atl, AqFamily::Atl2] {
        let mut i = 0;
        while let Some(nic) = crate::pci::family_entry(family, i) {
            i += 1;
            let Some(token) = nic.pdev.as_ref().map(|p| p.device.token) else {
                continue;
            };
            let bound = !nic.removed.load(Ordering::Acquire);
            crate::pci::aq_pci_remove_nic(&nic);
            if bound && dma_engines_idle(&nic.lock().hw) {
                // SAFETY: the function's descriptor engines are stopped and
                // bus mastering is off (`pci_disable_device`).
                let _ = unsafe { ffi::narf_dma_retain_on_teardown(token, 0) };
            }
        }
    }
    // Every function is removed above; no anchor may outlive
    // the module (a reload starts with a fresh anchor).
    rt::clear_bound();
    rt::release_anchor(rt::dma_token(), None);
    rt::EXEC.stop();
    rt::run();
    // The dropped tasks returned their buffers to the DMA cache.
    crate::os::narf_io::drain_cache();
}
