// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Display DDC buses as I2C adapters: the shared half of what Linux's DRM
//! drivers do when they `i2c_add_adapter` their DDC engines, so the I2C
//! core publishes `/dev/i2c-<N>` and `/sys/bus/i2c/devices/i2c-<N>` for
//! them and ddcutil / i2c-tools can reach a monitor's DDC/CI (0x37) and
//! EDID (0x50) targets.
//!
//! - Names follow the Linux drivers byte for byte: [`amdgpu_dm_i2c_name`]
//!   (`amdgpu_dm_create_i2c`), [`amdgpu_dm_aux_name`]
//!   (`amdgpu_dm_initialize_dp_connector`) and [`i915_gmbus_name`]
//!   (`intel_gmbus_setup`). ddcutil keys on them.
//! - Every adapter's `dev.parent` is the GPU's PCI function
//!   ([`pci_parent`]), as `adapter.dev.parent = &pdev->dev`.
//! - [`register`] / [`unregister_card`] keep the per-card list so a GPU's
//!   adapters go away with it (`i2c_del_adapter` in the driver's remove).
//!
//! A driver contributes the transfer itself as an
//! [`narf_drivers_i2c::I2cBus`] implementation (its `master_xfer`), holding
//! whatever power reference and bus lock its own DDC users take.
//!
//! Ref: drivers/gpu/drm/amd/display/amdgpu_dm/amdgpu_dm_connector.c
//! (`amdgpu_dm_create_i2c`), amdgpu_dm_mst_types.c
//! (`amdgpu_dm_initialize_dp_connector`),
//! drivers/gpu/drm/i915/display/intel_gmbus.c (`intel_gmbus_setup`,
//! `intel_gmbus_teardown`).

use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;

use narf_drivers_i2c::registry::{self, I2cAdapter};
use narf_drivers_i2c::I2cBus;
use narf_lib::sync::IrqSafeSpinLock;

/// `"AMDGPU DM i2c hw bus %d"` for DC link `link_index`.
pub fn amdgpu_dm_i2c_name(link_index: u32) -> String {
    format!("AMDGPU DM i2c hw bus {link_index}")
}

/// `"AMDGPU DM aux hw bus %d"`: the I2C-over-AUX adapter of a DP link.
pub fn amdgpu_dm_aux_name(link_index: u32) -> String {
    format!("AMDGPU DM aux hw bus {link_index}")
}

/// `"i915 gmbus %s"` for a `gmbus_pins_*` entry's name ("dpb", "tc1"…).
pub fn i915_gmbus_name(pin: &str) -> String {
    format!("i915 gmbus {pin}")
}

/// The `/sys/devices/` path of a PCI function in NARF's PCI sysfs layout
/// (`pci<domain>:<bus>/<domain>:<bus>:<dev>.<fn>`), the parent of its DDC
/// adapters. `None` for a non-PCI device.
pub fn pci_parent(device: &narf_bus::BusDevice) -> Option<String> {
    match device.kind {
        narf_bus::BusKind::Pcie { addr, .. } => Some(format!(
            "pci{:04x}:{:02x}/{:04x}:{:02x}:{:02x}.{}",
            addr.segment, addr.bus, addr.segment, addr.bus, addr.device, addr.function
        )),
        _ => None,
    }
}

/// Adapters registered per card, keyed by the card's BAR physical address.
static CARDS: IrqSafeSpinLock<Vec<(u64, Arc<I2cAdapter>)>> = IrqSafeSpinLock::new(Vec::new());

/// `i2c_add_adapter` for one DDC bus of card `card`. `None` when a bus with
/// the same registry key ([`I2cBus::name`]) is already registered: a
/// re-probe of the same card keeps its first adapters.
pub fn register(card: u64, bus: Arc<dyn I2cBus>) -> Option<Arc<I2cAdapter>> {
    let adapter = registry::add_adapter(bus)?;
    CARDS.lock().push((card, adapter.clone()));
    Some(adapter)
}

/// `i2c_del_adapter` for every DDC bus of `card` (driver remove), its DP
/// AUX channels' (`drm_dp_aux_unregister`) included.
pub fn unregister_card(card: u64) -> usize {
    let aux = crate::drm_dp_helper::unregister_card(card);
    let gone: Vec<Arc<I2cAdapter>> = {
        let mut cards = CARDS.lock();
        let mut gone = Vec::new();
        cards.retain(|(key, adapter)| {
            if *key == card {
                gone.push(adapter.clone());
                false
            } else {
                true
            }
        });
        gone
    };
    for adapter in &gone {
        registry::del_adapter(adapter);
    }
    aux + gone.len()
}

/// `i2c_del_adapter` for one adapter of a card (a DP AUX channel going
/// away).
pub fn unregister(adapter: &Arc<I2cAdapter>) -> bool {
    CARDS.lock().retain(|(_, a)| !Arc::ptr_eq(a, adapter));
    registry::del_adapter(adapter)
}

/// The DDC adapters registered for `card`, in registration order.
pub fn adapters_of(card: u64) -> Vec<Arc<I2cAdapter>> {
    CARDS
        .lock()
        .iter()
        .filter(|(key, _)| *key == card)
        .map(|(_, a)| a.clone())
        .collect()
}

#[cfg(any(test, feature = "kernel-test"))]
#[path = "drm_i2c_tests.rs"]
mod tests;
