// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Per-function extensions of the canonical PCI projection.
//!
//! Linux's `device_add` → `dpm_sysfs_add` gives every device its `power/`
//! group (drivers/base/power/sysfs.c). The owners of that state live in
//! crates above this one (`narf-power` keeps runtime PM), so they install
//! a hook here instead of this crate depending on them — the same shape as
//! [`super::install_net_snapshot_hook`]. [`super::populate_pci_devices`]
//! runs every hook for each function it publishes, and a hook installed
//! after a populate is run once for every function already published.

use narf_lib::tcb_arena::TcbVec;

use narf_lib::sync::IrqSafeSpinLock;

use super::{get_root, pci_host_name, pci_slot_name, Kobject};
use narf_lib::tcb_arena::TcbArc;

/// Extends the kobject of one PCI function. Must be idempotent: every
/// populate calls it again.
pub type PciFunctionHook = fn(&TcbArc<Kobject>, narf_bus::BusDevice);

static HOOKS: IrqSafeSpinLock<TcbVec<PciFunctionHook>> = IrqSafeSpinLock::new(TcbVec::new());

/// Install `hook` (once; a second install of the same function is a
/// no-op) and run it for every PCI function already in sysfs.
pub fn install_pci_function_hook(hook: PciFunctionHook) {
    {
        let mut hooks = HOOKS.lock();
        if hooks.iter().any(|h| *h as usize == hook as usize) {
            return;
        }
        hooks.push(hook);
    }
    let Some(devices) = get_root().get_child("devices") else {
        return;
    };
    for device in narf_bus::snapshot() {
        let narf_bus::BusKind::Pcie { addr, .. } = device.kind else {
            continue;
        };
        let kobj = devices
            .get_child(&pci_host_name(addr))
            .and_then(|host| host.get_child(&pci_slot_name(addr)));
        if let Some(kobj) = kobj {
            hook(&kobj, device);
        }
    }
}

/// Run every installed hook for `kobj`, the function `device`'s node.
pub(super) fn run(kobj: &TcbArc<Kobject>, device: narf_bus::BusDevice) {
    let hooks = HOOKS.lock().clone();
    for hook in hooks {
        hook(kobj, device);
    }
}
