// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 Daniel Hodges
// Related Linux source (v7.4-rc5): drivers/i3c/master.c.
//   https://github.com/torvalds/linux/blob/v7.4-rc5/drivers/i3c/master.c

use super::*;
use alloc::sync::Arc;
use alloc::vec::Vec;
use narf_lib::sync::SharedRegistryLock;

static REGISTRY: SharedRegistryLock<Vec<Arc<dyn I3cBus>>> = SharedRegistryLock::new(Vec::new());

/// Add a bus. Any domain may use it from here on, so it is shared memory
/// (`narf_lib::sync::shared_arc`).
pub fn register(bus: Arc<dyn I3cBus>) {
    narf_memory::debug_assert_shared(&*bus);
    REGISTRY.lock().push(bus);
}

pub fn list() -> Vec<Arc<dyn I3cBus>> {
    REGISTRY.lock().clone()
}

/// Take `bus` off the list, as the `device_unregister` that ends Linux's
/// `i3c_master_unregister` does; its driver has shut the controller down
/// first. Whether it was registered. References already handed out stay valid.
pub fn unregister(bus: &Arc<dyn I3cBus>) -> bool {
    let mut buses = REGISTRY.lock();
    let before = buses.len();
    buses.retain(|held| !Arc::ptr_eq(held, bus));
    buses.len() != before
}
