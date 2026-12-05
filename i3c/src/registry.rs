// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 Daniel Hodges
// Related Linux source (v7.4-rc5): drivers/i3c/master.c.
//   https://github.com/torvalds/linux/blob/v7.4-rc5/drivers/i3c/master.c

use super::*;
use alloc::sync::Arc;
use alloc::vec::Vec;
use narf_lib::sync::IrqSafeSpinLock;

static REGISTRY: IrqSafeSpinLock<Vec<Arc<dyn I3cBus>>> = IrqSafeSpinLock::new(Vec::new());

pub fn register(bus: Arc<dyn I3cBus>) {
    REGISTRY.lock().push(bus);
}

pub fn list() -> Vec<Arc<dyn I3cBus>> {
    REGISTRY.lock().clone()
}
