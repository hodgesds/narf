// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! drm_i2c smokes: Linux adapter names, the PCI parent path and per-card
//! registration.

use alloc::boxed::Box;
use alloc::string::String;
use alloc::sync::Arc;

use async_trait::async_trait;
use narf_drivers_i2c::{registry, I2cBus, I2cError, I2cOp};
use narf_kernel_test::{kernel_test_in, TestResult};

use super::*;

#[derive(Debug)]
struct NullBus(String);

#[async_trait]
impl I2cBus for NullBus {
    async fn transfer(&self, _addr: u8, _ops: &mut [I2cOp<'_>]) -> Result<(), I2cError> {
        Err(I2cError::Nack)
    }

    fn name(&self) -> &str {
        &self.0
    }

    fn adapter_name(&self) -> &str {
        "AMDGPU DM i2c hw bus 0"
    }
}

fn smoke_drm_i2c_names_and_card_lifecycle() -> TestResult {
    if amdgpu_dm_i2c_name(3) != "AMDGPU DM i2c hw bus 3"
        || amdgpu_dm_aux_name(0) != "AMDGPU DM aux hw bus 0"
        || i915_gmbus_name("tc1") != "i915 gmbus tc1"
    {
        return TestResult::Fail("DDC adapter names differ from the Linux drivers");
    }
    registry::__reset_for_test();
    let card = 0xdead_0000u64;
    let a = register(card, Arc::new(NullBus(String::from("drm-test-a"))));
    let b = register(card, Arc::new(NullBus(String::from("drm-test-b"))));
    let dup = register(card, Arc::new(NullBus(String::from("drm-test-a"))));
    let r = if a.is_none() || b.is_none() || dup.is_some() {
        Err("register: two adapters, the duplicate refused")
    } else if adapters_of(card).len() != 2 || registry::count() != 2 {
        Err("adapters_of must list the card's adapters")
    } else if unregister_card(card) != 2 || registry::count() != 0 || !adapters_of(card).is_empty()
    {
        Err("unregister_card must delete every adapter of the card")
    } else {
        Ok(())
    };
    registry::__reset_for_test();
    match r {
        Ok(()) => TestResult::Pass,
        Err(e) => TestResult::Fail(e),
    }
}
kernel_test_in!(
    "drivers/gpu/drm_i2c",
    smoke_drm_i2c_names_and_card_lifecycle
);
