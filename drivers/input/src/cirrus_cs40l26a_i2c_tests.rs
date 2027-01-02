// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors

//! Fixture tests for the CS40L26A I2C binding: address
//! matching against the admitted config, the unarmed
//! player, and bring-up faulting closed through the
//! refusing bus seam.

use alloc::boxed::Box;
use alloc::string::String;
use alloc::sync::Arc;

use async_trait::async_trait;
use narf_drivers_i2c::{I2cBus, I2cError, I2cOp};
use narf_kernel_test::{kernel_test_in, TestResult};

use super::*;
use crate::cirrus_cs40l26a::{GpioSpec, PANTHER_I2C_ADDR};

fn check(ok: bool, what: &'static str) -> Result<(), &'static str> {
    ok.then_some(()).ok_or(what)
}

fn result(r: Result<(), &'static str>) -> TestResult {
    match r {
        Ok(()) => TestResult::Pass,
        Err(e) => TestResult::Fail(e),
    }
}

/// I2C fake that records nothing and answers nothing: the
/// binding must not transfer at bind or bring-up.
#[derive(Debug)]
struct FakeBus {
    name: String,
}

#[async_trait]
impl I2cBus for FakeBus {
    async fn transfer(&self, _addr: u8, _ops: &mut [I2cOp<'_>]) -> Result<(), I2cError> {
        Err(I2cError::Nack)
    }

    fn name(&self) -> &str {
        &self.name
    }
}

fn fixture_config() -> Option<Cs40l26aConfig> {
    Some(Cs40l26aConfig {
        i2c_addr: PANTHER_I2C_ADDR,
        input_device_name: Some(String::from("cs40l26_input")),
        irq_line: 1,
        reset_gpio: GpioSpec {
            phandle: 0,
            pin: 3,
            flags: 1,
        },
        ceilings: Ceilings {
            vpbr_enable: true,
            vpbr_thld_uv: 3_000_000,
            bst_ipk_microamp: 2_500_000,
            bst_ctl_microvolt: 11_000_000,
            bst_expl_mode_disable: true,
            pwle_zero_cross_en: true,
            bst_dcm_en: Some(0),
            f0_default_raw: 0x0024_4000,
            redc_default_raw: 0x0006_8000,
            pm_active_timeout_ms: 5,
        },
    })
}

fn no_config() -> Option<Cs40l26aConfig> {
    None
}

/// Binding takes the client at the admitted address only,
/// holds the ceilings unchanged, and bring-up faults
/// closed instead of driving the part.
fn smoke_cs40l26a_i2c_bind_clients() -> TestResult {
    let _isolation = narf_drivers_i2c::registry::__isolate_for_test();
    __reset_for_test();
    let r = result((|| {
        let bus: Arc<dyn I2cBus> = Arc::new(FakeBus {
            name: String::from("/soc/hsi2c@10970000"),
        });
        narf_drivers_i2c::registry::add_adapter(bus.clone()).ok_or("adapter refused")?;
        narf_drivers_i2c::client::new_client_device(&bus, 0x44, CS40L26A_I2C_KIND)
            .map_err(|_| "foreign client refused")?;
        check(bind_clients_with(no_config) == 0, "no DT config, no bind")?;
        check(
            bind_clients_with(fixture_config) == 0,
            "foreign address must not bind",
        )?;
        let client = narf_drivers_i2c::client::new_client_device(
            &bus,
            PANTHER_I2C_ADDR as u8,
            CS40L26A_I2C_KIND,
        )
        .map_err(|_| "haptics client refused")?;
        check(bind_clients_with(fixture_config) == 1, "client binds")?;
        check(client.is_bound(), "client marked bound")?;
        check(
            play_state() == Some(PlayState::Unarmed),
            "player unarmed at bind",
        )?;
        check(
            ceilings().is_some_and(|c| c.bst_ctl_microvolt == 11_000_000),
            "ceilings held unchanged",
        )?;
        check(bring_up().is_err(), "bring-up faults closed")?;
        check(
            play_state() == Some(PlayState::Fault),
            "fault latched, playback refused",
        )?;
        check(bind_clients_with(fixture_config) == 0, "second bind no-op")?;
        Ok(())
    })());
    __reset_for_test();
    r
}
kernel_test_in!("drivers/input", smoke_cs40l26a_i2c_bind_clients);
