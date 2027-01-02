// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors

//! Fixture tests for the BCM4775 SPI binding: the panther
//! DT shape binds pending polarity, board data constructs
//! the standby model, and a wrong clock or mode does not
//! bind.

use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;

use narf_bus::of_cpu::FdtBuilder;
use narf_drivers_spi::{SpiBus, SpiError, SpiMode};
use narf_kernel_test::{kernel_test_in, TestResult};

use super::*;

fn check(ok: bool, what: &'static str) -> Result<(), &'static str> {
    ok.then_some(()).ok_or(what)
}

fn result(r: Result<(), &'static str>) -> TestResult {
    match r {
        Ok(()) => TestResult::Pass,
        Err(e) => TestResult::Fail(e),
    }
}

/// SPI controller fake: probe must clock nothing, so any
/// transfer faults.
#[derive(Debug)]
struct FakeBus {
    name: String,
}

impl SpiBus for FakeBus {
    fn transfer(&self, _tx: &[u8], _rx: &mut [u8]) -> Result<(), SpiError> {
        Err(SpiError::BadHardware)
    }

    fn transfer_full_duplex(&self, _tx: &mut [u8], _rx: &mut [u8]) -> Result<(), SpiError> {
        Err(SpiError::BadHardware)
    }

    fn set_mode(&self, _mode: SpiMode) -> Result<(), SpiError> {
        Ok(())
    }

    fn set_freq(&self, _hz: u32) -> Result<(), SpiError> {
        Ok(())
    }

    fn set_cs(&self, _cs: u8) -> Result<(), SpiError> {
        Ok(())
    }

    fn name(&self) -> &str {
        &self.name
    }

    fn num_chipselect(&self) -> u8 {
        4
    }

    fn max_speed_hz(&self) -> u32 {
        50_000_000
    }
}

/// A GNSS node in the panther shape, with the clock and
/// mode varied for refusal cases. Values beyond the model
/// constants are fixture data.
fn blob(hz: u32, cpol: bool, cpha: bool) -> &'static [u8] {
    let mut b = FdtBuilder::new();
    b.begin("soc").begin("spi@1000");
    b.begin("gnss@0")
        .string("compatible", BCM4775_COMPATIBLE)
        .cells("reg", &[0])
        .cells("spi-max-frequency", &[hz]);
    if cpol {
        b.prop("spi-cpol", &[]);
    }
    if cpha {
        b.prop("spi-cpha", &[]);
    }
    b.end().end().end();
    Vec::leak(b.finish())
}

fn isolated(f: impl FnOnce() -> Result<(), &'static str>) -> TestResult {
    let saved = narf_drivers_spi::client::__take_for_test();
    narf_drivers_spi::registry::__reset_for_test();
    __reset_for_test();
    let r = result(f());
    __reset_for_test();
    narf_drivers_spi::client::__restore_for_test(saved);
    narf_drivers_spi::registry::__reset_for_test();
    r
}

fn bind_blob(name: &str, blob: &'static [u8]) {
    let bus: Arc<dyn SpiBus> = Arc::new(FakeBus {
        name: String::from(name),
    });
    let bus = narf_drivers_spi::registry::register_unique(bus);
    register();
    narf_drivers_spi::client::register_of_devices(&bus, blob, "/soc/spi@1000");
}

/// The panther shape binds pending polarity; supplying
/// board data constructs the standby model exactly once.
fn smoke_bcm4775_spi_bind() -> TestResult {
    isolated(|| {
        bind_blob(
            "spi-bcm4775-fixture",
            blob(BCM4775_PANTHER_SPI_HZ, true, true),
        );
        check(is_bound(), "gnss client binds")?;
        check(state().is_none(), "no model before board data")?;
        let polarity = Bcm4775Polarity {
            nstandby_active_low: true,
            mcu_req_active_low: false,
        };
        check(supply_board_data(polarity, 1), "board data accepted")?;
        check(state() == Some(Bcm4775State::Standby), "model in standby")?;
        check(!supply_board_data(polarity, 1), "board data once only")?;
        let clients = narf_drivers_spi::client::clients();
        check(
            clients.len() == 1 && clients[0].driver() == Some("bcm4775"),
            "driver recorded on the client",
        )?;
        Ok(())
    })
}
kernel_test_in!("drivers/platform", smoke_bcm4775_spi_bind);

/// A wrong clock or a missing mode bit does not bind.
fn smoke_bcm4775_spi_bind_refuses_shape() -> TestResult {
    match isolated(|| {
        bind_blob("spi-bcm4775-fixture-2", blob(1_000_000, true, true));
        check(!is_bound(), "wrong clock does not bind")?;
        Ok(())
    }) {
        TestResult::Pass => {}
        fail => return fail,
    }
    isolated(|| {
        bind_blob(
            "spi-bcm4775-fixture-3",
            blob(BCM4775_PANTHER_SPI_HZ, true, false),
        );
        check(!is_bound(), "missing CPHA does not bind")?;
        Ok(())
    })
}
kernel_test_in!("drivers/platform", smoke_bcm4775_spi_bind_refuses_shape);
