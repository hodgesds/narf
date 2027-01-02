// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors

//! Fixture tests for the CS35L41 SPI binding: the
//! panther amp pair binds unpowered, a wrong clock or
//! chip-select does not bind, and pair admission
//! cross-checks wiring-supplied nodes against the bound
//! clients before the model's ceilings apply.

use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;

use narf_bus::of_cpu::FdtBuilder;
use narf_drivers_spi::{SpiBus, SpiError, SpiMode};
use narf_kernel_test::{kernel_test_in, TestResult};

use super::*;
use crate::aoc_machine::{CS35L41_BOOST_CAP_UF, CS35L41_BOOST_IND_NH, CS35L41_BOOST_PEAK_MA};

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

/// Amp nodes in the panther shape: `(chip-select, Hz)`
/// pairs under one SPI controller. Values beyond the
/// model constants are fixture data.
fn blob(amps: &[(u32, u32)]) -> &'static [u8] {
    let mut b = FdtBuilder::new();
    b.begin("soc").begin("spi@1000");
    for &(cs, hz) in amps {
        b.begin(match cs {
            0 => "amp@0",
            1 => "amp@1",
            _ => "amp@2",
        })
        .string("compatible", CS35L41_COMPATIBLE)
        .cells("reg", &[cs])
        .cells("spi-max-frequency", &[hz])
        .end();
    }
    b.end().end();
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

/// A wiring-supplied node in the evidenced shape.
fn node(cs: u8) -> Cs35l41DtNode<'static> {
    Cs35l41DtNode {
        compatible: CS35L41_COMPATIBLE,
        chip_select: cs,
        spi_hz: CS35L41_SPI_HZ,
        boost_peak_ma: CS35L41_BOOST_PEAK_MA,
        boost_ind_nh: CS35L41_BOOST_IND_NH,
        boost_cap_uf: CS35L41_BOOST_CAP_UF,
        hibernate_enable: true,
        right_channel_amp: cs == 1,
        supplies_bound: true,
        gpios_bound: true,
        spi_feedback_delay: 1,
        spi_chip_select_mode: 1,
    }
}

/// The panther pair binds unpowered; admission passes
/// only for nodes agreeing with the bound clients and
/// the model's ceilings.
fn smoke_cs35l41_spi_pair_bind() -> TestResult {
    isolated(|| {
        check(
            admit_bound_pair(&node(0), &node(1)) == Err(Cs35l41BindError::NotBound),
            "admission before bind refused",
        )?;
        bind_blob(
            "spi-cs35l41-fixture",
            blob(&[(0, CS35L41_SPI_HZ), (1, CS35L41_SPI_HZ)]),
        );
        check(is_bound(0) && is_bound(1), "both amps bind")?;
        check(pair_complete(), "pair complete")?;
        check(!pair_admitted(), "bound is not admitted")?;
        let mut swapped = node(0);
        swapped.right_channel_amp = true;
        check(
            admit_bound_pair(&swapped, &node(1)) == Err(Cs35l41BindError::ClientMismatch),
            "right-channel on @0 refused against client",
        )?;
        let mut over = node(1);
        over.boost_peak_ma = CS35L41_BOOST_PEAK_MA + 1;
        check(
            admit_bound_pair(&node(0), &over)
                == Err(Cs35l41BindError::Admit(Cs35l41AdmitError::BoostMismatch)),
            "boost above DT ceiling refused",
        )?;
        check(!pair_admitted(), "refusals leave pair unadmitted")?;
        check(
            admit_bound_pair(&node(0), &node(1)).is_ok(),
            "evidenced pair admits",
        )?;
        check(pair_admitted(), "admission recorded")?;
        Ok(())
    })
}
kernel_test_in!("drivers/sound/cs35l41_spi", smoke_cs35l41_spi_pair_bind);

/// A single amp is not a pair, and a wrong clock does
/// not bind.
fn smoke_cs35l41_spi_refusals() -> TestResult {
    isolated(|| {
        bind_blob("spi-cs35l41-single", blob(&[(0, CS35L41_SPI_HZ)]));
        check(is_bound(0) && !is_bound(1), "single amp binds alone")?;
        check(!pair_complete(), "single amp is not a pair")?;
        check(
            admit_bound_pair(&node(0), &node(1)) == Err(Cs35l41BindError::NotBound),
            "admission with one amp refused",
        )?;
        Ok(())
    })
}
kernel_test_in!("drivers/sound/cs35l41_spi", smoke_cs35l41_spi_refusals);

/// Wrong clock and out-of-pair chip-select refuse.
fn smoke_cs35l41_spi_wrong_shape() -> TestResult {
    isolated(|| {
        bind_blob(
            "spi-cs35l41-wrong",
            blob(&[(0, 1_000_000), (2, CS35L41_SPI_HZ)]),
        );
        check(!is_bound(0), "wrong clock does not bind")?;
        check(!pair_complete(), "no pair from wrong shape")?;
        Ok(())
    })
}
kernel_test_in!("drivers/sound/cs35l41_spi", smoke_cs35l41_spi_wrong_shape);
