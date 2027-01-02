// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors

//! Fixture-tree tests for Devicetree client instantiation:
//! accepted, disabled, anonymous, address-less and
//! out-of-range children, and idempotent re-walks.

use alloc::boxed::Box;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;

use async_trait::async_trait;
use narf_bus::of_cpu::FdtBuilder;
use narf_kernel_test::{kernel_test_in, TestResult};

use super::*;
use crate::{I2cError, I2cOp};

fn check(ok: bool, what: &'static str) -> Result<(), &'static str> {
    ok.then_some(()).ok_or(what)
}

fn result(r: Result<(), &'static str>) -> TestResult {
    match r {
        Ok(()) => TestResult::Pass,
        Err(e) => TestResult::Fail(e),
    }
}

const PARENT: &str = "/soc/i2c@10a00000";

/// An adapter named after its Devicetree node, as the Exynos
/// HSI2C and BCM2835 probes register theirs.
#[derive(Debug)]
struct OfBus {
    name: String,
}

#[async_trait]
impl I2cBus for OfBus {
    async fn transfer(&self, _addr: u8, _ops: &mut [I2cOp<'_>]) -> Result<(), I2cError> {
        Err(I2cError::Nack)
    }

    fn name(&self) -> &str {
        &self.name
    }

    fn of_node(&self) -> Option<String> {
        Some(self.name.clone())
    }
}

/// A controller with children Linux accepts, ignores and
/// refuses: a MAX77759-shaped `pmic@66`, a second part, a
/// disabled node, an anonymous node, an address-less node, a
/// 10-bit-shaped `reg`, and a duplicate address.
fn blob() -> &'static [u8] {
    let mut b = FdtBuilder::new();
    b.begin("soc").begin("i2c@10a00000");
    b.begin("pmic@66")
        .prop("compatible", b"maxim,max77759\0")
        .cells("reg", &[0x66])
        .end();
    b.begin("nfc@28")
        .string("compatible", "st,st21nfc")
        .cells("reg", &[0x28])
        .end();
    b.begin("off@29")
        .string("compatible", "acme,off")
        .string("status", "disabled")
        .cells("reg", &[0x29])
        .end();
    b.begin("anonymous@2a").cells("reg", &[0x2a]).end();
    b.begin("noreg").string("compatible", "acme,noreg").end();
    b.begin("wide@123")
        .string("compatible", "acme,wide")
        .cells("reg", &[0x123])
        .end();
    b.begin("second@66")
        .string("compatible", "acme,second")
        .cells("reg", &[0x66])
        .end();
    b.end().end();
    Vec::leak(b.finish())
}

/// `of_i2c_register_devices` over [`blob`]: exactly the two
/// well-formed available children become clients, named by
/// modalias, carrying their node paths; a second walk adds
/// nothing.
fn smoke_i2c_devicetree_devices() -> TestResult {
    let _isolation = crate::registry::__isolate_for_test();
    let bus: Arc<dyn I2cBus> = Arc::new(OfBus {
        name: String::from(PARENT),
    });
    result((|| {
        crate::registry::add_adapter(bus.clone()).ok_or("adapter refused")?;
        register_of_devices(&bus, blob(), PARENT);
        let clients = crate::client::clients_of(&bus);
        check(clients.len() == 2, "exactly two clients")?;
        let (pmic, nfc) = (&clients[0], &clients[1]);
        check(
            pmic.addr() == 0x66
                && pmic.kind() == "max77759"
                && pmic.of_path() == Some("/soc/i2c@10a00000/pmic@66")
                && !pmic.is_userspace(),
            "pmic client address / modalias / node path",
        )?;
        check(
            nfc.addr() == 0x28 && nfc.kind() == "st21nfc",
            "nfc client address / modalias",
        )?;
        check(
            crate::client::clients_of_kind("max77759").len() == 1,
            "clients_of_kind finds the pmic",
        )?;
        // Walking the node again adds nothing.
        register_of_devices(&bus, blob(), PARENT);
        check(
            crate::client::clients_of(&bus).len() == 2,
            "clients created twice",
        )?;
        Ok(())
    })())
}
kernel_test_in!("drivers-i2c/of", smoke_i2c_devicetree_devices);
