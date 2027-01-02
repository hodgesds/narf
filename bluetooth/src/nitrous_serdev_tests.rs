// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors

//! Fixture tests for the nitrous serdev binding: a
//! Devicetree-described `goog,nitrous` node behind a UART
//! binds powered off with every gate shut; a node missing
//! a required GPIO does not bind.

use alloc::string::String;
use alloc::vec::Vec;

use narf_bus::of_bus::OfNode;
use narf_bus::of_cpu::FdtBuilder;
use narf_drivers_serial::serdev::{self, ControllerNode};
use narf_drivers_serial::uart_8250::UartBase;
use narf_kernel_test::{kernel_test_in, TestResult};
use narf_memory::PhysAddr;

use super::*;
use crate::nitrous_bcm4389::UartEvidence;

fn check(ok: bool, what: &'static str) -> Result<(), &'static str> {
    ok.then_some(()).ok_or(what)
}

fn result(r: Result<(), &'static str>) -> TestResult {
    match r {
        Ok(()) => TestResult::Pass,
        Err(e) => TestResult::Fail(e),
    }
}

/// A UART node with a nitrous child. GPIO values are
/// fixture data, not panther evidence. `complete` drops
/// the host-wakeup line admission requires.
fn blob(complete: bool) -> &'static [u8] {
    let mut b = FdtBuilder::new();
    b.begin("soc").begin("serial@1000");
    b.begin("bluetooth")
        .string("compatible", COMPATIBLE)
        .string("status", "okay")
        .cells("shutdown-gpios", &[0x11, 1, 0])
        .cells("device-wakeup-gpios", &[0x11, 2, 0]);
    if complete {
        b.cells("host-wakeup-gpios", &[0x11, 3, 0]);
    }
    b.end().end().end();
    Vec::leak(b.finish())
}

fn isolated(f: impl FnOnce() -> Result<(), &'static str>) -> TestResult {
    let saved = serdev::__take_for_test();
    __reset_for_test();
    let r = result(f());
    __reset_for_test();
    serdev::__restore_for_test(saved);
    r
}

fn add_uart(blob: &'static [u8]) {
    serdev::controller_add(
        UartBase::Mmio(PhysAddr::new(0x1000)),
        ControllerNode::Of(OfNode {
            blob,
            path: String::from("/soc/serial@1000"),
        }),
    );
}

/// The DT device binds, off, with the UART identity still
/// inferred and no baud described: every gate shut.
fn smoke_nitrous_serdev_bind() -> TestResult {
    isolated(|| {
        add_uart(blob(true));
        check(register() == 1, "nitrous device binds")?;
        check(is_bound(), "bound state kept")?;
        check(state() == Some(BringUpState::Off), "powered off at bind")?;
        check(
            config().is_some_and(|c| {
                c.baud.is_none()
                    && c.firmware_name.is_none()
                    && c.uart_evidence == UartEvidence::InferredSerial18
            }),
            "gates shut in admitted config",
        )?;
        let devices = serdev::devices();
        check(
            devices.len() == 1 && devices[0].driver() == Some("nitrous-bcm4389"),
            "driver recorded on the device",
        )?;
        Ok(())
    })
}
kernel_test_in!("bluetooth", smoke_nitrous_serdev_bind);

/// A node missing a required GPIO does not bind: the
/// controller is not powered speculatively.
fn smoke_nitrous_serdev_bind_refuses_incomplete() -> TestResult {
    isolated(|| {
        add_uart(blob(false));
        check(register() == 0, "incomplete node does not bind")?;
        check(!is_bound(), "nothing held")?;
        Ok(())
    })
}
kernel_test_in!("bluetooth", smoke_nitrous_serdev_bind_refuses_incomplete);
