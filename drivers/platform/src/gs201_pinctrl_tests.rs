// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Fixture tests for the GS201 pinctrl DT binding: a
//! panther-shaped tree binds as a census, a structurally
//! ambiguous tree refuses, a tree without the node does
//! not bind, and a named consumer state applies against
//! the bound census through a fixture window.

use alloc::string::String;
use alloc::vec::Vec;

use narf_bus::of_cpu::FdtBuilder;
use narf_kernel_test::{kernel_test_in, TestResult};
use narf_pinctrl::gs201::Mmio;

use super::*;

/// Fixture register window for one controller.
#[derive(Debug)]
struct Fixture {
    regs: [u32; 0x400],
}

impl Fixture {
    fn new() -> Self {
        Self { regs: [0; 0x400] }
    }
}

impl Mmio for Fixture {
    fn read32(&self, offset: u32) -> u32 {
        self.regs[(offset / 4) as usize]
    }
    fn write32(&mut self, offset: u32, value: u32) {
        self.regs[(offset / 4) as usize] = value;
    }
}

fn check(ok: bool, what: &'static str) -> Result<(), &'static str> {
    ok.then_some(()).ok_or(what)
}

fn result(r: Result<(), &'static str>) -> TestResult {
    match r {
        Ok(()) => TestResult::Pass,
        Err(e) => TestResult::Fail(e),
    }
}

/// One controller node with a bank, a pinmux state and a
/// wakeup-EINT child, shaped like the stock panther tree
/// at reduced size. Values are fixture data.
fn controller(b: &mut FdtBuilder, base: u32, bank: &str, bank_phandle: u32, state_phandle: u32) {
    b.begin("pinctrl@0")
        .string("compatible", COMPATIBLE)
        .cells("reg", &[0, base, 0x1000]);
    b.begin(bank)
        .prop("gpio-controller", &[])
        .cells("#gpio-cells", &[2])
        .cells("#interrupt-cells", &[3])
        .cells("phandle", &[bank_phandle])
        .end();
    b.begin("key-state")
        .prop("samsung,pins", b"gpa10-1\0")
        .cells("samsung,pin-function", &[15])
        .cells("phandle", &[state_phandle])
        .end();
    b.begin("wakeup-interrupt-controller")
        .string("compatible", "samsung,exynos7-wakeup-eint")
        .end();
    b.end();
}

fn blob(controllers: &[(u32, &str, u32)]) -> &'static [u8] {
    let mut b = FdtBuilder::new();
    for &(base, bank, phandle) in controllers {
        controller(&mut b, base, bank, phandle, phandle + 100);
    }
    Vec::leak(b.finish())
}

fn isolated(f: impl FnOnce() -> Result<(), &'static str>) -> TestResult {
    __reset_for_test();
    let r = result(f());
    __reset_for_test();
    r
}

/// The panther-shaped census binds: controllers, banks
/// and states are held, and a second probe is a no-op.
fn smoke_gs201_pinctrl_bind() -> TestResult {
    isolated(|| {
        let blob = blob(&[(0x180d_0000, "gpa10", 102), (0x180e_0000, "gpa8", 111)]);
        dt_probe(blob, "/pinctrl@0").map_err(|_| "probe binds")?;
        check(is_bound(), "census bound")?;
        let controllers = bound_controllers().ok_or("controllers held")?;
        check(controllers.len() == 2, "two controllers")?;
        check(
            controllers.iter().map(|c| c.banks.len()).sum::<usize>() == 2,
            "banks parsed",
        )?;
        check(
            controllers.iter().all(|c| c.wakeup_eint),
            "wakeup-EINT children seen",
        )?;
        check(states_audit_ok().is_some(), "audit recorded")?;
        dt_probe(blob, "/pinctrl@0").map_err(|_| "second probe no-op")?;
        Ok(())
    })
}
kernel_test_in!("drivers/platform", smoke_gs201_pinctrl_bind);

/// A duplicated controller base is ambiguous and refuses;
/// a tree without the node is not for this driver.
fn smoke_gs201_pinctrl_bind_refuses() -> TestResult {
    isolated(|| {
        let dup = blob(&[(0x180d_0000, "gpa10", 102), (0x180d_0000, "gpa8", 111)]);
        check(
            dt_probe(dup, "/pinctrl@0") == Err(ProbeError::BadDevice),
            "duplicate base refuses",
        )?;
        check(!is_bound(), "nothing bound after refusal")?;
        // A state phandle two controllers claim is ambiguous
        // for consumer resolution and refuses the census.
        let mut b = FdtBuilder::new();
        controller(&mut b, 0x180d_0000, "gpa10", 102, 202);
        controller(&mut b, 0x180e_0000, "gpa8", 111, 202);
        let dup_state: &'static [u8] = Vec::leak(b.finish());
        check(
            dt_probe(dup_state, "/pinctrl@0") == Err(ProbeError::BadDevice),
            "duplicate state phandle refuses",
        )?;
        check(!is_bound(), "nothing bound after state refusal")?;
        let empty = blob(&[]);
        check(
            dt_probe(empty, "/pinctrl@0") == Err(ProbeError::NotForThisDriver),
            "absent node does not bind",
        )?;
        Ok(())
    })
}
kernel_test_in!("drivers/platform", smoke_gs201_pinctrl_bind_refuses);

/// A named consumer state applies against the bound census
/// through a caller-supplied window; before bind, and for
/// an unknown name or phandle, it refuses writing nothing.
fn smoke_gs201_pinctrl_apply_bound() -> TestResult {
    isolated(|| {
        let consumer = PinctrlConsumer {
            node: String::from("/consumer@0"),
            compatible: Vec::new(),
            names: alloc::vec![String::from("default")],
            lists: alloc::vec![alloc::vec![202]],
            malformed: Vec::new(),
        };
        let mut fx = Fixture::new();
        check(
            apply_bound_consumer_state(
                &consumer,
                "default",
                &mut [(0x180d_0000, &mut fx as &mut dyn Mmio)],
            ) == Err(StateApplyError::NotBound),
            "unbound apply refuses",
        )?;
        let blob = blob(&[(0x180d_0000, "gpa10", 102)]);
        dt_probe(blob, "/pinctrl@0").map_err(|_| "probe binds")?;
        check(
            apply_bound_consumer_state(
                &consumer,
                "sleep",
                &mut [(0x180d_0000, &mut fx as &mut dyn Mmio)],
            ) == Err(StateApplyError::UnknownStateName {
                name: String::from("sleep"),
            }),
            "unknown name refuses",
        )?;
        check(
            apply_bound_state_set(&[999], &mut [(0x180d_0000, &mut fx as &mut dyn Mmio)])
                == Err(StateApplyError::UnresolvedPhandle(999)),
            "unknown phandle refuses",
        )?;
        check(fx.regs.iter().all(|&r| r == 0), "refusals wrote nothing")?;
        let applied = apply_bound_consumer_state(
            &consumer,
            "default",
            &mut [(0x180d_0000, &mut fx as &mut dyn Mmio)],
        )
        .map_err(|_| "default applies")?;
        check(applied == 1, "one state applied")?;
        // gpa10 is bank 7: CON at 0xe0, pin 1 function 15.
        check(fx.read32(0xe0) == 15 << 4, "applied function field")?;
        Ok(())
    })
}
kernel_test_in!("drivers/platform", smoke_gs201_pinctrl_apply_bound);
