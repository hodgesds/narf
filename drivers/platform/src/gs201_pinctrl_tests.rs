// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Fixture tests for the GS201 pinctrl DT binding: a
//! panther-shaped tree binds as a census, a structurally
//! ambiguous tree refuses, and a tree without the node
//! does not bind.

use alloc::vec::Vec;

use narf_bus::of_cpu::FdtBuilder;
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

/// One controller node with a bank, a pinmux state and a
/// wakeup-EINT child, shaped like the stock panther tree
/// at reduced size. Values are fixture data.
fn controller(b: &mut FdtBuilder, base: u32, bank: &str, bank_phandle: u32) {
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
        .cells("phandle", &[bank_phandle + 100])
        .end();
    b.begin("wakeup-interrupt-controller")
        .string("compatible", "samsung,exynos7-wakeup-eint")
        .end();
    b.end();
}

fn blob(controllers: &[(u32, &str, u32)]) -> &'static [u8] {
    let mut b = FdtBuilder::new();
    for &(base, bank, phandle) in controllers {
        controller(&mut b, base, bank, phandle);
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
        let empty = blob(&[]);
        check(
            dt_probe(empty, "/pinctrl@0") == Err(ProbeError::NotForThisDriver),
            "absent node does not bind",
        )?;
        Ok(())
    })
}
kernel_test_in!("drivers/platform", smoke_gs201_pinctrl_bind_refuses);
