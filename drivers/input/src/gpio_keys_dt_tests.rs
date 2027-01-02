// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Fixture tests for the `gpio-keys` DT binding: the
//! panther-shaped volume keys bind admitted and stay
//! unarmed fail-closed (the fixture tree lists no
//! per-pin GIC interrupts, so wiring refuses before any
//! register access), an unresolved pinmux state
//! refuses, and a tree without the node does not bind.
//! The armed sequencing is host-tested over fixture
//! register files in `gpio_keys_wire`.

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

/// Panther-shaped tree at reduced size: alive/far-alive
/// controllers with the key states, plus the merged
/// `gpio_keys` volume buttons (flags cell 15,
/// wakeup-source). Values are fixture data.
fn blob(state_phandles: &[u32]) -> &'static [u8] {
    let mut b = FdtBuilder::new();
    b.begin("pinctrl@180D0000")
        .string("compatible", "google,gs201-pinctrl")
        .cells("reg", &[0, 0x180d_0000, 0x1000]);
    b.begin("gpa10")
        .prop("gpio-controller", &[])
        .cells("#gpio-cells", &[2])
        .cells("#interrupt-cells", &[3])
        .cells("phandle", &[102])
        .end();
    b.begin("key-voldown")
        .prop("samsung,pins", b"gpa10-1\0")
        .cells("samsung,pin-function", &[15])
        .cells("phandle", &[42])
        .end();
    b.end();
    b.begin("pinctrl@180E0000")
        .string("compatible", "google,gs201-pinctrl")
        .cells("reg", &[0, 0x180e_0000, 0x1000]);
    b.begin("gpa8")
        .prop("gpio-controller", &[])
        .cells("#gpio-cells", &[2])
        .cells("#interrupt-cells", &[3])
        .cells("phandle", &[111])
        .end();
    b.begin("key-volup")
        .prop("samsung,pins", b"gpa8-5\0")
        .cells("samsung,pin-function", &[15])
        .cells("phandle", &[43])
        .end();
    b.end();
    b.begin("gpio_keys")
        .string("compatible", COMPATIBLE)
        .string("pinctrl-names", "default")
        .cells("pinctrl-0", state_phandles);
    b.begin("button@1")
        .string("label", "gpio-keys: KEY_VOLUMEDOWN")
        .cells("linux,code", &[114])
        .cells("gpios", &[102, 1, 15])
        .prop("wakeup-source", &[])
        .end();
    b.begin("button@2")
        .string("label", "gpio-keys: KEY_VOLUMEUP")
        .cells("linux,code", &[115])
        .cells("gpios", &[111, 5, 15])
        .prop("wakeup-source", &[])
        .end();
    b.end();
    Vec::leak(b.finish())
}

fn isolated(f: impl FnOnce() -> Result<(), &'static str>) -> TestResult {
    __reset_for_test();
    let r = result(f());
    __reset_for_test();
    r
}

/// Both volume keys bind admitted against their banks,
/// both pinmux states resolve, power stays PMIC, and
/// wiring refuses fail-closed (no per-pin interrupts in
/// the fixture) leaving the device bound and unarmed.
fn smoke_gpio_keys_dt_bind() -> TestResult {
    isolated(|| {
        dt_probe(blob(&[42, 43]), "/gpio_keys").map_err(|_| "probe binds")?;
        check(is_bound(), "buttons bound")?;
        let keys = bound_keys().ok_or("keys held")?;
        check(keys.len() == 2, "two buttons")?;
        check(
            keys[0].code == 114 && keys[0].bank == "gpa10" && keys[0].pin == 1,
            "volume-down resolved",
        )?;
        check(
            keys[1].code == 115 && keys[1].bank == "gpa8" && keys[1].pin == 5,
            "volume-up resolved",
        )?;
        check(
            keys.iter().all(|k| k.wakeup_source && k.active_low),
            "wakeup + polarity admitted",
        )?;
        check(bound_states_resolved() == Some(2), "states resolved")?;
        check(
            bound_power_key_source() == Some(PowerKeySource::NotGpio),
            "power is PMIC, not invented",
        )?;
        check(!is_armed(), "fixture wiring refuses, unarmed")?;
        check(arm_refusal().is_some(), "refusal recorded")?;
        check(!wakeup_armed(), "wake-from-suspend not claimed")?;
        check(evdev_device_id().is_none(), "no evdev device unarmed")?;
        Ok(())
    })
}
kernel_test_in!("drivers/input", smoke_gpio_keys_dt_bind);

/// A `pinctrl-0` state that resolves nowhere refuses
/// the whole node rather than half-binding it.
fn smoke_gpio_keys_dt_bind_refuses() -> TestResult {
    isolated(|| {
        check(
            dt_probe(blob(&[42, 999]), "/gpio_keys") == Err(ProbeError::BadDevice),
            "unresolved state refuses",
        )?;
        check(!is_bound(), "nothing bound after refusal")?;
        Ok(())
    })
}
kernel_test_in!("drivers/input", smoke_gpio_keys_dt_bind_refuses);
