// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Regulator framework smokes: refcounted enable, constraint
//! clipping, deferred resolution, the PMIC provider over a
//! register model, and `regulator-fixed` + `*-supply`
//! resolution from a fixture tree. The DTB builder is adapted
//! from `clk/src/tests.rs`.

extern crate alloc;

use super::*;
use alloc::sync::Arc;
use alloc::vec::Vec;
use narf_kernel_test::{kernel_test_in, TestResult};

fn smoke_regulator_enable_refcounted_and_clipped() -> TestResult {
    let provider = Arc::new(FixedRegulator::new(1_800_000, false));
    let rail = match Regulator::from_provider(
        "vqmmc-test",
        provider.clone(),
        Constraints::fixed(1_800_000),
    ) {
        Ok(rail) => rail,
        Err(_) => return TestResult::Fail("fixed rail construction failed"),
    };
    if rail.enable().is_err() || rail.enable().is_err() {
        return TestResult::Fail("enable failed");
    }
    // Two consumers, one provider transition.
    if provider.transitions() != 1 || !rail.is_enabled() || rail.enable_count() != 2 {
        return TestResult::Fail("provider transition must be 0->1 only");
    }
    if rail.disable().is_err() || provider.transitions() != 1 {
        return TestResult::Fail("rail must stay up while a consumer holds it");
    }
    if rail.disable().is_err() || provider.transitions() != 2 || rail.is_enabled() {
        return TestResult::Fail("last consumer must drop the rail");
    }
    if rail.disable() != Err(RegulatorError::UnbalancedDisable) {
        return TestResult::Fail("unbalanced disable must be an error");
    }
    // Voltage windows clip to the board constraints: 1.8 V is
    // askable, 3.3 V is refused before the provider is touched.
    if rail.set_voltage_exact_uv(1_800_000) != Ok(1_800_000) {
        return TestResult::Fail("stated voltage must be askable");
    }
    if rail.set_voltage_uv(3_000_000, 3_600_000) != Err(RegulatorError::OutOfRange) {
        return TestResult::Fail("out-of-constraints window must be refused");
    }
    if rail.set_voltage_uv(0, 0) != Err(RegulatorError::InvalidRange) {
        return TestResult::Fail("empty window must be refused");
    }
    TestResult::Pass
}
kernel_test_in!("regulator", smoke_regulator_enable_refcounted_and_clipped);

fn smoke_regulator_always_on_and_gpio_switch() -> TestResult {
    let driven = Arc::new(IrqSafeSpinLock::new(Vec::new()));
    let sink = driven.clone();
    let provider = Arc::new(FixedRegulator::with_switch(
        5_000_000,
        false,
        Arc::new(move |on| {
            sink.lock().push(on);
            Ok(())
        }),
    ));
    let mut constraints = Constraints::fixed(5_000_000);
    constraints.always_on = true;
    let rail = match Regulator::from_provider("vbus-test", provider, constraints) {
        Ok(rail) => rail,
        Err(_) => return TestResult::Fail("always-on rail construction failed"),
    };
    // Enabled at construction through the switch; consumer
    // enable/disable never drops an always-on rail.
    if driven.lock().as_slice() != [true] || !rail.is_enabled() {
        return TestResult::Fail("always-on rail must drive its switch at registration");
    }
    if rail.enable().is_err() || rail.disable().is_err() {
        return TestResult::Fail("consumer enable/disable failed");
    }
    if driven.lock().as_slice() != [true] || !rail.is_enabled() {
        return TestResult::Fail("always-on rail must never be disabled");
    }
    TestResult::Pass
}
kernel_test_in!("regulator", smoke_regulator_always_on_and_gpio_switch);

/// Register model for the PMIC provider: 256 one-byte
/// registers, exactly the surface a rail table programs.
#[derive(Debug)]
struct RegModel {
    regs: IrqSafeSpinLock<[u8; 256]>,
}

impl RegBus for RegModel {
    fn read_reg(&self, reg: u8) -> Result<u8, RegulatorError> {
        Ok(self.regs.lock()[reg as usize])
    }
    fn write_reg(&self, reg: u8, value: u8) -> Result<(), RegulatorError> {
        self.regs.lock()[reg as usize] = value;
        Ok(())
    }
}

fn smoke_regulator_pmic_provider() -> TestResult {
    let bus = Arc::new(RegModel {
        regs: IrqSafeSpinLock::new([0; 256]),
    });
    // 1.8-3.3 V in 100 mV steps: selector 0..=15 in the low
    // nibble of 0x11, enable bit 2 of 0x10. The unrelated high
    // nibble / neighbouring bits must survive every write.
    bus.regs.lock()[0x10] = 0x01;
    bus.regs.lock()[0x11] = 0xa0;
    let desc = PmicRailDesc {
        min_uv: 1_800_000,
        max_uv: 3_300_000,
        step_uv: 100_000,
        enable_reg: 0x10,
        enable_bit: 2,
        vsel_reg: 0x11,
        vsel_mask: 0x0f,
        vsel_shift: 0,
    };
    let provider = match PmicRegulator::new(bus.clone(), desc) {
        Ok(provider) => Arc::new(provider),
        Err(_) => return TestResult::Fail("valid PMIC descriptor refused"),
    };
    let rail =
        match Regulator::from_provider("vqmmc-pmic-test", provider, desc.constraints(false, false))
        {
            Ok(rail) => rail,
            Err(_) => return TestResult::Fail("PMIC rail construction failed"),
        };
    if rail.set_voltage_exact_uv(1_800_000) != Ok(1_800_000) || bus.regs.lock()[0x11] != 0xa0 {
        return TestResult::Fail("1.8 V must program selector 0, preserving other bits");
    }
    if rail.set_voltage_exact_uv(3_300_000) != Ok(3_300_000)
        || bus.regs.lock()[0x11] != 0xaf
        || rail.voltage_uv() != 3_300_000
    {
        return TestResult::Fail("3.3 V must program selector 15");
    }
    // A window between steps refuses rather than rounding out.
    if rail.set_voltage_uv(1_810_000, 1_890_000) != Err(RegulatorError::OutOfRange) {
        return TestResult::Fail("between-steps window must be refused");
    }
    if rail.enable().is_err() || bus.regs.lock()[0x10] != 0x05 || !rail.is_enabled() {
        return TestResult::Fail("enable must set only the enable bit");
    }
    if rail.disable().is_err() || bus.regs.lock()[0x10] != 0x01 || rail.is_enabled() {
        return TestResult::Fail("disable must clear only the enable bit");
    }
    // Bad tables refuse at construction.
    let mut bad = desc;
    bad.step_uv = 70_000;
    if PmicRegulator::new(bus.clone(), bad).is_ok() {
        return TestResult::Fail("step that does not divide the range must refuse");
    }
    bad = desc;
    bad.vsel_mask = 0x03;
    if PmicRegulator::new(bus, bad).is_ok() {
        return TestResult::Fail("selector field narrower than the steps must refuse");
    }
    TestResult::Pass
}
kernel_test_in!("regulator", smoke_regulator_pmic_provider);

fn smoke_regulator_registry_deferred_then_resolves() -> TestResult {
    // A phandle/name no other regulator test touches.
    let phandle = 0xBE61_0001;
    if lookup(phandle).err() != Some(RegulatorError::Deferred) && !provider_registered(phandle) {
        return TestResult::Fail("unregistered provider must defer, not fail hard");
    }
    if provider_registered(phandle) {
        return TestResult::Pass;
    }
    let rail = match register_provider(
        phandle,
        "phy-test-rail",
        Arc::new(FixedRegulator::new(3_300_000, false)),
        Constraints::fixed(3_300_000),
    ) {
        Ok(rail) => rail,
        Err(_) => return TestResult::Fail("registration failed"),
    };
    let by_phandle = match lookup(phandle) {
        Ok(rail) => rail,
        Err(_) => return TestResult::Fail("registered provider must resolve"),
    };
    let by_name = match lookup_by_name("phy-test-rail") {
        Ok(rail) => rail,
        Err(_) => return TestResult::Fail("registered name must resolve"),
    };
    // Every resolution shares one refcount.
    if by_phandle.enable().is_err() || !by_name.is_enabled() || rail.enable_count() != 1 {
        return TestResult::Fail("consumers of one rail must share the refcount");
    }
    if by_name.disable().is_err() || rail.is_enabled() {
        return TestResult::Fail("last disable must drop the rail");
    }
    // Re-registering a live rail is refused, not a refcount reset.
    if register_provider(
        phandle,
        "phy-test-rail-2",
        Arc::new(FixedRegulator::new(3_300_000, false)),
        Constraints::fixed(3_300_000),
    )
    .err()
        != Some(RegulatorError::Duplicate)
    {
        return TestResult::Fail("duplicate phandle must be refused");
    }
    TestResult::Pass
}
kernel_test_in!("regulator", smoke_regulator_registry_deferred_then_resolves);

fn smoke_regulator_supply_names_and_steps() -> TestResult {
    if supply_name_from_property("vmmc-supply") != Some("vmmc")
        || supply_name_from_property("phy-supply") != Some("phy")
        || supply_name_from_property("-supply").is_some()
        || supply_name_from_property("regulator-name").is_some()
    {
        return TestResult::Fail("supply property names must parse exactly");
    }
    let c = Constraints {
        min_uv: 800_000,
        max_uv: 1_200_000,
        always_on: false,
        boot_on: false,
    };
    if select_step_voltage(c, 25_000, 990_000, 1_050_000) != Some(1_000_000)
        || select_step_voltage(c, 25_000, 1_001_000, 1_024_000).is_some()
        || select_step_voltage(c, 0, 0, 2_000_000).is_some()
    {
        return TestResult::Fail("step selection must stay inside the window");
    }
    TestResult::Pass
}
kernel_test_in!("regulator", smoke_regulator_supply_names_and_steps);

// ── Fixture DTB (adapted from clk tests) ───────────────────────

struct TreeNode<'a> {
    name: &'a str,
    props: &'a [(&'a str, &'a [u8])],
    children: &'a [TreeNode<'a>],
}

fn emit(s: &mut Vec<u8>, strings: &mut Vec<u8>, node: &TreeNode<'_>) {
    s.extend_from_slice(&fdt::FDT_BEGIN_NODE.to_be_bytes());
    s.extend_from_slice(node.name.as_bytes());
    s.push(0);
    while s.len() % 4 != 0 {
        s.push(0);
    }
    for (name, value) in node.props {
        let off = strings.len() as u32;
        strings.extend_from_slice(name.as_bytes());
        strings.push(0);
        s.extend_from_slice(&fdt::FDT_PROP.to_be_bytes());
        s.extend_from_slice(&(value.len() as u32).to_be_bytes());
        s.extend_from_slice(&off.to_be_bytes());
        s.extend_from_slice(value);
        while s.len() % 4 != 0 {
            s.push(0);
        }
    }
    for child in node.children {
        emit(s, strings, child);
    }
    s.extend_from_slice(&fdt::FDT_END_NODE.to_be_bytes());
}

fn build_tree(root: &[TreeNode<'_>]) -> Vec<u8> {
    let mut s = Vec::new();
    let mut strings = Vec::new();
    let top = TreeNode {
        name: "",
        props: &[],
        children: root,
    };
    emit(&mut s, &mut strings, &top);
    s.extend_from_slice(&fdt::FDT_END.to_be_bytes());
    let off_struct = 40u32 + 16;
    let off_strings = off_struct + s.len() as u32;
    let total = off_strings + strings.len() as u32;
    let mut out = Vec::new();
    for v in [
        fdt::FDT_MAGIC,
        total,
        off_struct,
        off_strings,
        40,
        17,
        16,
        0,
        strings.len() as u32,
        s.len() as u32,
    ] {
        out.extend_from_slice(&v.to_be_bytes());
    }
    out.extend_from_slice(&[0; 16]);
    out.extend_from_slice(&s);
    out.extend_from_slice(&strings);
    out
}

fn be(cells: &[u32]) -> Vec<u8> {
    cells.iter().flat_map(|c| c.to_be_bytes()).collect()
}

fn smoke_regulator_dt_fixed_and_supply_resolution() -> TestResult {
    // A 3.3 V fixed vmmc rail, a GPIO-switched 5 V vbus rail
    // (must not register unswitched), a disabled rail, and an
    // mmc consumer declaring vmmc-supply only.
    let vmmc_ph = be(&[0xBE61_0010]);
    let vbus_ph = be(&[0xBE61_0011]);
    let disabled_ph = be(&[0xBE61_0012]);
    let uv33 = be(&[3_300_000]);
    let uv50 = be(&[5_000_000]);
    let gpio = be(&[0xBE61_0099, 4, 0]);
    let children = [
        TreeNode {
            name: "regulator-vmmc",
            props: &[
                ("compatible", b"regulator-fixed\0"),
                ("regulator-name", b"vmmc-test-dt\0"),
                ("regulator-min-microvolt", &uv33[..]),
                ("regulator-max-microvolt", &uv33[..]),
                ("phandle", &vmmc_ph[..]),
            ],
            children: &[],
        },
        TreeNode {
            name: "regulator-vbus",
            props: &[
                ("compatible", b"regulator-fixed\0"),
                ("regulator-name", b"vbus-test-dt\0"),
                ("regulator-min-microvolt", &uv50[..]),
                ("regulator-max-microvolt", &uv50[..]),
                ("gpio", &gpio[..]),
                ("phandle", &vbus_ph[..]),
            ],
            children: &[],
        },
        TreeNode {
            name: "regulator-off",
            props: &[
                ("compatible", b"regulator-fixed\0"),
                ("regulator-name", b"off-test-dt\0"),
                ("regulator-min-microvolt", &uv33[..]),
                ("regulator-max-microvolt", &uv33[..]),
                ("phandle", &disabled_ph[..]),
                ("status", b"disabled\0"),
            ],
            children: &[],
        },
        TreeNode {
            name: "mmc@0",
            props: &[
                ("vmmc-supply", &vmmc_ph[..]),
                ("vqmmc-supply", &vbus_ph[..]),
            ],
            children: &[],
        },
    ];
    let blob = build_tree(&children);
    let first = register_dt_fixed_regulators(&blob);
    if first > 1 || !provider_registered(0xBE61_0010) {
        return TestResult::Fail("exactly the unswitched fixed rail must register");
    }
    if provider_registered(0xBE61_0011) || provider_registered(0xBE61_0012) {
        return TestResult::Fail("GPIO-switched/disabled rails must not register");
    }
    // Idempotent: a second scan registers nothing new and the
    // live rail keeps its refcount.
    if register_dt_fixed_regulators(&blob) != 0 {
        return TestResult::Fail("fixed-rail scan must be idempotent");
    }
    match enable_dt_supply(&blob, "/mmc@0", "vmmc") {
        Ok(rail) => {
            if rail.voltage_uv() != 3_300_000 || !rail.is_enabled() {
                return TestResult::Fail("vmmc-supply must resolve enabled at 3.3 V");
            }
            if rail.disable().is_err() {
                return TestResult::Fail("vmmc disable failed");
            }
        }
        Err(_) => return TestResult::Fail("declared vmmc-supply must resolve"),
    }
    // Declared but unregistered (GPIO-switched): Deferred.
    // Undeclared: NotFound. The two must not collapse.
    if resolve_dt_supply(&blob, "/mmc@0", "vqmmc").err() != Some(RegulatorError::Deferred) {
        return TestResult::Fail("unregistered declared supply must defer");
    }
    if resolve_dt_supply(&blob, "/mmc@0", "phy").err() != Some(RegulatorError::NotFound) {
        return TestResult::Fail("undeclared supply must be NotFound");
    }
    TestResult::Pass
}
kernel_test_in!("regulator", smoke_regulator_dt_fixed_and_supply_resolution);
