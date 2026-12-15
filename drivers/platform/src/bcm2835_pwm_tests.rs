// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Fixture smokes: DT discovery against a Pi 4 shaped
//! tree (Linux `bcm2711.dtsi` node values), tick
//! conversion, and the configure/enable/disable register
//! sequences against a register model.

use alloc::sync::Arc;
use alloc::vec::Vec;

use narf_firmware_fdt::pci::tests::{build_rooted, TreeNode};
use narf_kernel_test::{kernel_test_in, TestResult};
use narf_lib::sync::IrqSafeSpinLock;

use super::*;

#[derive(Debug)]
struct Model {
    inner: IrqSafeSpinLock<Vec<(usize, u32)>>,
}

impl Default for Model {
    fn default() -> Self {
        Self {
            inner: IrqSafeSpinLock::new(Vec::new()),
        }
    }
}

impl Model {
    fn reg(&self, off: usize) -> u32 {
        self.inner
            .lock()
            .iter()
            .find(|(o, _)| *o == off)
            .map(|(_, v)| *v)
            .unwrap_or(0)
    }
}

impl PwmIo for Model {
    fn read32(&self, off: usize) -> u32 {
        self.reg(off)
    }
    fn write32(&self, off: usize, val: u32) {
        let mut inner = self.inner.lock();
        if let Some(slot) = inner.iter_mut().find(|(o, _)| *o == off) {
            slot.1 = val;
        } else {
            inner.push((off, val));
        }
    }
}

impl PwmIo for Arc<Model> {
    fn read32(&self, off: usize) -> u32 {
        (**self).read32(off)
    }
    fn write32(&self, off: usize, val: u32) {
        (**self).write32(off, val)
    }
}

fn be(cells: &[u32]) -> Vec<u8> {
    cells.iter().flat_map(|c| c.to_be_bytes()).collect()
}

/// Pi 4 shape: `/soc` ranges as in `bcm2711.dtsi`, CPRMAN
/// provider, both PWM controllers with the PWM clock,
/// assigned 10 MHz rate, and `#pwm-cells = <2>`.
fn pi4_tree() -> Vec<u8> {
    let two = be(&[2]);
    let one = be(&[1]);
    let soc_ranges = be(&[
        0x7e00_0000,
        0,
        0xfe00_0000,
        0x0180_0000,
        0x7c00_0000,
        0,
        0xfc00_0000,
        0x0200_0000,
        0x4000_0000,
        0,
        0xff80_0000,
        0x0080_0000,
    ]);
    let cprman_phandle = be(&[0x11]);
    let pwm0_phandle = be(&[0x21]);
    let pwm1_phandle = be(&[0x22]);
    let pwm0_reg = be(&[0x7e20_c000, 0x28]);
    let pwm1_reg = be(&[0x7e20_c800, 0x28]);
    let pwm_clk = be(&[0x11, 30]);
    let assigned = be(&[10_000_000]);
    let soc_children = [
        TreeNode {
            name: "cprman@7e101000",
            props: &[
                ("compatible", b"brcm,bcm2711-cprman\0"),
                ("phandle", &cprman_phandle[..]),
                ("#clock-cells", &one[..]),
            ],
            children: &[],
        },
        TreeNode {
            name: "pwm@7e20c000",
            props: &[
                ("compatible", b"brcm,bcm2835-pwm\0"),
                ("phandle", &pwm0_phandle[..]),
                ("reg", &pwm0_reg[..]),
                ("clocks", &pwm_clk[..]),
                ("assigned-clock-rates", &assigned[..]),
                ("#pwm-cells", &two[..]),
            ],
            children: &[],
        },
        TreeNode {
            name: "pwm@7e20c800",
            props: &[
                ("compatible", b"brcm,bcm2835-pwm\0"),
                ("phandle", &pwm1_phandle[..]),
                ("reg", &pwm1_reg[..]),
                ("clocks", &pwm_clk[..]),
                ("assigned-clock-rates", &assigned[..]),
                ("#pwm-cells", &two[..]),
            ],
            children: &[],
        },
    ];
    build_rooted(
        &[("#address-cells", &two[..]), ("#size-cells", &one[..])],
        &[TreeNode {
            name: "soc",
            props: &[
                ("#address-cells", &one[..]),
                ("#size-cells", &one[..]),
                ("ranges", &soc_ranges[..]),
            ],
            children: &soc_children,
        }],
    )
}

fn smoke_bcm_pwm_dt_parse_pi4() -> TestResult {
    let blob = pi4_tree();
    let pwm0 = match parse_node(&blob, "/soc/pwm@7e20c000") {
        Ok(n) => n,
        Err(_) => return TestResult::Fail("pwm0 node did not parse"),
    };
    let pwm1 = match parse_node(&blob, "/soc/pwm@7e20c800") {
        Ok(n) => n,
        Err(_) => return TestResult::Fail("pwm1 node did not parse"),
    };
    if pwm0.reg != 0xfe20_c000
        || pwm1.reg != 0xfe20_c800
        || pwm0.reg_size != 0x28
        || pwm0.phandle != 0x21
        || pwm1.phandle != 0x22
        || pwm0.clock != Some((0x11, 30))
        || pwm0.assigned_rate_hz != Some(10_000_000)
    {
        return TestResult::Fail("pwm parse mismatch");
    }
    if parse_node(&blob, "/soc/cprman@7e101000") != Err(DtError::NotOurs) {
        return TestResult::Fail("non-pwm node claimed");
    }
    TestResult::Pass
}
kernel_test_in!("drivers-platform", smoke_bcm_pwm_dt_parse_pi4);

fn cfg(freq: u32, duty_ns: u64, polarity: Polarity) -> PwmConfig {
    PwmConfig {
        frequency_hz: freq,
        duty_cycle_ns: duty_ns,
        polarity,
    }
}

fn smoke_bcm_pwm_ticks() -> TestResult {
    // 10 MHz clock, 1 kHz period, 25% duty.
    if ticks(10_000_000, &cfg(1_000, 250_000, Polarity::Normal)) != Some((10_000, 2_500)) {
        return TestResult::Fail("tick conversion mismatch");
    }
    // Full and zero duty are representable.
    if ticks(10_000_000, &cfg(1_000, 1_000_000, Polarity::Normal)) != Some((10_000, 10_000))
        || ticks(10_000_000, &cfg(1_000, 0, Polarity::Normal)) != Some((10_000, 0))
    {
        return TestResult::Fail("tick extremes mismatch");
    }
    for (rate, config) in [
        (0, cfg(1_000, 1, Polarity::Normal)),
        (10_000_000, cfg(0, 1, Polarity::Normal)),
        // Duty longer than the period.
        (10_000_000, cfg(1_000, 1_000_001, Polarity::Normal)),
        // Period ticks overflow the 32-bit RNG register.
        (u64::MAX / 2, cfg(1, 1, Polarity::Normal)),
    ] {
        if ticks(rate, &config).is_some() {
            return TestResult::Fail("unrepresentable ticks accepted");
        }
    }
    TestResult::Pass
}
kernel_test_in!("drivers-platform", smoke_bcm_pwm_ticks);

fn smoke_bcm_pwm_configure_enable_disable() -> TestResult {
    let model = Arc::new(Model::default());
    let dev = Pwm::new(model.clone(), Some(10_000_000), None);
    if dev.channel_count() != 2 {
        return TestResult::Fail("channel count mismatch");
    }
    if dev.enable_channel(0) != Err(PwmError::InvalidConfig) {
        return TestResult::Fail("enable before configure accepted");
    }
    if dev.configure(2, &cfg(1_000, 1, Polarity::Normal)) != Err(PwmError::InvalidChannel) {
        return TestResult::Fail("invalid channel accepted");
    }
    if dev
        .configure(0, &cfg(1_000, 250_000, Polarity::Normal))
        .is_err()
        || dev.enable_channel(0).is_err()
    {
        return TestResult::Fail("channel 0 configure/enable failed");
    }
    if model.reg(REG_RNG1) != 10_000 || model.reg(REG_DAT1) != 2_500 || model.reg(REG_CTL) != 0x81 {
        return TestResult::Fail("channel 0 programming mismatch");
    }
    // Channel 1 inversed: its field sits at bit 8 and
    // channel 0's bits are preserved.
    if dev
        .configure(1, &cfg(2_000, 125_000, Polarity::Inversed))
        .is_err()
        || dev.enable_channel(1).is_err()
    {
        return TestResult::Fail("channel 1 configure/enable failed");
    }
    if model.reg(REG_RNG2) != 5_000 || model.reg(REG_DAT2) != 1_250 || model.reg(REG_CTL) != 0x9181
    {
        return TestResult::Fail("channel 1 programming mismatch");
    }
    // Disable rests flat low: PWEN and POLA clear, the
    // other channel untouched.
    if dev.disable_channel(1).is_err() || model.reg(REG_CTL) != 0x8081 {
        return TestResult::Fail("disable programming mismatch");
    }
    // Unknown clock rate: refuse rather than guess ticks.
    let blind = Pwm::new(Model::default(), None, None);
    if blind.configure(0, &cfg(1_000, 250_000, Polarity::Normal)) != Err(PwmError::HardwareError) {
        return TestResult::Fail("configure without rate accepted");
    }
    TestResult::Pass
}
kernel_test_in!("drivers-platform", smoke_bcm_pwm_configure_enable_disable);
