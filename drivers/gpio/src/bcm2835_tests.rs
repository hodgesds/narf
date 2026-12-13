// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! BCM2711/BCM2835 GPIO fixtures: a Pi 4 shaped DT node (Linux
//! `bcm2711.dtsi` values under the `/soc` ranges) plus the register
//! discipline over a behavioural model (GPSET/GPCLR drive GPLEV,
//! GPEDS is write-1-to-clear).

extern crate alloc;

use super::*;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU32, Ordering};
use narf_firmware_fdt::pci::tests::{build_rooted, TreeNode};
use narf_kernel_test::{kernel_test_in, TestResult};

/// Behavioural register model: flat storage, except GPSET/GPCLR
/// writes set/clear the matching GPLEV bits and GPEDS writes clear
/// the bits written as 1.
#[derive(Debug)]
struct Model {
    regs: IrqSafeSpinLock<[u32; 64]>,
}

impl Default for Model {
    fn default() -> Self {
        Self {
            regs: IrqSafeSpinLock::new([0; 64]),
        }
    }
}

impl Model {
    fn peek(&self, off: u64) -> u32 {
        self.regs.lock()[(off / 4) as usize]
    }
    fn poke(&self, off: u64, val: u32) {
        self.regs.lock()[(off / 4) as usize] = val;
    }
}

impl BcmRegs for Model {
    fn read32(&self, off: u64) -> u32 {
        self.peek(off)
    }
    fn write32(&self, off: u64, val: u32) {
        let mut regs = self.regs.lock();
        match off {
            GPSET0 | 0x20 => {
                let lev = ((GPLEV0 + (off - GPSET0)) / 4) as usize;
                regs[lev] |= val;
            }
            GPCLR0 | 0x2c => {
                let lev = ((GPLEV0 + (off - GPCLR0)) / 4) as usize;
                regs[lev] &= !val;
            }
            GPEDS0 | 0x44 => {
                let eds = (off / 4) as usize;
                regs[eds] &= !val;
            }
            _ => regs[(off / 4) as usize] = val,
        }
    }
}

fn be(cells: &[u32]) -> Vec<u8> {
    cells.iter().flat_map(|c| c.to_be_bytes()).collect()
}

/// Pi 4 shape: root 2/1 cells, `/soc` 1/1 with the `bcm2711.dtsi`
/// ranges; `gpio@7e200000` with `reg = <0x7e200000 0xb4>`, two GIC
/// interrupt triples (`<0 113 4>`, `<0 114 4>`), `#gpio-cells =
/// <2>`, and two pinctrl child groups in the `bcm283x.dtsi` shape
/// (i2c1 pins 2/3 alt0 pull-up; a broadcast-function group).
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
    let gpio_reg = be(&[0x7e20_0000, 0xb4]);
    let gpio_irq = be(&[0, 113, 4, 0, 114, 4]);
    let i2c_pins = be(&[2, 3]);
    let alt0 = be(&[4]);
    let pull_up = be(&[2]);
    let uart_pins = be(&[14, 15]);
    let alt0_per_pin = be(&[4, 4]);
    let pull_none_down = be(&[0, 1]);
    let gpio_children = [
        TreeNode {
            name: "i2c1_gpio2",
            props: &[
                ("brcm,pins", &i2c_pins[..]),
                ("brcm,function", &alt0[..]),
                ("brcm,pull", &pull_up[..]),
            ],
            children: &[],
        },
        TreeNode {
            name: "uart0_gpio14",
            props: &[
                ("brcm,pins", &uart_pins[..]),
                ("brcm,function", &alt0_per_pin[..]),
                ("brcm,pull", &pull_none_down[..]),
            ],
            children: &[],
        },
    ];
    let soc_children = [TreeNode {
        name: "gpio@7e200000",
        props: &[
            ("compatible", b"brcm,bcm2711-gpio\0"),
            ("reg", &gpio_reg[..]),
            ("interrupts", &gpio_irq[..]),
            ("#gpio-cells", &two[..]),
        ],
        children: &gpio_children,
    }];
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

fn smoke_bcm_gpio_dt_parse_pi4() -> TestResult {
    let blob = pi4_tree();
    let node = match parse_node(&blob, "/soc/gpio@7e200000") {
        Ok(n) => n,
        Err(_) => return TestResult::Fail("gpio node did not parse"),
    };
    if node.chip != Chip::Bcm2711
        || node.reg != 0xfe20_0000
        || node.reg_size != 0xb4
        || node.interrupts != alloc::vec![0, 113, 4, 0, 114, 4]
        || node.gpio_cells != Some(2)
        || node.chip.pin_count() != 58
    {
        return TestResult::Fail("gpio parse mismatch");
    }
    let groups = parse_pin_groups(&blob, "/soc/gpio@7e200000", Chip::Bcm2711);
    if groups.len() != 2 {
        return TestResult::Fail("pin groups not parsed");
    }
    let i2c = &groups[0];
    if i2c.name != "i2c1_gpio2"
        || i2c.pins.len() != 2
        || i2c.pins[0].pin != 2
        || i2c.pins[0].function != Some(PinFunction::Alt0)
        || i2c.pins[0].pull != Some(GpioPull::Up)
        || i2c.pins[1].pull != Some(GpioPull::Up)
    {
        return TestResult::Fail("i2c pin group mismatch");
    }
    let uart = &groups[1];
    if uart.pins[0].pull != Some(GpioPull::None) || uart.pins[1].pull != Some(GpioPull::Down) {
        return TestResult::Fail("per-pin pull mismatch");
    }
    TestResult::Pass
}
kernel_test_in!("drivers-gpio", smoke_bcm_gpio_dt_parse_pi4);

fn smoke_bcm_gpio_fsel_set_clear_level() -> TestResult {
    let gpio = BcmGpio::new(String::from("gpio-test"), Chip::Bcm2711, Model::default());
    // Pin 42 is the Pi 4 ACT LED shape: bank 1, FSEL4 slot 2.
    if gpio.set_pin(42, true) != Err(GpioError::WrongDirection) {
        return TestResult::Fail("set on input pin not refused");
    }
    if gpio.set_function(42, PinFunction::Output).is_err()
        || gpio.function(42) != Ok(PinFunction::Output)
    {
        return TestResult::Fail("fsel output not programmed");
    }
    // FSEL4 (0x10) bits 8:6 == 1, nothing else disturbed.
    if gpio.regs.peek(GPFSEL0 + 16) != 1 << 6 {
        return TestResult::Fail("fsel register value mismatch");
    }
    if gpio.set_pin(42, true).is_err() || gpio.read_pin(42) != Ok(true) {
        return TestResult::Fail("GPSET did not raise GPLEV");
    }
    if gpio.set_pin(42, false).is_err() || gpio.read_pin(42) != Ok(false) {
        return TestResult::Fail("GPCLR did not drop GPLEV");
    }
    if gpio.set_function(58, PinFunction::Input) != Err(GpioError::InvalidPin) {
        return TestResult::Fail("pin 58 accepted on BCM2711");
    }
    // Alt-function encoding is not sequential: alt5 == 2.
    if gpio.set_function(2, PinFunction::Alt5).is_err()
        || gpio.regs.peek(GPFSEL0) != 2 << 6
        || gpio.function(2) != Ok(PinFunction::Alt5)
    {
        return TestResult::Fail("alt5 fsel encoding mismatch");
    }
    TestResult::Pass
}
kernel_test_in!("drivers-gpio", smoke_bcm_gpio_fsel_set_clear_level);

fn smoke_bcm_gpio_pull_2711_and_group_apply() -> TestResult {
    let gpio = BcmGpio::new(String::from("gpio-test"), Chip::Bcm2711, Model::default());
    // Pin 2 pull-up: PUP_PDN_CNTRL0 bits 5:4 == 1 (register
    // encoding, opposite of the DT binding's 2 = up).
    if gpio.set_pull(2, GpioPull::Up).is_err() || gpio.regs.peek(PUP_PDN_CNTRL0) != 1 << 4 {
        return TestResult::Fail("2711 pull-up encoding mismatch");
    }
    if gpio.set_pull(2, GpioPull::Down).is_err() || gpio.regs.peek(PUP_PDN_CNTRL0) != 2 << 4 {
        return TestResult::Fail("2711 pull-down encoding mismatch");
    }
    // Applying the parsed i2c group muxes pins 2/3 to alt0 with
    // pull-up.
    let blob = pi4_tree();
    let groups = parse_pin_groups(&blob, "/soc/gpio@7e200000", Chip::Bcm2711);
    if gpio.apply_pin_group(&groups[0]).is_err()
        || gpio.function(2) != Ok(PinFunction::Alt0)
        || gpio.function(3) != Ok(PinFunction::Alt0)
        || gpio.regs.peek(PUP_PDN_CNTRL0) != (1 << 4) | (1 << 6)
    {
        return TestResult::Fail("pin group apply mismatch");
    }
    // BCM2835 pull is refused, not half-applied.
    let old = BcmGpio::new(String::from("gpio-old"), Chip::Bcm2835, Model::default());
    if old.pin_count() != 54 || old.set_pull(2, GpioPull::Up) != Err(GpioError::BadHardware) {
        return TestResult::Fail("2835 pull not refused");
    }
    TestResult::Pass
}
kernel_test_in!("drivers-gpio", smoke_bcm_gpio_pull_2711_and_group_apply);

static IRQ_FIRED: AtomicU32 = AtomicU32::new(0);
fn record_irq(pin: u16) {
    IRQ_FIRED.fetch_add(1 << pin, Ordering::SeqCst);
}
fn other_irq(_pin: u16) {}

fn smoke_bcm_gpio_irq_detect_and_demux() -> TestResult {
    IRQ_FIRED.store(0, Ordering::SeqCst);
    let gpio = BcmGpio::new(String::from("gpio-test"), Chip::Bcm2711, Model::default());
    let cfg = GpioIrqConfig {
        level_triggered: false,
        polarity: 1,
    };
    if gpio
        .register_irq(17, GpioPull::Up, cfg, record_irq)
        .is_err()
    {
        return TestResult::Fail("register_irq failed");
    }
    // Falling-edge detect only; pin muxed to input.
    if gpio.regs.peek(GPFEN0) != 1 << 17
        || gpio.regs.peek(GPREN0) != 0
        || gpio.function(17) != Ok(PinFunction::Input)
    {
        return TestResult::Fail("event detect programming mismatch");
    }
    if gpio.register_irq(17, GpioPull::Up, cfg, other_irq) != Err(GpioError::AlreadyRegistered) {
        return TestResult::Fail("second handler not refused");
    }
    // Hardware raises GPEDS; demux clears it and calls the handler.
    gpio.regs.poke(GPEDS0, 1 << 17);
    if gpio.handle_irq() != 1
        || IRQ_FIRED.load(Ordering::SeqCst) != 1 << 17
        || gpio.regs.peek(GPEDS0) != 0
    {
        return TestResult::Fail("irq demux mismatch");
    }
    gpio.unregister_irq(17);
    if gpio.regs.peek(GPFEN0) != 0 {
        return TestResult::Fail("unregister left detect enabled");
    }
    gpio.regs.poke(GPEDS0, 1 << 17);
    if gpio.handle_irq() != 1 || IRQ_FIRED.load(Ordering::SeqCst) != 1 << 17 {
        return TestResult::Fail("handler fired after unregister");
    }
    TestResult::Pass
}
kernel_test_in!("drivers-gpio", smoke_bcm_gpio_irq_detect_and_demux);
