// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Smokes for the table-driven Intel GPIO controller: the generated
//! SoC tables, ACPI GPIO number translation against Linux's Tiger
//! Lake-LP layout (also Alder Lake-P, `INTC1055`), pad programming, and
//! the interrupt path over RAM standing in for the community registers.

extern crate alloc;

use alloc::boxed::Box;
use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU32, Ordering};

use narf_interrupts::IrqStatus;
use narf_kernel_test::{kernel_test_in, TestResult};

use super::*;
use crate::intel_pinctrl_tables::{BY_HID, TGLLP_SOC_DATA};

fn result(r: Result<(), &'static str>) -> TestResult {
    match r {
        Ok(()) => TestResult::Pass,
        Err(e) => TestResult::Fail(e),
    }
}

fn smoke_intel_pinctrl_tables_consistent() -> TestResult {
    result((|| {
        for (hid, soc) in BY_HID {
            let mut gpios: Vec<(u16, u16)> = Vec::new();
            for c in soc.communities {
                let end = c.pin_base + c.npins;
                let mut regs: Vec<u8> = Vec::new();
                for g in c.groups {
                    if g.size == 0 || g.size > 32 {
                        return Err("pad group size must be 1..=32");
                    }
                    if g.base < c.pin_base || g.base + u16::from(g.size) > end {
                        return Err("pad group outside its community");
                    }
                    if regs.contains(&g.reg_num) {
                        return Err("two pad groups share a register");
                    }
                    regs.push(g.reg_num);
                    if let Some(b) = g.gpio_base {
                        gpios.push((b, b + u16::from(g.size)));
                    }
                }
                if c.ie_offset <= c.is_offset {
                    return Err("GPI_IE must follow GPI_IS");
                }
            }
            gpios.sort_unstable();
            if gpios.windows(2).any(|w| w[0].1 > w[1].0) {
                return Err("overlapping GPIO ranges");
            }
            // Every GPIO number round-trips to its own group's pad.
            for &(start, end) in &gpios {
                for gpio in start..end {
                    let pad = soc
                        .gpio_to_pad(gpio)
                        .ok_or("mapped GPIO did not translate")?;
                    let c = soc.communities[pad.community];
                    let g = c.groups[pad.group];
                    if g.gpio_base != Some(gpio - u16::from(pad.bit))
                        || pad.pin != g.base + u16::from(pad.bit)
                        || pad.padno != pad.pin - c.pin_base
                    {
                        return Err("GPIO translation inconsistent");
                    }
                }
            }
            if hid.is_empty() || soc.gpio_count() == 0 {
                return Err("empty table");
            }
        }
        Ok(())
    })())
}
kernel_test_in!("drivers-gpio", smoke_intel_pinctrl_tables_consistent);

fn smoke_intel_pinctrl_tgllp_gpio_numbers() -> TestResult {
    result((|| {
        // Alder Lake-P reports INTC1055, which Linux drives with the
        // Tiger Lake-LP table, as does INT34C5.
        for hid in ["INTC1055", "INT34C5"] {
            let soc = IntelSocDesc::for_hid(hid).ok_or("TGL-LP HID missing")?;
            if soc != &TGLLP_SOC_DATA {
                return Err("HID mapped to the wrong table");
            }
        }
        let soc = &TGLLP_SOC_DATA;
        let pad = |gpio| soc.gpio_to_pad(gpio);
        // GPP_B: GPIOs 0-25 are pins 0-25 of community 0.
        if pad(25)
            != Some(PadRef {
                community: 0,
                group: 0,
                pin: 25,
                padno: 25,
                bit: 25,
            })
        {
            return Err("GPP_B pad 25");
        }
        // 26-31 are the gap before GPP_T.
        if (26..32).any(|g| pad(g).is_some()) {
            return Err("the gap after GPP_B must not translate");
        }
        // GPP_T starts at GPIO 32 = pin 26, register 1 bit 0.
        if pad(34)
            != Some(PadRef {
                community: 0,
                group: 1,
                pin: 28,
                padno: 28,
                bit: 2,
            })
        {
            return Err("GPP_T pad 2");
        }
        // GPP_S opens community 1 at GPIO 96 = pin 67, pad 0.
        if pad(96)
            != Some(PadRef {
                community: 1,
                group: 0,
                pin: 67,
                padno: 0,
                bit: 0,
            })
        {
            return Err("GPP_S pad 0");
        }
        // GPP_R pad 1, last community.
        if pad(353)
            != Some(PadRef {
                community: 3,
                group: 0,
                pin: 261,
                padno: 1,
                bit: 1,
            })
        {
            return Err("GPP_R pad 1");
        }
        // HVCMOS, JTAG and SPI have no GPIO numbers.
        if soc.gpio_count() != 360 || pad(360).is_some() {
            return Err("GPIO space must end after GPP_R");
        }
        Ok(())
    })())
}
kernel_test_in!("drivers-gpio", smoke_intel_pinctrl_tgllp_gpio_numbers);

fn smoke_intel_pinctrl_trigger_programming() -> TestResult {
    result((|| {
        let cfg = |level, polarity| GpioIrqConfig {
            level_triggered: level,
            polarity,
        };
        // Pad in native function 2, TX on, routed to SCI.
        let old = (2 << 10) | PADCFG0_GPIORXDIS | PADCFG0_GPIROUTSCI | (2 << 25);
        let base = PADCFG0_GPIOTXDIS;
        let cases = [
            (cfg(true, 0), base | PADCFG0_RXEVCFG_LEVEL),
            (cfg(true, 1), base | PADCFG0_RXEVCFG_LEVEL | PADCFG0_RXINV),
            (cfg(false, 0), base | PADCFG0_RXEVCFG_EDGE),
            // Falling edge is the edge setting plus RXINV, as Linux.
            (cfg(false, 1), base | PADCFG0_RXEVCFG_EDGE | PADCFG0_RXINV),
            (cfg(false, 2), base | PADCFG0_RXEVCFG_EDGE_BOTH),
        ];
        for (irq, want) in cases {
            if padcfg0_for_irq(old, irq) != Some(want) {
                return Err("PADCFG0 trigger programming drifted from Linux");
            }
        }
        // Level ActiveBoth reads as active-low, as gpiolib-acpi.
        if padcfg0_for_irq(old, cfg(true, 2)) != Some(base | PADCFG0_RXEVCFG_LEVEL | PADCFG0_RXINV)
        {
            return Err("level ActiveBoth must program as level active-low");
        }
        Ok(())
    })())
}
kernel_test_in!("drivers-gpio", smoke_intel_pinctrl_trigger_programming);

// ── Interrupt path over RAM ────────────────────────────────────────

const WINDOW: usize = 0x1000;
const PADBAR: u32 = 0x400;

struct Fake {
    windows: Vec<*mut u32>,
}

impl Fake {
    fn new(revision: u32) -> Self {
        let mut windows = Vec::new();
        for _ in TGLLP_SOC_DATA.communities {
            let w: &'static mut [u32] = Box::leak(alloc::vec![0u32; WINDOW / 4].into_boxed_slice());
            w[0] = revision << 16; // REVID
            w[3] = PADBAR;
            windows.push(w.as_mut_ptr());
        }
        Self { windows }
    }
    fn regs(&self) -> Vec<Option<CommunityRegs>> {
        self.windows
            .iter()
            // SAFETY: each window is a leaked RAM buffer of WINDOW bytes.
            .map(|&w| unsafe { probe_regs(w as u64, WINDOW as u64) })
            .collect()
    }
    fn get(&self, community: usize, off: usize) -> u32 {
        // SAFETY: in-bounds read of the leaked buffer; only raw
        // pointers to it exist.
        unsafe { core::ptr::read_volatile(self.windows[community].add(off / 4)) }
    }
    fn set(&self, community: usize, off: usize, v: u32) {
        // SAFETY: in-bounds write of the leaked buffer; only raw
        // pointers to it exist.
        unsafe { core::ptr::write_volatile(self.windows[community].add(off / 4), v) }
    }
}

static FIRED: AtomicU32 = AtomicU32::new(0);
static LAST: AtomicU32 = AtomicU32::new(u32::MAX);

fn on_pin(gpio: u16) {
    FIRED.fetch_add(1, Ordering::SeqCst);
    LAST.store(u32::from(gpio), Ordering::SeqCst);
}
fn other_pin(_gpio: u16) {}

fn smoke_intel_pinctrl_interrupt_path() -> TestResult {
    FIRED.store(0, Ordering::SeqCst);
    LAST.store(u32::MAX, Ordering::SeqCst);
    let fake = Fake::new(0x94);
    let regs = fake.regs();
    if regs.iter().any(|r| r.is_none_or(|r| r.stride != 16)) {
        return TestResult::Fail("REVID 0x94 must probe with 16-byte pads");
    }
    let ctrl = IntelPinctrl::new(String::from("\\_SB.PC00.GPI0"), &TGLLP_SOC_DATA, regs);
    let c0 = TGLLP_SOC_DATA.communities[0];
    let (hostown, is, ie) = (
        usize::from(c0.hostown_offset),
        usize::from(c0.is_offset),
        usize::from(c0.ie_offset),
    );
    result((|| {
        ctrl.mask_all();
        if fake.get(0, ie + 4) != 0 {
            return Err("mask_all must clear GPI_IE");
        }
        // GPIO 34 = GPP_T bit 2 (register 1), pad 28; GPIO 0 = GPP_B
        // bit 0. Host owns both; GPIO 1 stays in ACPI mode.
        fake.set(0, hostown + 4, 1 << 2);
        fake.set(0, hostown, 1 << 0);

        let low_level = GpioIrqConfig {
            level_triggered: true,
            polarity: 1,
        };
        ctrl.register_irq(34, GpioPull::Up, low_level, on_pin)
            .map_err(|_| "GPIO 34 request failed")?;
        let cfg0 = fake.get(0, PADBAR as usize + 28 * 16);
        if (cfg0 >> 25) & 3 != 0 || cfg0 & PADCFG0_RXINV == 0 || cfg0 & PADCFG0_GPIOTXDIS == 0 {
            return Err("level-low pad programmed wrong");
        }
        if (fake.get(0, PADBAR as usize + 28 * 16 + 4) >> 10) & 0xf != 0b1100 {
            return Err("pull-up not programmed");
        }
        if fake.get(0, ie + 4) != 1 << 2 {
            return Err("GPI_IE register 1 bit 2 must be the only enable");
        }
        if ctrl
            .register_irq(34, GpioPull::Up, low_level, on_pin)
            .is_err()
        {
            return Err("a repeat request with the same handler must succeed");
        }
        if ctrl.register_irq(34, GpioPull::Up, low_level, other_pin)
            != Err(GpioError::AlreadyRegistered)
        {
            return Err("a second handler must be refused");
        }

        // Fire it: the handler sees ACPI GPIO 34, the level pin is masked.
        fake.set(0, is + 4, 1 << 2);
        if ctrl.dispatch_irq() != IrqStatus::Handled {
            return Err("pending GPIO 34 not handled");
        }
        if FIRED.load(Ordering::SeqCst) != 1 || LAST.load(Ordering::SeqCst) != 34 {
            return Err("handler must get the ACPI GPIO number");
        }
        if fake.get(0, ie + 4) & (1 << 2) != 0 {
            return Err("a level pin must stay masked until rearmed");
        }
        // Hardware clears the status on the write-1; RAM keeps it.
        fake.set(0, is + 4, 0);
        ctrl.rearm_irq(34).map_err(|_| "rearm failed")?;
        if fake.get(0, ie + 4) & (1 << 2) == 0 {
            return Err("rearm must unmask the pin");
        }
        // The unmask also wrote the status bit's clear; RAM keeps it.
        fake.set(0, is + 4, 0);

        // Falling edge on GPIO 0: stays enabled across dispatch.
        let falling = GpioIrqConfig {
            level_triggered: false,
            polarity: 1,
        };
        ctrl.register_irq(0, GpioPull::Default, falling, on_pin)
            .map_err(|_| "GPIO 0 request failed")?;
        let cfg0 = fake.get(0, PADBAR as usize);
        if (cfg0 >> 25) & 3 != 1 || cfg0 & PADCFG0_RXINV == 0 {
            return Err("falling-edge pad programmed wrong");
        }
        fake.set(0, is, 1 << 0);
        ctrl.dispatch_irq();
        if FIRED.load(Ordering::SeqCst) != 2 || LAST.load(Ordering::SeqCst) != 0 {
            return Err("edge pin did not dispatch");
        }
        if fake.get(0, ie) & 1 == 0 {
            return Err("an edge pin must stay enabled");
        }
        fake.set(0, is, 0);

        // ACPI-mode pad, the gap, and a pin past the end.
        if ctrl.register_irq(1, GpioPull::Default, falling, on_pin) != Err(GpioError::Unsupported) {
            return Err("an ACPI-mode pad must not take an interrupt");
        }
        if ctrl.register_irq(27, GpioPull::Default, falling, on_pin) != Err(GpioError::InvalidPin) {
            return Err("a GPIO in the gap must be invalid");
        }
        if ctrl.read_pin(400) != Err(GpioError::InvalidPin) {
            return Err("a GPIO past the end must be invalid");
        }

        // Input state reads RXSTATE; release masks the pin.
        let pad28 = PADBAR as usize + 28 * 16;
        fake.set(0, pad28, fake.get(0, pad28) | PADCFG0_GPIORXSTATE);
        if ctrl.read_pin(34) != Ok(true) {
            return Err("read_pin must report RXSTATE");
        }
        ctrl.unregister_irq(34);
        if fake.get(0, ie + 4) & (1 << 2) != 0 {
            return Err("unregister must mask the pin");
        }
        if ctrl.pin_count() != 360 {
            return Err("pin_count must span the GPIO numbers");
        }

        // An edge rearm leaves a latched edge alone.
        fake.set(0, is, 1 << 0);
        ctrl.rearm_irq(0).map_err(|_| "edge rearm failed")?;
        if fake.get(0, is) != 1 << 0 {
            return Err("an edge rearm must not clear a latched edge");
        }
        fake.set(0, is, 0);

        // A pending enable in a group with no GPIO numbers (HVCMOS,
        // community 2 register 2) is masked and acked, never dispatched.
        let c2 = TGLLP_SOC_DATA.communities[2];
        let (is2, ie2) = (usize::from(c2.is_offset) + 8, usize::from(c2.ie_offset) + 8);
        fake.set(2, ie2, 1 << 3);
        fake.set(2, is2, 1 << 3);
        let before = FIRED.load(Ordering::SeqCst);
        ctrl.dispatch_irq();
        if FIRED.load(Ordering::SeqCst) != before || fake.get(2, ie2) != 0 {
            return Err("a non-GPIO pad's interrupt must be masked, not dispatched");
        }
        Ok(())
    })())
}
kernel_test_in!("drivers-gpio", smoke_intel_pinctrl_interrupt_path);

fn smoke_intel_pinctrl_ownership_and_direction() -> TestResult {
    let c0 = TGLLP_SOC_DATA.communities[0];
    let (padown, hostown) = (
        usize::from(c0.padown_offset),
        usize::from(c0.hostown_offset),
    );
    let edge = GpioIrqConfig {
        level_triggered: false,
        polarity: 0,
    };
    result((|| {
        // 4-bit PAD_OWN (REVID < 0x110): GPIO 34 = GPP_T bit 2, group
        // padown_num 4 (GPP_B's 26 pads take four registers), nibble 2.
        let fake = Fake::new(0x94);
        let ctrl = IntelPinctrl::new(String::from("\\GPI0"), &TGLLP_SOC_DATA, fake.regs());
        fake.set(0, hostown + 4, 1 << 2);
        fake.set(0, padown + 4 * 4, 0x1 << 8);
        if ctrl.register_irq(34, GpioPull::Default, edge, on_pin) != Err(GpioError::Unsupported) {
            return Err("a pad another agent owns must be refused");
        }
        fake.set(0, padown + 4 * 4, 0);
        ctrl.register_irq(34, GpioPull::Default, edge, on_pin)
            .map_err(|_| "a host-owned pad must be accepted")?;

        // 3-bit PAD_OWN (REVID >= 0x110): one dword per pad.
        let fake = Fake::new(0x110);
        let ctrl = IntelPinctrl::new(String::from("\\GPI0"), &TGLLP_SOC_DATA, fake.regs());
        fake.set(0, hostown + 4, 1 << 2);
        fake.set(0, padown + 28 * 4, 0x2);
        if ctrl.register_irq(34, GpioPull::Default, edge, on_pin) != Err(GpioError::Unsupported) {
            return Err("3-bit PAD_OWN must be read per pad");
        }

        // Direction: an input pad refuses writes and reads RXSTATE, an
        // output pad drives TXSTATE and reads it back.
        let fake = Fake::new(0x94);
        let ctrl = IntelPinctrl::new(String::from("\\GPI0"), &TGLLP_SOC_DATA, fake.regs());
        let pad0 = PADBAR as usize;
        fake.set(0, pad0, PADCFG0_GPIOTXDIS | PADCFG0_GPIORXSTATE);
        if ctrl.set_pin(0, true) != Err(GpioError::WrongDirection) {
            return Err("a write to an input pad must be refused");
        }
        if fake.get(0, pad0) & PADCFG0_GPIOTXDIS == 0 || ctrl.read_pin(0) != Ok(true) {
            return Err("an input pad must stay an input and read RXSTATE");
        }
        fake.set(0, pad0, PADCFG0_GPIORXSTATE);
        ctrl.set_pin(0, false).map_err(|_| "output write failed")?;
        if ctrl.read_pin(0) != Ok(false) || fake.get(0, pad0) & PADCFG0_GPIOTXSTATE != 0 {
            return Err("an output pad must read back its TX state");
        }
        Ok(())
    })())
}
kernel_test_in!("drivers-gpio", smoke_intel_pinctrl_ownership_and_direction);

#[cfg(target_arch = "x86_64")]
fn smoke_intel_pinctrl_ioapic_flags() -> TestResult {
    use narf_acpi::ioapic::{POLARITY_HIGH, POLARITY_LOW, TRIGGER_EDGE, TRIGGER_LEVEL};
    // Interrupt(ResourceConsumer, Level, ActiveLow, Shared): 0x0d.
    if ioapic_flags(0x0d) != POLARITY_LOW | TRIGGER_LEVEL {
        return TestResult::Fail("level active-low must map to LEVEL | LOW");
    }
    // Interrupt(ResourceConsumer, Edge, ActiveHigh, Exclusive): 0x03.
    if ioapic_flags(0x03) != POLARITY_HIGH | TRIGGER_EDGE {
        return TestResult::Fail("edge active-high must map to EDGE | HIGH");
    }
    TestResult::Pass
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!("drivers-gpio", smoke_intel_pinctrl_ioapic_flags);
