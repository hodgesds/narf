// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: NARF contributors
// Linux source for this file, v7.4: drivers/clk/x86/clk-pmc-atom.c
// (GPL-2.0-only), Copyright (C) 2016, Intel Corporation.
//   Original author: Irina Tirdea
// Linux kernel credits: see LICENSES.md.

//! The six clocks that the PMC gives to devices on the board, like an audio
//! codec or an Ethernet controller.

use alloc::sync::Arc;
use alloc::vec;

use narf_clk::{Clock, ClockError, ClockProvider, FixedClock};
use narf_lib::sync::IrqSafeSpinLock;

use super::Registers;

/// `PLT_CLK_NAME_BASE` with the number.
const NAMES: [&str; 6] = [
    "pmc_plt_clk_0",
    "pmc_plt_clk_1",
    "pmc_plt_clk_2",
    "pmc_plt_clk_3",
    "pmc_plt_clk_4",
    "pmc_plt_clk_5",
];
/// The names that an audio driver and an Ethernet driver ask for.
const CODEC: (&str, usize) = ("mclk", 3);
const ETHERNET: (&str, usize) = ("ether_clk", 4);

/// `PMC_CLK_CTL_OFFSET`.
const CONTROL: u64 = 0x60;
/// `PMC_MASK_CLK_CTL` with its states. `RESERVED` is 3.
const GATE_MASK: u32 = 0b11;
const GATED_ON_D3: u32 = 0;
const FORCE_ON: u32 = 1;
const FORCE_OFF: u32 = 2;
/// `PMC_MASK_CLK_FREQ`: the clock comes from the PLL.
const FROM_PLL: u32 = 1 << 2;

/// A clock of [`NAMES`], as a provider's specifier has it.
fn control(clock: u32) -> u64 {
    CONTROL + 4 * u64::from(clock)
}

/// The clocks that nothing can stop, with their register.
pub(super) fn forced_on(registers: &dyn Registers) -> impl Iterator<Item = (u32, u32)> + '_ {
    (0..NAMES.len() as u32)
        .map(|clock| (clock, registers.read(control(clock))))
        .filter(|(_, value)| value & GATE_MASK == FORCE_ON)
}

/// `struct clk_plt` of all six. The specifier is the number of the clock.
struct PlatformClocks {
    registers: Arc<dyn Registers>,
    parents: &'static [(&'static str, u64)],
    lock: IrqSafeSpinLock<()>,
}

impl PlatformClocks {
    fn read(&self, specifier: &[u32]) -> Result<u32, ClockError> {
        Ok(self.registers.read(address(specifier)?))
    }

    /// `plt_clk_reg_update`.
    fn update(&self, specifier: &[u32], mask: u32, value: u32) -> Result<(), ClockError> {
        let register = address(specifier)?;
        let _guard = self.lock.lock();
        let old = self.registers.read(register);
        self.registers.write(register, old & !mask | value & mask);
        Ok(())
    }

    /// `__clk_mux_determine_rate`: the fastest parent that is not too fast.
    fn best_parent(&self, rate_hz: u64) -> Result<(usize, u64), ClockError> {
        self.parents
            .iter()
            .enumerate()
            .map(|(index, &(_, rate))| (index, rate))
            .filter(|&(_, rate)| rate <= rate_hz)
            .max_by_key(|&(_, rate)| rate)
            .ok_or(ClockError::Unsupported)
    }
}

/// The register of the clock that a specifier names.
fn address(specifier: &[u32]) -> Result<u64, ClockError> {
    match *specifier {
        [clock] if (clock as usize) < NAMES.len() => Ok(control(clock)),
        _ => Err(ClockError::InvalidSpecifier),
    }
}

impl ClockProvider for PlatformClocks {
    /// `plt_clk_get_parent`, which the framework asks only if there is a choice.
    fn rate(&self, specifier: &[u32]) -> Result<u64, ClockError> {
        let value = self.read(specifier)?;
        let parent = usize::from(self.parents.len() > 1 && value & FROM_PLL != 0);
        Ok(self.parents[parent].1)
    }
    fn round_rate(&self, _specifier: &[u32], rate_hz: u64) -> Result<u64, ClockError> {
        self.best_parent(rate_hz).map(|(_, rate)| rate)
    }
    /// `plt_clk_set_parent`.
    fn set_rate(&self, specifier: &[u32], rate_hz: u64) -> Result<u64, ClockError> {
        let (parent, rate) = self.best_parent(rate_hz)?;
        if rate != self.rate(specifier)? {
            let source = if parent == 0 { 0 } else { FROM_PLL };
            self.update(specifier, FROM_PLL, source)?;
        }
        Ok(rate)
    }
    fn enable(&self, specifier: &[u32]) -> Result<(), ClockError> {
        self.update(specifier, GATE_MASK, FORCE_ON)
    }
    fn disable(&self, specifier: &[u32]) {
        let _ = self.update(specifier, GATE_MASK, FORCE_OFF);
    }
    fn is_running(&self, specifier: &[u32]) -> bool {
        self.read(specifier)
            .is_ok_and(|value| matches!(value & GATE_MASK, GATED_ON_D3 | FORCE_ON))
    }
}

/// `plt_clk_probe`: one handle for each of the platform clocks. With `critical`,
/// those that the firmware left on stay on for good (`CLK_IS_CRITICAL`).
pub(super) fn platform_clocks(
    registers: Arc<dyn Registers>,
    parents: &'static [(&'static str, u64)],
    critical: bool,
) -> [Clock; NAMES.len()] {
    let provider = Arc::new(PlatformClocks {
        registers,
        parents,
        lock: IrqSafeSpinLock::new(()),
    });
    core::array::from_fn(|clock| {
        let specifier = vec![clock as u32];
        let running = provider.is_running(&specifier);
        let clock = Clock::from_provider(provider.clone(), specifier);
        if critical && running {
            let _ = clock.prepare_enable();
        }
        clock
    })
}

/// `pmc_setup_clks`: the clocks can be asked for by name from now on.
pub(super) fn register(
    registers: Arc<dyn Registers>,
    parents: &'static [(&'static str, u64)],
    critical: bool,
) {
    for &(name, rate) in parents {
        let clock = Clock::from_provider(Arc::new(FixedClock::new(rate)), vec![]);
        narf_clk::register_named(name, clock);
    }
    let clocks = platform_clocks(registers, parents, critical);
    for (name, clock) in [CODEC, ETHERNET] {
        narf_clk::register_named(name, clocks[clock].clone());
    }
    for (name, clock) in NAMES.into_iter().zip(clocks) {
        narf_clk::register_named(name, clock);
    }
}
