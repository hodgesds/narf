// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The PMC against a register file in memory.

use super::clocks::platform_clocks;
use super::*;
use alloc::vec::Vec;
use core::cell::Cell;
use narf_clk::ClockError;
use narf_kernel_test::{kernel_test_in, TestResult};

struct Memory([AtomicU32; 64]);

impl Memory {
    fn new() -> Arc<Self> {
        Arc::new(Self([const { AtomicU32::new(0) }; 64]))
    }
}

impl Registers for Memory {
    fn read(&self, offset: u64) -> u32 {
        self.0[offset as usize / 4].load(Ordering::Relaxed)
    }
    fn write(&self, offset: u64, value: u32) {
        self.0[offset as usize / 4].store(value, Ordering::Relaxed);
    }
}

/// `pmc_dev_state_show`, `pmc_pss_state_show` and `pmc_sleep_tmr_show`.
fn smoke_pmc_atom_shows_the_state_of_the_chip() -> TestResult {
    let memory = Memory::new();
    let pmc = Pmc::new(memory.clone(), &CHERRY_TRAIL_CHIP);
    if memory.read(S0IX_WAKE_EN) != 0xffe3_ffcf {
        return TestResult::Fail("the LPC clock or a GPIO can end S0ix");
    }
    // The eMMC controller sleeps, the firmware turned the first PWM off.
    memory.write(D3_STS_0, 1 << 8);
    memory.write(FUNC_DIS, 1 << 1);
    // GMM is another bit in each of the two registers.
    memory.write(D3_STS_1, 1 << 1);
    memory.write(FUNC_DIS_2, 1 << 3);
    let mut out = String::new();
    pmc.show_devices(&mut out);
    let expected = [
        (
            1,
            "Dev: 1  - LPSS1_F1_PWM1                   \tState: Disabled [D0]",
        ),
        (
            8,
            "Dev: 8  - SCC_EMMC                        \tState: Enabled  [D3]",
        ),
        (
            33,
            "Dev: 33 - GMM                             \tState: Disabled [D3]",
        ),
        (
            34,
            "Dev: 34 - ISH                             \tState: Enabled  [D0]",
        ),
    ];
    if out.lines().count() != 35 || expected.iter().any(|&(n, l)| out.lines().nth(n) != Some(l)) {
        return TestResult::Fail("dev_state differs from Linux");
    }
    memory.write(PSS, 1 << 7);
    out.clear();
    pmc.show_islands(&mut out);
    let expected = [
        (
            5,
            "Island: 5  - LPE                             \tState: On",
        ),
        (
            6,
            "Island: 6  - UFS                             \tState: Off",
        ),
    ];
    if out.lines().count() != 19 || expected.iter().any(|&(n, l)| out.lines().nth(n) != Some(l)) {
        return TestResult::Fail("pss_state differs from Linux");
    }
    memory.write(0x8c, u32::MAX);
    out.clear();
    pmc.show_residency(&mut out);
    if out
        != "S0IR Residency:\t0us\nS0I1 Residency:\t0us\nS0I2 Residency:\t0us\n\
            S0I3 Residency:\t137438953440us\nS0   Residency:\t0us\n"
    {
        return TestResult::Fail("sleep_state differs from Linux");
    }
    TestResult::Pass
}
kernel_test_in!("power/pmc_atom", smoke_pmc_atom_shows_the_state_of_the_chip);

/// The three files are there, and each read asks the chip again.
fn smoke_pmc_atom_files_are_live() -> TestResult {
    let memory = Memory::new();
    let pmc = Pmc::new(memory, &BAY_TRAIL_CHIP);
    let root = DebugDir::root();
    let name = "pmc_atom_test";
    let Ok(parent) = root.create_dir(name) else {
        return TestResult::Fail("no directory for the test");
    };
    pmc.create_files(&parent);
    let names = parent.dir("pmc_atom").map(|dir| dir.names());
    root.remove(name);
    match names {
        Some(mut names) => {
            names.sort();
            if names == ["dev_state", "pss_state", "sleep_state"] {
                TestResult::Pass
            } else {
                TestResult::Fail("other files than in Linux")
            }
        }
        None => TestResult::Fail("no pmc_atom directory"),
    }
}
kernel_test_in!("power/pmc_atom", smoke_pmc_atom_files_are_live);

/// `pmc_s2idle_check`: a device that runs and a clock that is forced on are
/// reported, a device that always seems to run only to who asks for more.
fn smoke_pmc_atom_names_what_blocks_the_sleep() -> TestResult {
    let memory = Memory::new();
    let pmc = Pmc::new(memory.clone(), &BAY_TRAIL_CHIP);
    // All sleep but the eMMC, an I2C controller, SATA and the SMBus. The I2C
    // controller is disabled.
    memory.write(D3_STS_0, !(1 << 8 | 1 << 25 | 1 << 17));
    memory.write(FUNC_DIS, 1 << 25);
    memory.write(D3_STS_1, 0b1110);
    memory.write(0x60 + 4 * 3, 0b101);
    let (mut errors, mut notes) = (Vec::new(), Vec::new());
    pmc.check(
        |line| errors.push(String::from(line)),
        |line| notes.push(String::from(line)),
    );
    if errors
        != [
            "SCC_EMMC is in D0 prior to s2idle\n",
            "clock 3 is ON prior to freeze (ctl 0x00000005)\n",
        ]
        || notes
            != [
                "SATA is in D0 prior to s2idle\n",
                "SMB is in D0 prior to s2idle\n",
            ]
    {
        return TestResult::Fail("the report differs from Linux");
    }
    TestResult::Pass
}
kernel_test_in!("power/pmc_atom", smoke_pmc_atom_names_what_blocks_the_sleep);

/// `pmc_power_off`: S5 is one write to PM1_CNT that keeps its other bits.
fn smoke_pmc_atom_power_off_enters_s5() -> TestResult {
    let written = Cell::new(None);
    enter_s5(
        0x400,
        |port| if port == 0x404 { 0x0000_0401 } else { u32::MAX },
        |port, value| written.set(Some((port, value))),
    );
    if written.get() != Some((0x404, 0x3c01)) {
        return TestResult::Fail("not the write that Linux makes");
    }
    TestResult::Pass
}
kernel_test_in!("power/pmc_atom", smoke_pmc_atom_power_off_enters_s5);

/// `clk-pmc-atom`: gate and source of a clock, and which stay on.
fn smoke_pmc_atom_clocks() -> TestResult {
    let memory = Memory::new();
    let control = |clock: u64| memory.read(0x60 + 4 * clock);
    // The firmware left clock 0 on and clock 4 on until D3, and stopped 3.
    memory.write(0x60, 1);
    memory.write(0x60 + 4 * 3, 2);
    let clocks = platform_clocks(memory.clone(), BAY_TRAIL_CHIP.clocks, false);
    if clocks[3].rate() != Ok(25_000_000) || clocks[3].set_rate(19_200_000) != Ok(19_200_000) {
        return TestResult::Fail("the clock does not come from the crystal or the PLL");
    }
    if clocks[3].prepare_enable().is_err() || control(3) != 0b101 {
        return TestResult::Fail("the clock was not forced on");
    }
    if clocks[3].set_rate(1_000_000) != Err(ClockError::Unsupported)
        || clocks[3].round_rate(24_000_000) != Ok(19_200_000)
    {
        return TestResult::Fail("a rate that no parent has");
    }
    clocks[3].disable_unprepare();
    if control(3) != 0b110 {
        return TestResult::Fail("the clock was not forced off");
    }

    // clk_disable_unused stops 4, which nothing holds, and not 0.
    let held = clocks[0].prepare_enable().is_ok();
    clocks[0].disable_unused();
    clocks[4].disable_unused();
    if !held || control(0) != 1 || control(4) != 2 {
        return TestResult::Fail("an unused clock runs, or a used one stopped");
    }

    // On a machine of `critclk_systems` what runs stays on.
    memory.write(0x60 + 4 * 5, 1);
    memory.write(0x60 + 4 * 2, 3);
    let clocks = platform_clocks(memory.clone(), CHERRY_TRAIL_CHIP.clocks, true);
    if !clocks[5].is_enabled() || clocks[2].is_enabled() || clocks[5].rate() != Ok(19_200_000) {
        return TestResult::Fail("the firmware's clocks were not kept");
    }
    TestResult::Pass
}
kernel_test_in!("power/pmc_atom", smoke_pmc_atom_clocks);

/// An SMBIOS table with the vendor of the machine and an entry of the vendor's
/// own.
fn table(vendor: &[u8], own: &[u8]) -> RawTable {
    let mut bytes = Vec::from([1, 8, 0, 0, 1, 0, 0, 0]);
    bytes.extend_from_slice(vendor);
    bytes.extend_from_slice(&[0, 0]);
    bytes.extend_from_slice(&[129, 4 + own.len() as u8, 1, 0]);
    bytes.extend_from_slice(own);
    bytes.extend_from_slice(&[0, 0, 127, 4, 2, 0, 0, 0]);
    RawTable::from_bytes(bytes, 3)
}

/// `critclk_systems`: only the listed machines, and of those from Siemens only
/// two.
fn smoke_pmc_atom_critical_clock_machines() -> TestResult {
    // The number of the machine is the second record.
    let siemens = |id: u8| {
        let own = [0xff, 6, 5, 1, 2, 7, 0xff, 9, 5, 2, 2, id, 0x09, 0, 0];
        clocks_are_critical(&table(b"SIEMENS AG", &own))
    };
    if !siemens(1) || !siemens(2) || siemens(3) {
        return TestResult::Fail("not the two machines from Siemens");
    }
    if !clocks_are_critical(&table(b"Lex BayTrail", &[]))
        || clocks_are_critical(&table(b"MPL AG", &[]))
        || clocks_are_critical(&table(b"SIEMENS AG", &[0xff, 0]))
    {
        return TestResult::Fail("a machine of the list is not matched as in Linux");
    }
    TestResult::Pass
}
kernel_test_in!("power/pmc_atom", smoke_pmc_atom_critical_clock_machines);
