// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

use super::{mode::HUBP0_CNTL, *};
use alloc::collections::BTreeMap;
use narf_kernel_test::{kernel_test_in, TestResult};

/// DCN's registers. A power domain follows its configuration while
/// IP_REQUEST_EN is set, and what is in it reads 0 and forgets its values
/// while it is off.
#[derive(Default)]
struct Fake {
    values: BTreeMap<Reg, u32>,
    writes: Vec<(Reg, u32)>,
}
impl Fake {
    fn set(&mut self, reg: u32, value: u32) {
        self.values.insert((2, reg), value);
    }
    fn get(&self, reg: Reg) -> u32 {
        self.values.get(&reg).copied().unwrap_or(0)
    }
}
impl Io for Fake {
    fn read(&mut self, reg: Reg) -> u32 {
        self.get(reg)
    }
    fn write(&mut self, reg: Reg, value: u32) {
        self.writes.push((reg, value));
        self.values.insert(reg, value);
        let index = (0..DOMAINS).find(|&index| reg == (2, domain(index)));
        if let Some(index) = index {
            let off = value & POWER_GATE != 0;
            if self.get((2, DC_IP_REQUEST_CNTL)) & IP_REQUEST_EN != 0 {
                self.set(
                    domain(index) + 1,
                    if off {
                        DOMAIN_OFF << PWR_STATUS_SHIFT
                    } else {
                        0
                    },
                );
            }
            if off && index < DSC_DOMAIN {
                for block in BLOCKS.iter().filter(|block| block.gated) {
                    for register in block.registers {
                        self.set(register + index * block.stride, 0);
                    }
                }
            }
        }
    }
}
/// Pipe 1 shows 2880x1800 on DIG0 with the stream encoder 1. Pipes 2 and 3 have
/// no power, and of the DSCs only the first has.
fn lit_panel() -> Registers<Fake> {
    let mut io = Fake::default();
    let otg = OTG_STRIDE;
    for (reg, value) in [
        (OTG0_CONTROL, 1),
        (OTG0_H_TOTAL, 3039),
        (OTG0_H_BLANK, 2992 | 112 << 16),
        (OTG0_H_SYNC_A, 32 << 16),
        (OTG0_H_SYNC_A_CNTL, 0),
        (OTG0_V_TOTAL, 1903),
        (OTG0_V_BLANK, 1901 | 101 << 16),
        (OTG0_V_SYNC_A, 6 << 16),
        (OTG0_V_SYNC_A_CNTL, 1),
    ] {
        io.set(reg + otg, value);
    }
    io.set(ODM0_DATA_SOURCE_SELECT + ODM_STRIDE, 1 << 16);
    io.set(
        HUBPRET0_CONTROL + HUBP_STRIDE,
        CROSSBAR_ARGB << CROSSBAR_SHIFT,
    );
    io.values.insert((1, OTG0_PIXEL_RATE_CNTL + 4), 0x1010);
    io.values.insert((1, DP_DTO0_PHASE + 4), 347_000_000);
    io.values.insert((1, DP_DTO0_MODULO + 4), 600_000_000);
    io.set(DIG0_BE_EN_CNTL, 1);
    io.set(DIG0_BE_CNTL, 1 << (FE_SOURCE_SHIFT + 1));
    io.set(DP0_CONFIG, 3);
    io.set(DIG0_FE_CNTL + DIG_STRIDE, 1);
    io.set(DP0_PIXEL_FORMAT + DIG_STRIDE, 2 << DP_COMPONENT_DEPTH_SHIFT);
    io.set(DP0_VID_STREAM_CNTL + DIG_STRIDE, 1);
    for index in [2, 3, 5, 6, 7] {
        io.set(domain(index), POWER_GATE);
        io.set(domain(index) + 1, DOMAIN_OFF << PWR_STATUS_SHIFT);
    }
    Registers {
        io,
        authority: Cap::bootstrap_with(&crate::creator::creator())
            .expect("creator-gated mint (#1538)"),
    }
}
const SIZE: (u32, u32) = (2880, 1800);
const CARRIER: Carrier = Carrier {
    otg: 1,
    frontend: 1,
    backend: 0,
    lanes: 4,
};

/// The mode comes out of the registers as `optc1_program_timing` put it in.
fn phoenix_panel_reads_the_lit_mode() -> TestResult {
    let expected = Lit {
        timing: Timing {
            pixel_clock_khz: 347_000,
            h_active: 2880,
            h_total: 3040,
            h_front_porch: 48,
            h_sync_width: 32,
            v_active: 1800,
            v_total: 1904,
            v_front_porch: 3,
            v_sync_width: 6,
            h_sync_positive: true,
            v_sync_positive: false,
        },
        depth: Depth::Bpc10,
        dto: (347_000_000, 600_000_000),
    };
    let mut registers = lit_panel();
    if registers.carrier(&[0]) != Ok(CARRIER)
        || registers.lit(&CARRIER, SIZE) != Ok(expected)
        || !registers.io.writes.is_empty()
    {
        return TestResult::Fail("the mode");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/phoenix-panel",
    phoenix_panel_reads_the_lit_mode
);

/// Anything the mode set of this driver does not do the same way is no plain
/// mode.
fn phoenix_panel_tells_an_unusual_mode() -> TestResult {
    let cases: [(u32, u32, Why); 10] = [
        // Interlace, a variable rate, two pixels in a clock, sync not at 0,
        // blanking that does not fit the console's size.
        (OTG0_INTERLACE_CONTROL + OTG_STRIDE, 1, Why::Timing),
        (OTG0_V_TOTAL_CONTROL + OTG_STRIDE, 3, Why::Timing),
        (OTG0_H_TIMING_CNTL + OTG_STRIDE, 1, Why::Timing),
        (OTG0_H_SYNC_A + OTG_STRIDE, 40 << 16 | 8, Why::Timing),
        (OTG0_H_BLANK + OTG_STRIDE, 2993 | 112 << 16, Why::Timing),
        // ODM combine, another output pipe, swapped colors.
        (ODM0_DATA_SOURCE_SELECT + ODM_STRIDE, 1 << 16 | 1, Why::Pipe),
        (ODM0_DATA_SOURCE_SELECT + ODM_STRIDE, 0, Why::Pipe),
        (HUBPRET0_CONTROL + HUBP_STRIDE, 0b1011 << 20, Why::Pipe),
        // YCbCr, DSC.
        (
            DP0_PIXEL_FORMAT + DIG_STRIDE,
            1 << DP_COMPONENT_DEPTH_SHIFT | 1,
            Why::Encoder,
        ),
        (DP0_DSC_CNTL + DIG_STRIDE, 1, Why::Encoder),
    ];
    for (reg, value, why) in cases {
        let mut registers = lit_panel();
        registers.io.set(reg, value);
        if registers.lit(&CARRIER, SIZE) != Err(why) {
            return TestResult::Fail("an unusual mode was accepted");
        }
    }
    // A DTO that is off clocks nothing.
    let mut registers = lit_panel();
    registers.io.values.insert((1, OTG0_PIXEL_RATE_CNTL + 4), 0);
    if registers.lit(&CARRIER, SIZE) != Err(Why::Timing) {
        return TestResult::Fail("a pixel clock of another source was accepted");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/phoenix-panel",
    phoenix_panel_tells_an_unusual_mode
);

/// An output that firmware lit beside the panel goes off in the order of a mode
/// set. This driver's own stream and the panel are not among them.
fn phoenix_panel_other_output_goes_off() -> TestResult {
    let mut registers = lit_panel();
    let dig = 2 * DIG_STRIDE;
    for (reg, value) in [
        (OTG0_CONTROL, 1),
        (OTG0_CONTROL + 2 * OTG_STRIDE, 1),
        (ODM0_DATA_SOURCE_SELECT, 0),
        (HUBP0_CNTL, 2),
        // HDMI on the third transmitter, with the hot plug line 2.
        (DIG0_BE_EN_CNTL + dig, 1),
        (
            DIG0_BE_CNTL + dig,
            1 << 28 | 3 << 16 | 1 << (FE_SOURCE_SHIFT + 2),
        ),
        (DIG0_FE_CNTL + dig, 0),
    ] {
        registers.io.set(reg, value);
    }
    registers.io.values.insert((3, 1), 0xf);
    let others = registers.others(1, Some(2));
    let [other] = others.as_deref().unwrap_or(&[]) else {
        return TestResult::Fail("not one other output");
    };
    if (other.otg, other.pipes.as_slice(), other.encoder) != (0, &[0][..], Some((2, 2)))
        || !registers.io.writes.is_empty()
    {
        return TestResult::Fail("the other output");
    }
    if narf_scheduler::block_on_spin(registers.stop(other)).is_err() {
        return TestResult::Fail("the stop");
    }
    let at = |reg: Reg| {
        registers
            .io
            .writes
            .iter()
            .position(|(written, _)| *written == reg)
    };
    let steps = [
        at((2, HUBP0_CNTL)),
        at((2, OTG0_CONTROL)),
        // The mixer lets go of the pipe.
        at((3, 0)),
    ];
    if steps.contains(&None) || !steps.is_sorted() {
        return TestResult::Fail("the order of the stop");
    }
    if registers.io.get((2, HUBP0_CNTL)) & 1 == 0
        || registers.io.get((2, OTG0_CONTROL)) & OTG_MASTER_EN != 0
        || registers.io.get((2, OTG0_CONTROL + OTG_STRIDE)) != 1
        || registers.io.get((2, OTG0_CONTROL + 2 * OTG_STRIDE)) != 1
        || registers.io.get((2, DP0_VID_STREAM_CNTL + DIG_STRIDE)) != 1
    {
        return TestResult::Fail("what is on after the stop");
    }
    let command = transmitter_off(2, other.control);
    if command[..16] != [128, 1, 0, 60, 2, 0, 3, 0, 0, 0, 0, 0, 2, 0, 0x0c, 0] {
        return TestResult::Fail("the transmitter's command");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/phoenix-panel",
    phoenix_panel_other_output_goes_off
);

/// The board must name the output as a panel with AUX and hot plug.
fn phoenix_panel_needs_the_boards_route() -> TestResult {
    let path = Path {
        connector: Connector::EmbeddedDisplayPort,
        connector_instance: 1,
        transmitter: 0,
        aux: Some(2),
        hpd: 3,
        device_tag: 2,
        max_speed_mhz: 0,
    };
    let expected = Route {
        channel: crate::amdgpu_dmub::Channel::Legacy,
        aux: 2,
        backend: 0,
        frontend: 1,
        hpd: 3,
    };
    if route(&[path], &CARRIER) != Some(expected) {
        return TestResult::Fail("the route");
    }
    for other in [
        Path {
            connector: Connector::DisplayPort,
            ..path
        },
        Path {
            transmitter: 1,
            ..path
        },
        Path { aux: None, ..path },
        Path { hpd: 0, ..path },
    ] {
        if route(&[other], &CARRIER).is_some() {
            return TestResult::Fail("an output that is no known panel");
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/phoenix-panel",
    phoenix_panel_needs_the_boards_route
);

/// Every register of the image with a value of its own.
fn filled() -> Registers<Fake> {
    let mut registers = lit_panel();
    let mut value = 0x100;
    for (segment, list) in COMMON {
        for reg in *list {
            value += 0x100;
            registers.io.values.insert((*segment, *reg), value);
        }
    }
    for block in BLOCKS {
        for instance in 0..block.count {
            for reg in block.registers {
                value += 0x100;
                // Every clock runs.
                registers
                    .io
                    .set(reg + instance * block.stride, value | 0x13);
            }
        }
    }
    registers
}
/// The dark pipes lose their clocks, then their power. After a power loss each
/// register holds what it held before, and a pipe that was off stays off.
fn phoenix_panel_image_brings_dcn_back() -> TestResult {
    let mut registers = filled();
    let before = registers.io.values.clone();
    let Ok(image) = registers.image() else {
        return TestResult::Fail("the image");
    };
    let on = [Some(0), Some(0), None, None, Some(0), None, None, None];
    if image.domains != on || !registers.io.writes.is_empty() {
        return TestResult::Fail("the power domains");
    }
    if narf_scheduler::block_on_spin(registers.power_down(&image)).is_err() {
        return TestResult::Fail("the power down");
    }
    let at = |reg: u32, bits: u32, set: bool| {
        registers
            .io
            .writes
            .iter()
            .position(|(written, value)| *written == (2, reg) && (value & bits != 0) == set)
    };
    let gate = at(domain(1), POWER_GATE, true);
    for clock in [
        at(OTG0_CLOCK_CONTROL + OTG_STRIDE, OTG_CLOCK, false),
        at(ODM0_INPUT_CLOCK_CONTROL + ODM_STRIDE, OPTC_CLOCK, false),
        at(HUBP0_CLK_CNTL + HUBP_STRIDE, HUBP_CLOCK_ENABLE, false),
        at(DPP_TOP0_CONTROL + DPP_STRIDE, DPP_CLOCK_ENABLE, false),
    ] {
        if clock.is_none() || clock > gate {
            return TestResult::Fail("a pipe lost its power with a clock on");
        }
    }
    if at(domain(2), POWER_GATE, true).is_some()
        || at(domain(DSC_DOMAIN), POWER_GATE, true).is_none()
        || at(domain(DSC_DOMAIN + 1), POWER_GATE, true).is_some()
        || registers.io.get((2, DC_IP_REQUEST_CNTL)) != 0
    {
        return TestResult::Fail("the other pipes or the request");
    }
    // S0i3 loses everything but the state of the domains.
    for (reg, value) in &mut registers.io.values {
        if !(DOMAIN0_PG_CONFIG..DC_IP_REQUEST_CNTL).contains(&reg.1) || reg.0 != 2 {
            *value = 0;
        }
    }
    if narf_scheduler::block_on_spin(registers.restore(&image)).is_err() {
        return TestResult::Fail("the restore");
    }
    let saved = image.common.iter().chain(&image.blocks);
    for (reg, value) in saved {
        if registers.io.get(*reg) != *value || before.get(reg) != Some(value) {
            return TestResult::Fail("a register came back with another value");
        }
    }
    if registers.io.get((2, domain(1) + 1)) != 0
        || registers.io.get((2, domain(DSC_DOMAIN) + 1)) != 0
        || registers.io.get((2, domain(2) + 1)) == 0
    {
        return TestResult::Fail("the power after the restore");
    }
    // The mode set turned the dither of its pipe off.
    let dither = FMT0_BIT_DEPTH_CONTROL + OPP_STRIDE;
    registers.io.set(dither, 0);
    if registers.dither(&image, 1).is_err()
        || before.get(&(2, dither)).copied() != Some(registers.io.get((2, dither)))
    {
        return TestResult::Fail("the dither stayed off");
    }
    // What DMCUB restored already is not written again.
    registers.io.writes.clear();
    if narf_scheduler::block_on_spin(registers.restore(&image)).is_err()
        || !registers.io.writes.is_empty()
    {
        return TestResult::Fail("a register that kept its value was written");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/phoenix-panel",
    phoenix_panel_image_brings_dcn_back
);

/// A domain that does not follow ends in a timeout, with the request withdrawn.
fn phoenix_panel_stuck_power_has_a_limit() -> TestResult {
    let mut registers = lit_panel();
    // The model follows the gate bit. With it set, power never comes.
    let result = narf_scheduler::block_on_spin(registers.power(0, POWER_GATE, true));
    if result != Err(Hardware::Timeout) || registers.io.get((2, DC_IP_REQUEST_CNTL)) != 0 {
        return TestResult::Fail("the wait for a power domain");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/phoenix-panel",
    phoenix_panel_stuck_power_has_a_limit
);

/// `struct dmub_rb_cmd_idle_opt_dcn_restore` and `_set_dc_power_state`.
fn phoenix_panel_idle_commands_match_dmub() -> TestResult {
    let restore = idle_command(0, &[]);
    let power = idle_command(3, &[1, 0, 0, 0]);
    if restore[..8] != [72, 0, 0, 0, 0, 0, 0, 0] || power[..8] != [72, 3, 0, 4, 1, 0, 0, 0] {
        return TestResult::Fail("the command headers");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/phoenix-panel",
    phoenix_panel_idle_commands_match_dmub
);

/// A display that notes its steps and fails some of them.
#[derive(Default)]
struct Script {
    lit: bool,
    steps: Vec<&'static str>,
    /// This step fails so many times.
    fail: (&'static str, u32),
}
impl Script {
    fn step(&mut self, name: &'static str) -> Result<(), Why> {
        self.steps.push(name);
        if self.fail.0 == name && self.fail.1 != 0 {
            self.fail.1 -= 1;
            return Err(Why::Hardware(Hardware::Timeout));
        }
        Ok(())
    }
}
impl Steps for Script {
    fn lit(&self) -> bool {
        self.lit
    }
    async fn panel_off(&mut self) -> Result<(), Why> {
        self.lit = false;
        self.step("panel off")
    }
    async fn pipes_off(&mut self) -> Result<(), Why> {
        self.step("pipes off")
    }
    async fn allow_idle(&mut self) -> Result<(), Why> {
        self.step("allow idle")
    }
    async fn firmware(&mut self) -> Result<(), Why> {
        self.step("firmware")
    }
    async fn forbid_idle(&mut self) -> Result<(), Why> {
        self.step("forbid idle")
    }
    async fn registers(&mut self) -> Result<(), Why> {
        self.step("registers")
    }
    async fn mode_set(&mut self, show: bool) -> Result<(), Why> {
        let result = self.step(if show { "mode" } else { "dark mode" });
        self.lit = result.is_ok();
        result
    }
}
/// PMFW may power DCN off only after the panel and the pipes. The wake goes
/// from DMCUB to the mode set, and a step that fails is tried again from the
/// start, with a limit.
fn phoenix_panel_sleep_and_wake_order() -> TestResult {
    use narf_scheduler::block_on_spin as run;
    let wake_steps = ["firmware", "forbid idle", "registers", "mode"];
    let mut display = Script {
        lit: true,
        ..Script::default()
    };
    if run(sleep(&mut display)).is_err()
        || display.steps != ["panel off", "pipes off", "allow idle"]
    {
        return TestResult::Fail("the order of the sleep");
    }
    display.steps.clear();
    if run(wake(&mut display, true)).is_err() || !display.lit || display.steps != wake_steps {
        return TestResult::Fail("the order of the wake");
    }
    // A lit panel needs nothing.
    display.steps.clear();
    if run(wake(&mut display, true)).is_err() || !display.steps.is_empty() {
        return TestResult::Fail("a lit panel was set up again");
    }
    // Power domains that stay on do not stop the sleep. A panel that does not
    // go off does, before PMFW hears of it, and comes back dark.
    display.fail = ("pipes off", 1);
    if run(sleep(&mut display)).is_err() || display.steps.last() != Some(&"allow idle") {
        return TestResult::Fail("a pipe that keeps its power");
    }
    let mut display = Script {
        lit: true,
        fail: ("panel off", 1),
        ..Script::default()
    };
    if run(sleep(&mut display)).is_ok() || display.steps != ["panel off"] {
        return TestResult::Fail("a panel that does not go off");
    }
    if run(wake(&mut display, false)).is_err() || display.steps.last() != Some(&"dark mode") {
        return TestResult::Fail("the way back from a sleep that failed");
    }
    // Two failures are made up for. More leave the panel dark for a later try.
    for (failures, lit, steps) in [(2, true, 12), (9, false, 12)] {
        let mut display = Script {
            fail: ("mode", failures),
            ..Script::default()
        };
        let woken = run(wake(&mut display, true)).is_ok();
        if (woken, display.lit, display.steps.len()) != (lit, lit, steps) {
            return TestResult::Fail("the tries of a wake");
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/phoenix-panel",
    phoenix_panel_sleep_and_wake_order
);
