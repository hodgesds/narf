// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

use super::*;
use crate::{
    amdgpu_dcn30_dsc as dcn30,
    amdgpu_dml::Timing,
    amdgpu_dsc::DscConfig,
    amdgpu_phoenix_panel::{CROSSBAR_ARGB, CROSSBAR_SHIFT},
    drm_dsc::pack_pps,
};
use alloc::collections::BTreeMap;
use narf_capabilities::Cap;
use narf_kernel_test::{kernel_test_in, TestResult};
use narf_scheduler::block_on_spin as run;

/// Registers that hold what is written.
#[derive(Default)]
struct Bank {
    values: BTreeMap<Reg, u32>,
    writes: Vec<(Reg, u32)>,
}
impl Io for Bank {
    fn read(&mut self, reg: Reg) -> u32 {
        self.values.get(&reg).copied().unwrap_or(0)
    }
    fn write(&mut self, reg: Reg, value: u32) {
        self.writes.push((reg, value));
        self.values.insert(reg, value);
    }
}
fn registers() -> Registers<Bank> {
    Registers {
        io: Bank::default(),
        authority: Cap::bootstrap_with(&crate::creator::creator())
            .expect("creator-gated mint (#1538)"),
    }
}
fn uhd() -> Timing {
    Timing {
        pixel_clock_khz: 533_250,
        h_active: 3840,
        h_total: 4000,
        h_front_porch: 48,
        h_sync_width: 32,
        v_active: 2160,
        v_total: 2222,
        v_front_porch: 3,
        v_sync_width: 5,
        h_sync_positive: true,
        v_sync_positive: true,
    }
}
/// The registers of a DSC, and a picture parameter set.
type Compressed = (Vec<(u64, u32)>, [u8; 128]);

/// The registers of a DSC for a 4K stream, and the whole picture's parameter
/// set.
fn compressed(odm: bool) -> Option<Compressed> {
    let config = DscConfig {
        slices_h: 4,
        slices_v: 20,
        bpp_x16: 192,
        block_pred: true,
        linebuf_depth: 13,
        version_minor: 2,
        ycbcr422_simple: false,
        frl: None,
        bpc: 8,
    };
    let plan = dcn30::plan(&uhd(), &config, odm).ok()?;
    Some((
        dcn30::engine_values(&plan.engine),
        pack_pps(&plan.picture.pps),
    ))
}

/// The parameter set comes out of the encoder's registers as it went in, for one
/// encoder and for two that share the line.
fn phoenix_mode_parameter_set_survives_the_registers() -> TestResult {
    for odm in [false, true] {
        let Some((values, want)) = compressed(odm) else {
            return TestResult::Fail("no compressed mode");
        };
        let mut words = [0; PPS_WORDS];
        for (at, value) in values {
            if let Some(word) = at
                .checked_sub(dcn30::PPS_CONFIG0)
                .and_then(|index| words.get_mut(index as usize))
            {
                *word = value;
            }
        }
        let engines = if odm { 2 } else { 1 };
        if picture_parameters(&words, engines).map(|pps| pack_pps(&pps)) != Some(want) {
            return TestResult::Fail("another parameter set");
        }
    }
    if picture_parameters(&[0; PPS_WORDS], 1).is_some() {
        return TestResult::Fail("an encoder that was never set up");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/phoenix-mode",
    phoenix_mode_parameter_set_survives_the_registers
);

/// Pipes 0 and 1 show the halves of a compressed YCbCr picture on OTG 0, DIG1
/// carries it over the front end 1, with DSC 2 and 3. Everything else differs
/// from zero as well.
fn unusual() -> Registers<Bank> {
    let mut registers = registers();
    let mut value = 0x0101_0000;
    let mut fill = |part: &Part, instance: u32| {
        for &(first, last) in part.ranges {
            for reg in first..=last {
                value += 0x10;
                registers
                    .io
                    .values
                    .insert((part.base, reg + instance * part.stride), value);
            }
        }
    };
    for part in [&DIVIDERS, &PIXEL_CLOCK, &HUB, &COMBINE, &TIMING, &VERTICAL] {
        fill(part, 0);
    }
    fill(&MIXER_COMMON, 0);
    fill(&STREAM, 1);
    for pipe in 0..2 {
        for part in [
            &PLANE,
            &MIXER,
            &OUTPUT,
            &MIXER_OUTPUT,
            &MIXER_MATRIX,
            &FETCH,
        ] {
            fill(part, pipe);
        }
        fill(&COMPRESSOR, 2 + pipe);
        fill(&FORWARD, 2 + pipe);
    }
    // The picture parameters as a mode set writes them.
    let words = compressed(true)
        .map(|(values, _)| values)
        .unwrap_or_default();
    for (at, value) in words {
        for dsc in 2..4 {
            let reg = DSC0_TOP_CONTROL + at as u32 + dsc * DSC_STRIDE;
            registers.io.values.insert((2, reg), value);
        }
    }
    let odd = DIG_STRIDE;
    for (reg, value) in [
        ((2, DIG0_BE_EN_CNTL + odd), 1),
        ((2, DIG0_BE_CNTL + odd), 2 << FE_SOURCE_SHIFT),
        ((2, DIG0_FE_CNTL + odd), 0),
        ((2, DP0_CONFIG + odd), 3),
        ((2, DP0_VID_STREAM_CNTL + odd), 1),
        ((2, DP0_MSA_MISC + odd), 0),
        ((2, DP0_DSC_CNTL + odd), 1 | 960 << 16),
        ((2, OTG0_CONTROL), 0x0001_0201),
        ((2, VTG0_CONTROL), 0x8000_0123),
        ((2, ODM0_DATA_SOURCE_SELECT), 0x0010_0001),
        ((3, 0), 0),
        ((3, 1), 0xf),
        ((3, 0x20), 1),
        ((3, 0x21), 0xf),
        ((3, MPC_OUT0_MUX), 0),
        ((3, MPC_OUT0_MUX + 4), 1),
        ((2, DSCRM0_FORWARD_CONFIG + 2), 0x1001),
        ((2, DSCRM0_FORWARD_CONFIG + 3), 0x1011),
        ((2, HUBP0_CNTL), 0x0000_a40a),
        ((2, HUBP0_CNTL + HUBP_STRIDE), 0x0000_a40a),
        ((2, SCL_MODE), 0),
        ((2, SCL_MODE + DPP_STRIDE), 0),
        (
            (2, crate::amdgpu_phoenix_panel::HUBPRET0_CONTROL),
            CROSSBAR_ARGB << CROSSBAR_SHIFT,
        ),
    ] {
        registers.io.values.insert(reg, value);
    }
    registers
}
const DOMAINS: [Option<u32>; 8] = [Some(0), Some(0), None, None, None, None, Some(0), Some(0)];

/// A mode with two pipes, compression and YCbCr comes back register by register.
/// Until the last step the pipes are dark and the timing generator stands still.
fn phoenix_mode_unusual_mode_comes_back() -> TestResult {
    let mut registers = unusual();
    let before = registers.io.values.clone();
    let carrier = match registers.carrier(&[0, 1]) {
        Ok(carrier) => carrier,
        Err(_) => return TestResult::Fail("the panel's encoders"),
    };
    if carrier
        != (Carrier {
            otg: 0,
            frontend: 1,
            backend: 1,
            lanes: 4,
        })
    {
        return TestResult::Fail("other encoders");
    }
    let Ok(mode) = registers.mode(carrier, &DOMAINS) else {
        return TestResult::Fail("the mode was not read");
    };
    if mode.pipes != [0, 1] || mode.outputs != [0, 1] || mode.compressors != [2, 3] {
        return TestResult::Fail("the blocks of the mode");
    }
    if !registers.io.writes.is_empty() {
        return TestResult::Fail("reading the mode changed it");
    }
    registers.io.values.clear();
    if registers.set_up(&mode, None).is_err() {
        return TestResult::Fail("the set up");
    }
    for pipe in 0..2 {
        if registers.io.read((2, HUBP0_CNTL + pipe * HUBP_STRIDE)) & 1 == 0 {
            return TestResult::Fail("a pipe fetches before the link runs");
        }
    }
    if registers.io.read((2, OTG0_CONTROL)) != 0x200
        || registers.io.read((2, VTG0_CONTROL)) != 0x123
    {
        return TestResult::Fail("the timing generator runs too early");
    }
    if run(registers.describe(&mode)).is_err() || run(registers.fetch(mode.pipes(), true)).is_err()
    {
        return TestResult::Fail("the stream and the picture");
    }
    // Everything else holds what it held before.
    let special = |(base, at): Reg| match base {
        2 => {
            [OTG0_CONTROL, VTG0_CONTROL].contains(&at)
                || (COMPBUF_CTRL..=0x4be).contains(&at)
                || (DSCRM0_FORWARD_CONFIG..DSCRM0_FORWARD_CONFIG + 4).contains(&at)
                || [HUBP0_CNTL, HUBP0_CNTL + HUBP_STRIDE].contains(&at)
                || [FLIP_CONTROL, FLIP_CONTROL + HUBP_STRIDE].contains(&at)
        }
        3 => [5, 0x25, MPC_OUT0_MUX, MPC_OUT0_MUX + 4].contains(&at),
        _ => false,
    };
    for (reg, value) in &mode.setup {
        if special(*reg) {
            continue;
        }
        if before.get(reg) != Some(value) || registers.io.values.get(reg) != Some(value) {
            return TestResult::Fail("a register has another value");
        }
    }
    for (reg, value) in &mode.stream {
        if before.get(reg) != Some(value) || registers.io.values.get(reg) != Some(value) {
            return TestResult::Fail("the stream has other attributes");
        }
    }
    // Status bits are gone, and the pipe fetches in the way it did.
    if registers.io.read((2, HUBP0_CNTL)) != 0x0000_a400 & HUBP_CNTL_FIELDS {
        return TestResult::Fail("the control of a pipe");
    }
    // The parameter set goes out as the packets 11 to 14 of the front end.
    if mode.pps != compressed(true).map(|(_, pps)| pps) {
        return TestResult::Fail("another parameter set");
    }
    let packets: Vec<u32> = registers
        .io
        .writes
        .iter()
        .filter(|(reg, _)| *reg == (2, VPG0_ACCESS_CTRL + DIG_STRIDE))
        .map(|(_, value)| *value)
        .collect();
    let sent = registers
        .io
        .writes
        .iter()
        .filter(|(reg, _)| *reg == (2, VPG0_DATA + DIG_STRIDE))
        .count();
    if packets != [99, 108, 117, 126]
        || sent != 36
        || registers.io.read((2, DP0_GSP11_CNTL + DIG_STRIDE)) != (2 << 16 | 1 << 4)
    {
        return TestResult::Fail("the parameter set was not sent");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/phoenix-mode",
    phoenix_mode_unusual_mode_comes_back
);

/// A client's newer picture replaces the one of the registers. Its address
/// latches with the low half.
fn phoenix_mode_takes_the_newest_picture() -> TestResult {
    let mut registers = unusual();
    registers.io.values.insert((2, ODM0_DATA_SOURCE_SELECT), 0);
    registers
        .io
        .values
        .insert((2, DP0_DSC_CNTL + DIG_STRIDE), 0);
    let mode = registers
        .carrier(&[1])
        .and_then(|carrier| registers.mode(carrier, &DOMAINS));
    let Ok(mode) = mode else {
        return TestResult::Fail("the mode was not read");
    };
    if mode.pipes != [0] || mode.compressed() {
        return TestResult::Fail("one plain pipe");
    }
    if registers.set_up(&mode, Some(0x80_1234_5000)).is_err()
        || registers.io.writes.last() != Some(&((2, PRIMARY_ADDRESS), 0x1234_5000))
        || registers.io.read((2, PRIMARY_ADDRESS + 1)) != 0x80
    {
        return TestResult::Fail("the address");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/phoenix-mode",
    phoenix_mode_takes_the_newest_picture
);

/// A pipe that scales gets its tables again: 33 phases of tap pairs for each
/// direction, in the memory that is then selected.
fn phoenix_mode_scaler_gets_its_tables() -> TestResult {
    let mut registers = registers();
    for (reg, value) in [
        (SCL_MODE, 1),
        // Four taps down, six across.
        (SCL_TAP_CONTROL, 3 | 5 << 4),
        (SCL_HORZ_RATIO, 1 << 23),
        (SCL_VERT_RATIO, 1 << 23),
    ] {
        registers.io.values.insert((2, reg), value);
    }
    if registers.coefficients(0).is_err() {
        return TestResult::Fail("the tables");
    }
    let count = |reg: u32, value: Option<u32>| {
        registers
            .io
            .writes
            .iter()
            .filter(|(at, written)| *at == (2, reg) && value.is_none_or(|v| v == *written))
            .count()
    };
    if count(SCL_COEF_RAM_TAP_DATA, None) != 33 * 3 + 33 * 2
        || count(SCL_COEF_RAM_TAP_SELECT, Some(1 << 16)) != 1
        || count(SCL_COEF_RAM_TAP_SELECT, Some(0)) != 1
        || registers.io.writes.last() != Some(&((2, SCL_MODE), 1 | SCL_COEF_RAM_SELECT))
    {
        return TestResult::Fail("the tables or their selection");
    }
    registers.io.writes.clear();
    registers.io.values.insert((2, SCL_MODE), 6);
    if registers.coefficients(0).is_err() || !registers.io.writes.is_empty() {
        return TestResult::Fail("a pipe that does not scale got tables");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/phoenix-mode",
    phoenix_mode_scaler_gets_its_tables
);

/// A block that the registers do not explain, or whose power is off, leaves the
/// panel lit.
fn phoenix_mode_declines_what_it_cannot_read() -> TestResult {
    let cases: [(Reg, u32, Why); 4] = [
        // A VSC packet with the colors, a loop in the mixer, an output pipe that
        // does not exist, one compressor for two halves.
        ((2, DP0_MSA_MISC + DIG_STRIDE), 0x40, Why::Encoder),
        ((3, 1), 0, Why::Pipe),
        ((2, ODM0_DATA_SOURCE_SELECT), 0x0070_0001, Why::Pipe),
        ((2, DSCRM0_FORWARD_CONFIG + 3), 0, Why::Encoder),
    ];
    for (reg, value, why) in cases {
        let mut registers = unusual();
        let Ok(carrier) = registers.carrier(&[1]) else {
            return TestResult::Fail("the encoders");
        };
        registers.io.values.insert(reg, value);
        if registers.mode(carrier, &DOMAINS).err() != Some(why) {
            return TestResult::Fail("a mode that is not understood was kept");
        }
    }
    let mut registers = unusual();
    // The board's panel is on another transmitter, or its link is HDMI.
    if registers.carrier(&[0]).is_ok() {
        return TestResult::Fail("an encoder that is off");
    }
    registers.io.values.insert(
        (2, DIG0_BE_CNTL + DIG_STRIDE),
        3 << 16 | 2 << FE_SOURCE_SHIFT,
    );
    if registers.carrier(&[1]) != Err(Why::Encoder) {
        return TestResult::Fail("an HDMI link");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/phoenix-mode",
    phoenix_mode_declines_what_it_cannot_read
);
