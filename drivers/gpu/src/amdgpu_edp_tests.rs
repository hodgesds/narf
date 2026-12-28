// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

use super::*;
use crate::amdgpu_dmub::Channel;
use alloc::{vec, vec::Vec};
use narf_kernel_test::{kernel_test_in, TestResult};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Step {
    /// The LVTMA command and the transmitter command, each with its action.
    Sequencer(u8),
    Transmitter(u8),
    Pwm([u32; 4]),
    /// A DPCD write.
    Sink(u32, u8),
    Sleep(u64),
}
/// A panel on sequencer 1 with its firmware. Time passes only in sleeps.
struct Board {
    dpcd: Vec<u8>,
    now: u64,
    /// When the hot plug line goes high after the power.
    hpd_at: u64,
    powered: bool,
    steps: Vec<Step>,
    /// Every DPCD write in full.
    written: Vec<(u32, Vec<u8>)>,
}
const PWM: [u32; 4] = [0x8000_1234, 0xffff, 0x4, 0x5];
impl Board {
    fn new() -> Self {
        let mut dpcd = vec![0; 0x2210];
        // Extended capabilities: DPCD 1.4 with TPS3.
        dpcd[0xe] = 0x80;
        dpcd[0x2200] = 0x14;
        dpcd[0x2202] = 0xc4;
        // 5.4 Gbit/s from the second entry of the panel's own table, 4 lanes.
        dpcd[0x12..0x14].copy_from_slice(&27_000u16.to_le_bytes());
        dpcd[0x101] = 0x84;
        dpcd[0x107] = 0x10;
        dpcd[0x115] = 1;
        dpcd[0x202..0x205].copy_from_slice(&[0x77, 0x77, 1]);
        dpcd[0x205] = 1;
        dpcd[0x700] = 3;
        Self {
            dpcd,
            now: 0,
            hpd_at: 0,
            powered: true,
            steps: Vec::new(),
            written: Vec::new(),
        }
    }
    fn panel(&mut self) -> Result<Panel, Unknown> {
        run(Panel::read(self, route(), 4, 0x1900))
    }
}
impl Phy for Board {
    async fn command(&mut self, _: [u8; 64]) -> Result<(), Error> {
        Err(Error::Source)
    }
    async fn typec(&mut self, _: u8) -> Result<(bool, bool, bool), Error> {
        Err(Error::Source)
    }
    async fn aux(
        &mut self,
        _: Channel,
        _: u8,
        action: u8,
        address: u32,
        data: &mut [u8],
    ) -> Result<(), AuxError> {
        let at = address as usize;
        if action == 0x90 {
            data.copy_from_slice(&self.dpcd[at..at + data.len()]);
        } else {
            self.steps.push(Step::Sink(address, data[0]));
            self.written.push((address, data.to_vec()));
        }
        Ok(())
    }
}
impl Firmware for Board {
    async fn slow(&mut self, command: [u8; 64]) -> Result<[u8; 64], Error> {
        let mut reply = command;
        let word = |at: usize| u32::from_le_bytes(command[at..at + 4].try_into().unwrap());
        match (command[0], command[1]) {
            (74, 1) if command[4] == 1 => {
                for (at, value) in [12, 16, 20, 28].into_iter().zip(PWM) {
                    reply[at..at + 4].copy_from_slice(&value.to_le_bytes());
                }
                reply[24] = 3;
            }
            (74, 1) => {}
            (74, 0) if command[4] == 1 => {
                self.steps
                    .push(Step::Pwm([word(12), word(16), word(20), word(28)]))
            }
            (128, 15) if command[8] == 1 => {
                self.steps.push(Step::Sequencer(command[4]));
                match command[4] {
                    POWER_ON => {
                        self.powered = true;
                        self.hpd_at += self.now;
                    }
                    POWER_OFF => self.powered = false,
                    _ => {}
                }
            }
            (128, 1) if command[4] == 0 && command[12] == 1 && command[14] == 20 => {
                self.steps.push(Step::Transmitter(command[5]));
            }
            _ => return Err(Error::Source),
        }
        Ok(reply)
    }
    async fn hpd(&mut self, instance: u8) -> Result<bool, Error> {
        Ok(instance == 0 && self.powered && self.now >= self.hpd_at)
    }
    fn now_ms(&self) -> u64 {
        self.now
    }
    async fn sleep_ms(&mut self, ms: u64) {
        self.now += ms;
        self.steps.push(Step::Sleep(ms));
    }
}
fn route() -> Route {
    Route {
        channel: Channel::Legacy,
        aux: 0,
        backend: 0,
        frontend: 0,
        hpd: 1,
    }
}
fn run<T>(future: impl Future<Output = T>) -> T {
    narf_scheduler::block_on_spin(future)
}

/// The link, the sequencer that drives the panel and the backlight level come
/// from the lit panel.
fn edp_reads_the_lit_panel() -> TestResult {
    let mut board = Board::new();
    let Ok(panel) = board.panel() else {
        return TestResult::Fail("a plain panel was declined");
    };
    let link = panel.link();
    let settings = Settings {
        rate: 20,
        lanes: 4,
        enhanced: true,
    };
    if link.settings != settings
        || link.spread != 0x10
        || link.rate_set != Some(1)
        || link.caps[0] != 0x14
    {
        return TestResult::Fail("the link");
    }
    if (panel.sequencer, panel.pwm, panel.backlight) != (1, PWM, true) {
        return TestResult::Fail("the backlight");
    }
    if !board.steps.is_empty() {
        return TestResult::Fail("reading changed the panel");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/gpu/edp", edp_reads_the_lit_panel);

/// What this driver cannot set up again keeps the panel lit.
fn edp_declines_a_panel_it_cannot_light_again() -> TestResult {
    let cases: [(&[(usize, u8)], Unknown); 3] = [
        // No symbol lock on lane 1. Three lanes set. No such rate.
        (&[(0x202, 0x37)], Unknown::Link),
        (&[(0x101, 0x83)], Unknown::Link),
        (&[(0x12, 1)], Unknown::Link),
    ];
    for (writes, why) in cases {
        let mut board = Board::new();
        for &(at, value) in writes {
            board.dpcd[at] = value;
        }
        if board.panel() != Err(why) {
            return TestResult::Fail("a panel that needs more was accepted");
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/edp",
    edp_declines_a_panel_it_cannot_light_again
);

/// Off and on in Linux's order: backlight, receiver, power, then 500 ms without
/// power, the level, power, the hot plug line, the picture and the backlight.
fn edp_power_sequence_keeps_the_panels_times() -> TestResult {
    use Step::{Pwm, Sequencer, Sink, Sleep, Transmitter};
    let mut board = Board::new();
    let Ok(mut panel) = board.panel() else {
        return TestResult::Fail("the panel");
    };
    board.hpd_at = 15;
    run(async {
        panel.backlight_off(&mut board).await?;
        // The receiver reports the end of the picture at once.
        board.dpcd[0x205] = 0;
        panel.sink_off(&mut board).await;
        panel.power_off(&mut board).await?;
        board.now += 100;
        panel.restore_pwm(&mut board).await?;
        panel.power_on(&mut board).await?;
        board.dpcd[0x205] = 1;
        panel.backlight_on(&mut board).await
    })
    .unwrap();
    let order = [
        Sequencer(BACKLIGHT_OFF),
        Transmitter(BACKLIGHT_OFF),
        Sink(SET_POWER, 2),
        Sequencer(POWER_OFF),
        Transmitter(POWER_OFF),
        Pwm(PWM),
        Sleep(400),
        Sequencer(POWER_ON),
        Transmitter(POWER_ON),
        Sleep(10),
        Sleep(10),
        Sequencer(BACKLIGHT_ON),
        Transmitter(BACKLIGHT_ON),
    ];
    if board.steps != order {
        return TestResult::Fail("the order or a wait");
    }
    // A backlight that was off stays off. A receiver that never reports a
    // picture ends the wait after T7, and a hot plug line that stays low ends
    // its own.
    panel.backlight = false;
    board.steps.clear();
    board.dpcd[0x205] = 0;
    board.hpd_at = u64::MAX / 2;
    let start = board.now;
    run(async {
        panel.power_on(&mut board).await?;
        panel.backlight_on(&mut board).await
    })
    .unwrap();
    if board.now - start != HPD_TIMEOUT_MS + T7_MS || board.steps.contains(&Sequencer(BACKLIGHT_ON))
    {
        return TestResult::Fail("the waits have no limit");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/gpu/edp", edp_power_sequence_keeps_the_panels_times);

/// A panel that refreshes itself is told to stop before its power goes. One
/// that only could is left alone.
fn edp_stops_a_panel_that_refreshes_itself() -> TestResult {
    for (capability, enable, on) in [
        (0x70, 0x170, true),
        (0xb0, 0x1b0, true),
        (0x70, 0x170, false),
    ] {
        let mut board = Board::new();
        board.dpcd[capability] = 1;
        board.dpcd[enable] = u8::from(on);
        let Ok(panel) = board.panel() else {
            return TestResult::Fail("the panel was declined");
        };
        run(panel.stop_self_refresh(&mut board));
        let want = if on {
            vec![Step::Sink(enable as u32, 0)]
        } else {
            vec![]
        };
        if board.steps != want {
            return TestResult::Fail("self refresh");
        }
    }
    TestResult::Pass
}
kernel_test_in!("drivers/gpu/edp", edp_stops_a_panel_that_refreshes_itself);

/// A panel that decoded a compressed stream is told to expect one again.
fn edp_expects_a_compressed_stream_again() -> TestResult {
    for (enable, want) in [(1, vec![Step::Sink(0x160, 1)]), (0, vec![])] {
        let mut board = Board::new();
        board.dpcd[0x160] = enable;
        let Ok(panel) = board.panel() else {
            return TestResult::Fail("the panel was declined");
        };
        // The panel forgot it with its power.
        board.dpcd[0x160] = 0;
        if run(panel.start_compression(&mut board)).is_err() || board.steps != want {
            return TestResult::Fail("the panel's decoder");
        }
    }
    TestResult::Pass
}
kernel_test_in!("drivers/gpu/edp", edp_expects_a_compressed_stream_again);

/// An OLED panel with AMD's level registers: the source names itself first, the
/// level goes in after the training, the backlight goes on and off over AUX as
/// well, with the panel's own waits.
fn edp_oled_panel_gets_its_level_back() -> TestResult {
    use Step::{Sequencer, Sink, Sleep, Transmitter};
    let mut board = Board::new();
    board.dpcd[0x317] = 0x10;
    board.dpcd[0x320..0x324].copy_from_slice(&200_000u32.to_le_bytes());
    let Ok(mut panel) = board.panel() else {
        return TestResult::Fail("an OLED panel was declined");
    };
    // The PWM pin tells nothing here.
    panel.backlight = false;
    if run(panel.backlight_off(&mut board)).is_err()
        || board.steps
            != [
                Sequencer(BACKLIGHT_OFF),
                Transmitter(BACKLIGHT_OFF),
                Sink(0x32f, 0),
                Sleep(150),
            ]
    {
        return TestResult::Fail("the backlight off");
    }
    board.steps.clear();
    board.written.clear();
    run(async {
        panel.identify(&mut board).await;
        panel.restore_level(&mut board).await;
        panel.backlight_on(&mut board).await
    })
    .unwrap();
    let want: [(u32, Vec<u8>); 8] = [
        (0x300, vec![0, 0, 0x1a]),
        (0x303, vec![0x00, 0x19, 0, 0, 0, 0, 23, 0, 0]),
        (0x340, vec![80]),
        (0x721, vec![0]),
        (0x320, vec![0x40, 0x0d, 0x03, 0, 0, 0]),
        (0x32e, vec![1]),
        (0x32f, vec![1]),
        (0x32f, vec![1]),
    ];
    if board.written != want {
        return TestResult::Fail("the level");
    }
    let rest: Vec<Step> = board
        .steps
        .iter()
        .copied()
        .filter(|step| !matches!(step, Sink(..)))
        .collect();
    if rest
        != [
            Sleep(30),
            Sleep(50),
            Sequencer(BACKLIGHT_ON),
            Transmitter(BACKLIGHT_ON),
            Sleep(100),
        ]
    {
        return TestResult::Fail("the waits");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/gpu/edp", edp_oled_panel_gets_its_level_back);

/// The registers of the level follow the kind of the panel.
fn edp_level_goes_to_the_registers_the_panel_uses() -> TestResult {
    let level = Level {
        caps: 0x10,
        luminance: true,
        source: ([0; 4], 0),
        display: [1, 0x02, 0x12, 0x34],
        target: [0x40, 0x0d, 0x03],
    };
    // An OLED panel with the luminance of eDP 1.5.
    if level.writes()
        != [
            (0x32e, vec![0]),
            (0x721, vec![0x82]),
            (0x734, vec![0x40, 0x0d, 0x03]),
        ]
    {
        return TestResult::Fail("a luminance");
    }
    // A report that makes no sense gives Linux's 150 nits.
    let dark = Level {
        target: [1, 0, 0],
        ..level
    };
    if dark.millinits() != 150_000 {
        return TestResult::Fail("the default level");
    }
    // An LCD panel that firmware dims over AUX keeps mode and brightness.
    let dimmed = Level {
        caps: 0,
        luminance: false,
        ..level
    };
    if dimmed.writes() != [(0x721, vec![0x02]), (0x722, vec![0x12, 0x34])] {
        return TestResult::Fail("a DPCD brightness");
    }
    // A PWM panel gets no level over AUX.
    if !Level::default().writes().is_empty() {
        return TestResult::Fail("a PWM panel");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/edp",
    edp_level_goes_to_the_registers_the_panel_uses
);
