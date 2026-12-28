// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! An embedded DisplayPort panel on a DCN 3.1.x: its link as firmware trained
//! it, its power sequencer, and its backlight by PWM or over AUX.
//!
//! The panel's rails and its backlight pin are DMCUB's. It runs the VBIOS power
//! sequence with the board's own delays (`dce110_edp_power_control`,
//! `dce110_edp_backlight_control`, `dcn31_panel_cntl.c`). This module sends the
//! commands in Linux's order and adds the waits that are the driver's: 500 ms
//! without power (T12), the hot plug line, the receiver's own report before and
//! after the picture (T7, T9), and what an OLED panel wants on top.
//!
//! A panel forgets its DPCD without power. What the link training does not write
//! is read while the panel is lit and written back: the source's identity, the
//! level of a panel that takes it over AUX ([`Level`]).
use crate::{
    amdgpu_dio::{AuxError, Phy, Route},
    amdgpu_dmub_boot::Loader,
    amdgpu_dp_training::{Error, PanelLink, Settings},
};
use core::future::Future;

/// What DMCUB runs for the panel, besides the PHY.
pub(crate) trait Firmware: Phy {
    /// A command the firmware may take long to answer, and its answer.
    fn slow(&mut self, command: [u8; 64]) -> impl Future<Output = Result<[u8; 64], Error>> + Send;
    fn hpd(&mut self, instance: u8) -> impl Future<Output = Result<bool, Error>> + Send;
    fn now_ms(&self) -> u64;
    fn sleep_ms(&mut self, ms: u64) -> impl Future<Output = ()> + Send;
}
/// The panel's delays are at most about a second in all.
const SLOW_MS: u64 = 3_000; // linux: n/a (NARF policy)
impl Firmware for Loader {
    async fn slow(&mut self, command: [u8; 64]) -> Result<[u8; 64], Error> {
        self.command_within(command, SLOW_MS)
            .await
            .map_err(|_| Error::Source)
    }
    async fn hpd(&mut self, instance: u8) -> Result<bool, Error> {
        Loader::hpd(self, instance, crate::amdgpu_dmub::Channel::Legacy)
            .await
            .map_err(|_| Error::Source)
    }
    fn now_ms(&self) -> u64 {
        narf_time::monotonic_ns() / 1_000_000
    }
    async fn sleep_ms(&mut self, ms: u64) {
        narf_time::SleepUntil::new(narf_time::Deadline::after_ms(ms).as_instant()).await;
    }
}

// DPCD.
const EXTENDED_CAPS: u32 = 0x2200; // linux: DP_DP13_DPCD_REV
const SUPPORTED_LINK_RATES: u32 = 0x010; // linux: DP_SUPPORTED_LINK_RATES
const PSR_SUPPORT: u32 = 0x070; // linux: DP_PSR_SUPPORT
const PANEL_REPLAY_CAP: u32 = 0x0b0; // linux: DP_PANEL_REPLAY_CAP_SUPPORT
const LINK_BW_SET: u32 = 0x100; // linux: DP_LINK_BW_SET
const DOWNSPREAD_CTRL: u32 = 0x107; // linux: DP_DOWNSPREAD_CTRL
const LINK_RATE_SET: u32 = 0x115; // linux: DP_LINK_RATE_SET
const PSR_EN_CFG: u32 = 0x170; // linux: DP_PSR_EN_CFG
const PANEL_REPLAY_CONFIG: u32 = 0x1b0; // linux: PANEL_REPLAY_CONFIG
const DSC_ENABLE: u32 = 0x160; // linux: DP_DSC_ENABLE
const LANE0_1_STATUS: u32 = 0x202; // linux: DP_LANE0_1_STATUS
const SINK_STATUS: u32 = 0x205; // linux: DP_SINK_STATUS
const SOURCE_OUI: u32 = 0x300; // linux: DP_SOURCE_OUI
/// `dpcd_sink_ext_caps`: how the panel wants its level, and whether it is OLED.
const SOURCE_SINK_CAP: u32 = 0x317; // linux: DP_SOURCE_SINK_CAP
/// Four bytes in thousandths of a nit, and two for the time of the change.
const SOURCE_BACKLIGHT_LEVEL: u32 = 0x320; // linux: DP_SOURCE_BACKLIGHT_LEVEL
const SOURCE_BACKLIGHT_CONTROL: u32 = 0x32e; // linux: DP_SOURCE_BACKLIGHT_CONTROL
const SOURCE_BACKLIGHT_ENABLE: u32 = 0x32f; // linux: DP_SOURCE_BACKLIGHT_ENABLE
const SOURCE_MIN_HBLANK: u32 = 0x340; // linux: DP_SOURCE_MINIMUM_HBLANK_SUPPORTED
const SET_POWER: u32 = 0x600; // linux: DP_SET_POWER
const EDP_DPCD_REV: u32 = 0x700; // linux: DP_EDP_DPCD_REV
const EDP_GENERAL_CAP_2: u32 = 0x703; // linux: DP_EDP_GENERAL_CAP_2
const EDP_DISPLAY_CONTROL: u32 = 0x720; // linux: DP_EDP_DISPLAY_CONTROL_REGISTER
const EDP_BACKLIGHT_MODE: u32 = 0x721; // linux: DP_EDP_BACKLIGHT_MODE_SET_REGISTER
const EDP_BACKLIGHT_BRIGHTNESS: u32 = 0x722; // linux: DP_EDP_BACKLIGHT_BRIGHTNESS_MSB
const EDP_TARGET_LUMINANCE: u32 = 0x734; // linux: DP_EDP_PANEL_TARGET_LUMINANCE_VALUE
const EDP_12: u8 = 1; // linux: DP_EDP_12

// `enum bp_transmitter_control_action`, which the LVTMA command shares.
const BACKLIGHT_OFF: u8 = 2;
const BACKLIGHT_ON: u8 = 3;
const POWER_ON: u8 = 12;
const POWER_OFF: u8 = 13;

/// How long the panel stays without power at least (T12).
const T12_MS: u64 = 500;
/// `PANEL_POWER_UP_TIMEOUT` and `HPD_CHECK_INTERVAL`.
const HPD_TIMEOUT_MS: u64 = 300;
const HPD_INTERVAL_MS: u64 = 10;
/// The longest wait for the receiver to report the picture (T7).
const T7_MS: u64 = 50;
/// The longest wait for the receiver to report it gone (T9).
const T9_MS: u64 = 5;

/// `OLED_PRE_T11_DELAY` and `OLED_POST_T7_DELAY`: an OLED panel's own time after
/// its backlight goes off, and before its level counts.
const OLED_OFF_MS: u64 = 150;
const OLED_ON_MS: u64 = 100;
/// `bl_oled_enable_delay` and `post_oui_delay` of `enable_link_dp`.
const OLED_LEVEL_MS: u64 = 50;
const OUI_MS: u64 = 30;
/// The level of an OLED panel whose own report makes no sense, in thousandths
/// of a nit (`set_default_brightness_aux`).
const DEFAULT_LEVEL: u32 = 150_000;
/// `DCN_VERSION_3_14`, and `caps.min_horizontal_blanking_period` with it.
const DCE_VERSION: u8 = 23;
const MIN_HBLANK: u8 = 80;

/// Why a panel is left lit through a sleep: something that lighting it again
/// needs is unknown, or in a state this driver does not set up.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Unknown {
    /// The panel does not answer on AUX.
    Aux,
    /// The link's rate or lanes do not read as a link that is up.
    Link,
    /// No power sequencer reports the panel's power on.
    Power,
}
/// How the panel takes its level over AUX, and the level it has.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Level {
    /// `dpcd_sink_ext_caps`.
    caps: u8,
    /// `panel_luminance_control`: the level is a luminance in the eDP
    /// registers, not in AMD's own.
    luminance: bool,
    /// AMD's level and its control.
    source: ([u8; 4], u8),
    /// EDP_DISPLAY_CONTROL, the mode and the brightness of an eDP 1.2 panel.
    display: [u8; 4],
    target: [u8; 3],
}
impl Level {
    // linux-lit: 0x10=dpcd_sink_ext_caps.bits.oled
    fn oled(&self) -> bool {
        self.caps & 0x10 != 0
    }
    /// The panel takes its level from this driver over AUX.
    // linux-lit: 0x13=sdr_aux_backlight_control | hdr_aux_backlight_control | oled
    fn aux(&self) -> bool {
        self.caps & 0x13 != 0
    }
    /// The panel's own backlight mode wants more than the PWM pin.
    // linux-lit: 0x83=DP_EDP_BACKLIGHT_CONTROL_MODE_MASK | DP_EDP_PANEL_LUMINANCE_CONTROL_ENABLE
    fn dpcd(&self) -> bool {
        !self.aux() && self.display[1] & 0x83 != 0
    }
    async fn read(firmware: &mut impl Firmware, route: Route, edp_12: bool) -> Self {
        // A panel without these registers may refuse them, and has no such level.
        let [caps] = read(firmware, route, SOURCE_SINK_CAP).await.unwrap_or([0]);
        let mut level = Self {
            caps,
            ..Self::default()
        };
        if edp_12 {
            let [cap] = read(firmware, route, EDP_GENERAL_CAP_2)
                .await
                .unwrap_or([0]);
            // linux-lit: 0x10=DP_EDP_PANEL_LUMINANCE_CONTROL_CAPABLE
            level.luminance = cap & 0x10 != 0;
            level.display = read(firmware, route, EDP_DISPLAY_CONTROL)
                .await
                .unwrap_or_default();
        }
        if level.luminance {
            level.target = read(firmware, route, EDP_TARGET_LUMINANCE)
                .await
                .unwrap_or_default();
        }
        if level.aux() && !level.luminance {
            let value = read(firmware, route, SOURCE_BACKLIGHT_LEVEL).await;
            let control = read(firmware, route, SOURCE_BACKLIGHT_CONTROL).await;
            level.source = (value.unwrap_or_default(), control.unwrap_or([0])[0]);
        }
        level
    }
    /// The luminance as Linux would set it: what the panel reported, unless
    /// that is no sane level.
    fn millinits(&self) -> u32 {
        let [low, middle, high] = self.target;
        let value = if self.luminance {
            u32::from_le_bytes([low, middle, high, 0])
        } else {
            u32::from_le_bytes(self.source.0)
        };
        // linux-lit: 1000..=5000000=the bounds in set_default_brightness_aux
        if (1_000..=5_000_000).contains(&value) {
            value
        } else {
            DEFAULT_LEVEL
        }
    }
    /// The registers of the level and their values, in the order of
    /// `edp_set_backlight_level_nits`. The modes of eDP and of AMD exclude each
    /// other, so the one that is not used goes off first.
    fn writes(&self) -> alloc::vec::Vec<(u32, alloc::vec::Vec<u8>)> {
        use alloc::vec;
        let [_, mode, brightness @ ..] = self.display;
        // linux-lit: 0x80=DP_EDP_PANEL_LUMINANCE_CONTROL_ENABLE
        if self.oled() && self.luminance {
            let [low, middle, high, _] = self.millinits().min(0xff_ffff).to_le_bytes();
            vec![
                (SOURCE_BACKLIGHT_CONTROL, vec![0]),
                (EDP_BACKLIGHT_MODE, vec![mode | 0x80]),
                (EDP_TARGET_LUMINANCE, vec![low, middle, high]),
            ]
        } else if self.oled() || self.aux() && !self.luminance && self.source.1 != 0 {
            let [a, b, c, d] = self.millinits().to_le_bytes();
            let control = if self.oled() { 1 } else { self.source.1 };
            vec![
                (EDP_BACKLIGHT_MODE, vec![mode & !0x80]),
                (SOURCE_BACKLIGHT_LEVEL, vec![a, b, c, d, 0, 0]),
                (SOURCE_BACKLIGHT_CONTROL, vec![control]),
            ]
        } else if self.dpcd() {
            let mut writes = vec![
                (EDP_BACKLIGHT_MODE, vec![mode]),
                (EDP_BACKLIGHT_BRIGHTNESS, brightness.to_vec()),
            ];
            if self.luminance {
                writes.push((EDP_TARGET_LUMINANCE, self.target.to_vec()));
            }
            writes
        } else {
            vec![]
        }
    }
}
/// One panel with everything needed to light it again.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Panel {
    route: Route,
    /// The GPU's PCI device ID, which the panel is told.
    device: u16,
    /// `pwrseq_inst`.
    sequencer: u8,
    link: PanelLink,
    /// The panel reports the picture in SINK_STATUS (eDP 1.2).
    reports_picture: bool,
    /// The backlight's PWM registers, as the query gave them.
    pwm: [u32; 4],
    backlight: bool,
    level: Level,
    /// DSC_ENABLE: whether the panel expects a compressed stream.
    compression: u8,
    /// The registers that let the panel refresh itself, if it may.
    self_refresh: [Option<u32>; 2],
    off_since: Option<u64>,
}

async fn aux(
    firmware: &mut impl Firmware,
    route: Route,
    action: u8,
    address: u32,
    data: &mut [u8],
) -> Result<(), Error> {
    for _ in 0..7 {
        match firmware
            .aux(route.channel, route.aux, action, address, data)
            .await
        {
            Ok(()) => return Ok(()),
            Err(AuxError::Defer) => firmware.sleep_ms(1).await,
            Err(AuxError::Failed) => return Err(Error::Aux),
        }
    }
    Err(Error::Aux)
}
async fn read<const N: usize>(
    firmware: &mut impl Firmware,
    route: Route,
    address: u32,
) -> Result<[u8; N], Error> {
    let mut data = [0; N];
    aux(firmware, route, 0x90, address, &mut data).await?;
    Ok(data)
}
async fn write(
    firmware: &mut impl Firmware,
    route: Route,
    address: u32,
    values: &[u8],
) -> Result<(), Error> {
    let mut data = [0; 16];
    let data = data.get_mut(..values.len()).ok_or(Error::Invalid)?;
    data.copy_from_slice(values);
    aux(firmware, route, 0x80, address, data).await
}
/// The rate code of an entry of the panel's own table, which counts in 200 kHz.
/// PHY commands take multiples of 270 MHz, and every eDP rate is one.
fn table_rate(entry: [u8; 2]) -> Option<u8> {
    let khz = u32::from(u16::from_le_bytes(entry)) * 200;
    (khz != 0 && khz % 270_000 == 0)
        .then(|| u8::try_from(khz / 270_000).ok())
        .flatten()
}
/// `DMUB_CMD__PANEL_CNTL` (74).
fn panel_control(sub_type: u8, sequencer: u8, pwm: [u32; 4]) -> [u8; 64] {
    let mut command = [0; 64];
    command[0] = 74;
    command[1] = sub_type;
    command[3] = 32;
    command[4] = sequencer;
    for (at, value) in [12, 16, 20, 28].into_iter().zip(pwm) {
        command[at..at + 4].copy_from_slice(&value.to_le_bytes());
    }
    command
}
impl Panel {
    /// Read the lit panel on `route`. `lanes` is what its encoder drives, and
    /// `device` the GPU's PCI device ID.
    pub(crate) async fn read(
        firmware: &mut impl Firmware,
        route: Route,
        lanes: u8,
        device: u16,
    ) -> Result<Self, Unknown> {
        let mut caps: [u8; 16] = read(firmware, route, 0).await.map_err(|_| Unknown::Aux)?;
        // linux-lit: 0x80=DP_EXTENDED_RECEIVER_CAP_FIELD_PRESENT
        if caps[14] & 0x80 != 0 {
            caps = read(firmware, route, EXTENDED_CAPS)
                .await
                .map_err(|_| Unknown::Aux)?;
        }
        let link = Self::read_link(firmware, route, lanes, caps).await?;
        let mut self_refresh = [None; 2];
        for (slot, (capability, enable)) in self_refresh.iter_mut().zip([
            (PSR_SUPPORT, PSR_EN_CFG),
            (PANEL_REPLAY_CAP, PANEL_REPLAY_CONFIG),
        ]) {
            // A panel without the feature may refuse the address.
            let [capable] = read(firmware, route, capability).await.unwrap_or([0]);
            if capable == 0 {
                continue;
            }
            let [enabled] = read(firmware, route, enable)
                .await
                .map_err(|_| Unknown::Aux)?;
            // linux-lit: 1=DP_PSR_ENABLE, DP_PANEL_REPLAY_ENABLE
            *slot = (enabled & 1 != 0).then_some(enable);
        }
        let [revision] = read(firmware, route, EDP_DPCD_REV).await.unwrap_or([0]);
        let reports_picture = revision >= EDP_12;
        let level = Level::read(firmware, route, reports_picture).await;
        let [compression] = read(firmware, route, DSC_ENABLE).await.unwrap_or([0]);
        // The board may wire the panel to either sequencer
        // (`support_edp0_on_dp1`). Only the panel's reports power.
        let mut found = None;
        for sequencer in 0..2 {
            let reply = firmware
                .slow(panel_control(1, sequencer, [0; 4]))
                .await
                .map_err(|_| Unknown::Power)?;
            if reply[24] & 2 != 0 && found.is_none() {
                let word = |at: usize| {
                    u32::from_le_bytes([reply[at], reply[at + 1], reply[at + 2], reply[at + 3]])
                };
                found = Some((
                    sequencer,
                    [word(12), word(16), word(20), word(28)],
                    reply[24] & 1 != 0,
                ));
            }
        }
        let (sequencer, pwm, backlight) = found.ok_or(Unknown::Power)?;
        Ok(Self {
            route,
            device,
            sequencer,
            link,
            reports_picture,
            pwm,
            backlight,
            level,
            compression,
            self_refresh,
            off_since: None,
        })
    }
    async fn read_link(
        firmware: &mut impl Firmware,
        route: Route,
        lanes: u8,
        caps: [u8; 16],
    ) -> Result<PanelLink, Unknown> {
        let [rate, lane_set]: [u8; 2] = read(firmware, route, LINK_BW_SET)
            .await
            .map_err(|_| Unknown::Aux)?;
        let [spread] = read(firmware, route, DOWNSPREAD_CTRL)
            .await
            .map_err(|_| Unknown::Aux)?;
        let status: [u8; 6] = read(firmware, route, LANE0_1_STATUS)
            .await
            .map_err(|_| Unknown::Aux)?;
        let (rate, rate_set) = if rate != 0 {
            (rate, None)
        } else {
            let [index] = read(firmware, route, LINK_RATE_SET)
                .await
                .map_err(|_| Unknown::Aux)?;
            let index = index & 7;
            let entry = read(firmware, route, SUPPORTED_LINK_RATES + u32::from(index) * 2)
                .await
                .map_err(|_| Unknown::Aux)?;
            (table_rate(entry).ok_or(Unknown::Link)?, Some(index))
        };
        // Clock, equalization and symbol lock on each lane, and their alignment.
        let up = (0..usize::from(lanes.min(4)))
            .all(|lane| status[lane / 2] >> (4 * (lane % 2)) & 7 == 7)
            && status[2] & 1 != 0;
        if !up
            || !(6..=30).contains(&rate)
            || !matches!(lanes, 1 | 2 | 4)
            || lane_set & 0x1f != lanes
            || caps[14] & 0x7f > 4
        {
            return Err(Unknown::Link);
        }
        Ok(PanelLink {
            settings: Settings {
                rate,
                lanes,
                enhanced: lane_set & 0x80 != 0,
            },
            spread,
            rate_set,
            caps,
        })
    }
    pub(crate) fn link(&self) -> &PanelLink {
        &self.link
    }
    /// One step of the VBIOS power sequencer: `enable_lvtma_control`, then the
    /// transmitter command with the same action, as Linux sends both.
    async fn step(&self, firmware: &mut impl Firmware, action: u8) -> Result<(), Error> {
        let mut command = [0; 64];
        // DMUB_CMD__VBIOS, DMUB_CMD__VBIOS_LVTMA_CONTROL
        command[0] = 128;
        command[1] = 15;
        command[3] = 8;
        command[4] = action;
        command[8] = self.sequencer;
        firmware.slow(command).await?;
        let mut command = [0; 64];
        // DMUB_CMD__VBIOS_DIG1_TRANSMITTER_CONTROL
        command[0] = 128;
        command[1] = 1;
        command[3] = 60;
        command[4] = self.route.backend;
        command[5] = action;
        command[7] = 4;
        command[12] = self.route.hpd;
        command[14] = 20; // CONNECTOR_ID_EDP
        firmware.slow(command).await.map(drop)
    }
    /// Wait until the receiver reports that it has a picture or, with `false`,
    /// that it has none (`edp_receiver_ready_T7`, `_T9`). Linux goes on after
    /// the longest time the panel is allowed, and so does this.
    async fn wait_picture(&self, firmware: &mut impl Firmware, picture: bool) {
        if !self.reports_picture {
            return;
        }
        let limit = if picture { T7_MS } else { T9_MS };
        let start = firmware.now_ms();
        loop {
            match read(firmware, self.route, SINK_STATUS).await {
                Ok([status]) if (status & 1 != 0) == picture => return,
                Err(_) => return,
                Ok(_) => {}
            }
            if firmware.now_ms().saturating_sub(start) >= limit {
                return;
            }
            firmware.sleep_ms(1).await;
        }
    }
    /// A panel that refreshes itself shows the stream again
    /// (`edp_set_psr_allow_active(false)`). Nothing here runs the source's half
    /// of it, and the panel comes back with it off.
    pub(crate) async fn stop_self_refresh(&self, firmware: &mut impl Firmware) {
        for register in self.self_refresh.into_iter().flatten() {
            // Its power goes in any case.
            let _ = write(firmware, self.route, register, &[0]).await;
        }
    }
    /// `edp_backlight_enable_aux`, and the same for a panel whose own mode has
    /// it on. A write that fails changes nothing in Linux either.
    async fn enable_aux(&self, firmware: &mut impl Firmware, on: bool) {
        if self.level.aux() && !self.level.luminance {
            let _ = write(
                firmware,
                self.route,
                SOURCE_BACKLIGHT_ENABLE,
                &[u8::from(on)],
            )
            .await;
        }
        if self.level.dpcd() {
            // linux-lit: 1=DP_EDP_BACKLIGHT_ENABLE
            let control = self.level.display[0] & if on { 0xff } else { !1 };
            let _ = write(firmware, self.route, EDP_DISPLAY_CONTROL, &[control]).await;
        }
    }
    /// `dce110_edp_backlight_control(false)`, before the stream stops.
    pub(crate) async fn backlight_off(&self, firmware: &mut impl Firmware) -> Result<(), Error> {
        // The pin says nothing of a panel that takes its level over AUX.
        if !self.backlight && !self.level.aux() {
            return Ok(());
        }
        let result = self.step(firmware, BACKLIGHT_OFF).await;
        self.enable_aux(firmware, false).await;
        if self.level.oled() {
            firmware.sleep_ms(OLED_OFF_MS).await;
        }
        result
    }
    /// The backlight as it was, once the panel has a picture (T7).
    pub(crate) async fn backlight_on(&self, firmware: &mut impl Firmware) -> Result<(), Error> {
        self.wait_picture(firmware, true).await;
        if !self.backlight && !self.level.aux() {
            return Ok(());
        }
        let result = self.step(firmware, BACKLIGHT_ON).await;
        if self.level.oled() {
            firmware.sleep_ms(OLED_ON_MS).await;
        }
        self.enable_aux(firmware, true).await;
        result
    }
    /// `dpcd_set_source_specific_data`: who drives the panel. It answers in
    /// AMD's own registers only after that. Before the link training.
    pub(crate) async fn identify(&self, firmware: &mut impl Firmware) {
        let [low, high] = self.device.to_le_bytes();
        for (address, data) in [
            // AMD's OUI, then `struct dpcd_amd_device_id`.
            (SOURCE_OUI, &[0, 0, 0x1a][..]),
            (
                SOURCE_OUI + 3,
                &[low, high, 0, 0, 0, 0, DCE_VERSION, 0, 0][..],
            ),
            (SOURCE_MIN_HBLANK, &[MIN_HBLANK][..]),
        ] {
            let _ = write(firmware, self.route, address, data).await;
        }
        if self.level.caps != 0 {
            firmware.sleep_ms(OUI_MS).await;
        }
    }
    /// `dm_helpers_dp_write_dsc_enable` for a panel whose stream is compressed,
    /// after the link training and before the stream.
    pub(crate) async fn start_compression(
        &self,
        firmware: &mut impl Firmware,
    ) -> Result<(), Error> {
        if self.compression & 1 == 0 {
            return Ok(());
        }
        write(firmware, self.route, DSC_ENABLE, &[self.compression]).await
    }
    /// The level of a panel that takes it over AUX, after the link training
    /// (`set_default_brightness_aux` and the enable in `enable_link_dp`).
    pub(crate) async fn restore_level(&self, firmware: &mut impl Firmware) {
        for (address, data) in self.level.writes() {
            let _ = write(firmware, self.route, address, &data).await;
        }
        if self.level.oled() {
            firmware.sleep_ms(OLED_LEVEL_MS).await;
        }
        if self.level.aux() {
            self.enable_aux(firmware, true).await;
        }
    }
    /// The panel has no picture any more, and its receiver sleeps
    /// (`dpcd_write_rx_power_ctrl(false)`). Before the PHY goes off.
    pub(crate) async fn sink_off(&self, firmware: &mut impl Firmware) {
        self.wait_picture(firmware, false).await;
        // Its power goes next in any case.
        let _ = write(firmware, self.route, SET_POWER, &[2]).await;
    }
    /// `dce110_edp_power_control(false)`, after the PHY.
    pub(crate) async fn power_off(&mut self, firmware: &mut impl Firmware) -> Result<(), Error> {
        let result = self.step(firmware, POWER_OFF).await;
        // Even a step that failed may have cut the power.
        self.off_since = Some(firmware.now_ms());
        result
    }
    /// `dcn31_panel_cntl_hw_init`: the backlight's PWM registers as they were,
    /// and with them the level.
    pub(crate) async fn restore_pwm(&self, firmware: &mut impl Firmware) -> Result<(), Error> {
        firmware
            .slow(panel_control(0, self.sequencer, self.pwm))
            .await
            .map(drop)
    }
    /// `dce110_edp_power_control(true)`, 500 ms after the power went off at the
    /// earliest, then the wait for the panel's hot plug line. Linux goes on if
    /// the line stays low, and so does this.
    pub(crate) async fn power_on(&mut self, firmware: &mut impl Firmware) -> Result<(), Error> {
        if let Some(since) = self.off_since {
            let off = firmware.now_ms().saturating_sub(since);
            if off < T12_MS {
                firmware.sleep_ms(T12_MS - off).await;
            }
        }
        self.step(firmware, POWER_ON).await?;
        if let Some(instance) = self.route.hpd.checked_sub(1) {
            for _ in 0..HPD_TIMEOUT_MS / HPD_INTERVAL_MS {
                if firmware.hpd(instance).await? {
                    break;
                }
                firmware.sleep_ms(HPD_INTERVAL_MS).await;
            }
        }
        Ok(())
    }
}

#[cfg(feature = "kernel-test")]
#[path = "amdgpu_edp_tests.rs"]
mod tests;
