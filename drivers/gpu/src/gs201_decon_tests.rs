// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Fixture smokes for the GS201 DECON0/DSIM + S6E3FC3
//! model (#5684): probe binding against the stock-DT
//! fixture, mode/plane validation, DPMS/brightness command
//! sequences, and the fail-closed unknowns (panel init,
//! trigger, lanes, rail/clock gating). Nothing here asserts
//! silicon behaviour; sequences asserted are the MIPI DCS
//! standard edges and caller-supplied evidence verbatim.

use narf_kernel_test::{kernel_test_in, TestResult};

use super::gs201_decon::*;
use super::*;

fn probed() -> DeconKms {
    DeconKms::probe(Probe::panther_fixture()).unwrap()
}

/// A caller-supplied vendor step, standing in for evidence
/// data. The opcode/params are fixture input, not a claim
/// about the real S6E3FC3 table.
const FIXTURE_VENDOR_STEP: DcsCommand = DcsCommand::Vendor {
    opcode: 0xF0,
    params: &[0x5A],
};

fn initialised() -> (DeconKms, RecordingSink) {
    let mut kms = probed();
    kms.request_power_up();
    kms.set_mode(PanelMode::EVIDENCED).unwrap();
    let mut sink = RecordingSink::default();
    kms.panel_mut()
        .init(
            InitEvidence::VendorSequence {
                steps: &[FIXTURE_VENDOR_STEP],
                append_standard_wake: true,
            },
            &mut sink,
        )
        .unwrap();
    (kms, sink)
}

fn smoke_gs201_decon_probe() -> TestResult {
    let kms = probed();
    if kms.decon_main().base != 0x1c24_0000 || kms.dsim_dsi().base != 0x1c2c_0000 {
        return TestResult::Fail("decon/dsim bases from DT fixture");
    }
    if !kms.decon_main().contains(0x1c24_0030) || kms.decon_main().contains(0x1c25_0000) {
        return TestResult::Fail("main window bounds");
    }
    // Wrong compatible, wrong id, missing window, undeclared
    // supply/PD and out-of-range max_win all refuse probe.
    let mut p = Probe::panther_fixture();
    p.panel_compatible = "samsung,other-panel";
    if DeconKms::probe(p).is_ok() {
        return TestResult::Fail("panel compatible mismatch probes");
    }
    let mut p = Probe::panther_fixture();
    p.decon_id = 1;
    if DeconKms::probe(p).is_ok() {
        return TestResult::Fail("decon id 1 probes as DECON0");
    }
    let mut p = Probe::panther_fixture();
    p.decon_windows.retain(|w| w.name != "dqe");
    if DeconKms::probe(p).is_ok() {
        return TestResult::Fail("missing dqe window probes");
    }
    let mut p = Probe::panther_fixture();
    p.supplies.retain(|s| s.name != "vddi");
    if DeconKms::probe(p).is_ok() {
        return TestResult::Fail("undeclared vddi probes");
    }
    let mut p = Probe::panther_fixture();
    p.power_domain = 0;
    if DeconKms::probe(p).is_ok() {
        return TestResult::Fail("undeclared disp PD probes");
    }
    let mut p = Probe::panther_fixture();
    p.max_win = DECON0_MAX_WIN + 1;
    if DeconKms::probe(p).is_ok() {
        return TestResult::Fail("max_win above evidenced ceiling probes");
    }
    // DRM objects: DSI connector/encoder, CRTC 0, one mode.
    let (conn, enc, crtc) = kms.kms_objects();
    if conn.connector_type != drm::card::ConnectorType::Dsi
        || conn.status != drm::card::ConnectorStatus::Connected
        || conn.modes.len() != 1
        || conn.modes[0].width != 1080
        || conn.modes[0].height != 2400
        || conn.modes[0].refresh_hz != 0
        || enc.encoder_type != drm::card::EncoderType::Dsi
        || enc.possible_crtcs != 1
        || crtc.enabled
    {
        return TestResult::Fail("kms objects shape");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/gpu/gs201_decon", smoke_gs201_decon_probe);

fn smoke_gs201_decon_mode_plane() -> TestResult {
    let mut kms = probed();
    // Mode set before power-up request refuses.
    if kms.set_mode(PanelMode::EVIDENCED).is_ok() {
        return TestResult::Fail("mode set before power-up");
    }
    kms.request_power_up();
    // Only the evidenced resolution; refresh 0 is not a rate.
    for bad in [
        PanelMode {
            width: 1440,
            height: 3120,
            refresh_hz: None,
        },
        PanelMode {
            width: 1080,
            height: 2400,
            refresh_hz: Some(0),
        },
    ] {
        if kms.set_mode(bad) != Err(DeconError::InvalidMode) {
            return TestResult::Fail("unevidenced mode accepted");
        }
    }
    if kms.set_mode(PanelMode::EVIDENCED).is_err() || kms.state() != KmsState::ModeSet {
        return TestResult::Fail("evidenced mode set");
    }
    let primary = Plane {
        fb_width: 1080,
        fb_height: 2400,
        pitch: 1080 * 4,
        format: PlaneFormat::Xrgb8888,
        dst_x: 0,
        dst_y: 0,
        dst_w: 1080,
        dst_h: 2400,
        zpos: 0,
    };
    if kms.set_plane(0, Some(primary)).is_err() {
        return TestResult::Fail("primary plane");
    }
    // Index bound, duplicate zpos, pitch, bounds, scaling.
    if kms.set_plane(DECON0_MAX_WIN, Some(primary)).is_ok() {
        return TestResult::Fail("plane index >= max_win");
    }
    let mut overlay = primary;
    overlay.fb_width = 64;
    overlay.fb_height = 64;
    overlay.pitch = 64 * 4;
    overlay.dst_w = 64;
    overlay.dst_h = 64;
    if kms.set_plane(1, Some(overlay)).is_ok() {
        return TestResult::Fail("duplicate zpos");
    }
    overlay.zpos = 1;
    if kms.set_plane(1, Some(overlay)).is_err() {
        return TestResult::Fail("overlay plane");
    }
    let mut bad = overlay;
    bad.zpos = 2;
    bad.pitch = 64;
    if kms.set_plane(2, Some(bad)).is_ok() {
        return TestResult::Fail("short pitch");
    }
    bad.pitch = 64 * 4;
    bad.dst_x = 1080 - 32;
    if kms.set_plane(2, Some(bad)).is_ok() {
        return TestResult::Fail("plane outside mode");
    }
    bad.dst_x = 0;
    bad.dst_w = 128;
    if kms.set_plane(2, Some(bad)).is_ok() {
        return TestResult::Fail("scaled plane without scaler evidence");
    }
    // Clear works; cleared slot reads back empty.
    if kms.set_plane(1, None).is_err() || kms.plane(1).is_some() {
        return TestResult::Fail("plane clear");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/gpu/gs201_decon", smoke_gs201_decon_mode_plane);

fn smoke_gs201_panel_init_fail_closed() -> TestResult {
    let mut kms = probed();
    let mut sink = RecordingSink::default();
    // Unknown init: fail closed, nothing sent, state held.
    match kms.panel_mut().init(InitEvidence::Unknown, &mut sink) {
        Err(DeconError::UnknownSequence(_)) => {}
        _ => return TestResult::Fail("unknown init does not fail closed"),
    }
    if !sink.sent.is_empty() || kms.panel().state() != PanelState::Uninitialised {
        return TestResult::Fail("unknown init sent commands");
    }
    // Empty evidence is still unknown.
    if kms
        .panel_mut()
        .init(
            InitEvidence::VendorSequence {
                steps: &[],
                append_standard_wake: true,
            },
            &mut sink,
        )
        .is_ok()
    {
        return TestResult::Fail("empty init evidence accepted");
    }
    // DPMS/brightness before init refuse.
    if kms
        .set_dpms(drm::connector_state::Dpms::On, &mut sink)
        .is_ok()
        || kms.panel_mut().set_brightness(128, &mut sink).is_ok()
    {
        return TestResult::Fail("DPMS/brightness before init");
    }
    // Evidenced sequence sent verbatim, then standard wake.
    let (kms, sink) = initialised();
    if sink.sent
        != [
            FIXTURE_VENDOR_STEP,
            DcsCommand::SleepOut,
            DcsCommand::DisplayOn,
        ]
        || kms.panel().state() != PanelState::On
    {
        return TestResult::Fail("init sequence + wake");
    }
    // Re-init refuses.
    let mut kms = kms;
    let mut sink = RecordingSink::default();
    if kms
        .panel_mut()
        .init(
            InitEvidence::VendorSequence {
                steps: &[FIXTURE_VENDOR_STEP],
                append_standard_wake: false,
            },
            &mut sink,
        )
        .is_ok()
    {
        return TestResult::Fail("double init");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/gs201_decon",
    smoke_gs201_panel_init_fail_closed
);

fn smoke_gs201_panel_dpms_brightness() -> TestResult {
    use drm::connector_state::Dpms;
    let (mut kms, _sink) = initialised();
    let mut sink = RecordingSink::default();
    // Brightness while On writes DCS 0x51 immediately.
    if kms
        .panel_mut()
        .set_brightness_percent(50, &mut sink)
        .is_err()
        || sink.sent != [DcsCommand::WriteBrightness(127)]
    {
        return TestResult::Fail("brightness percent write");
    }
    if kms
        .panel_mut()
        .set_brightness_percent(101, &mut sink)
        .is_ok()
    {
        return TestResult::Fail("brightness percent > 100");
    }
    // On -> Standby: display off only. Idempotent: nothing.
    sink.sent.clear();
    if kms.set_dpms(Dpms::Standby, &mut sink).is_err()
        || sink.sent != [DcsCommand::DisplayOff]
        || kms.state() != KmsState::ModeSet
    {
        return TestResult::Fail("DPMS On->Standby");
    }
    sink.sent.clear();
    if kms.set_dpms(Dpms::Suspend, &mut sink).is_err() || !sink.sent.is_empty() {
        return TestResult::Fail("DPMS Standby->Suspend not idempotent");
    }
    // Brightness while dark records only, applied on wake.
    if kms.panel_mut().set_brightness(200, &mut sink).is_err() || !sink.sent.is_empty() {
        return TestResult::Fail("brightness lit a dark panel");
    }
    if kms.set_dpms(Dpms::On, &mut sink).is_err()
        || sink.sent != [DcsCommand::DisplayOn, DcsCommand::WriteBrightness(200)]
        || kms.state() != KmsState::Active
    {
        return TestResult::Fail("DPMS Standby->On + brightness restore");
    }
    // On -> Off: display off + sleep in. Off -> On: sleep
    // out + display on + brightness restore.
    sink.sent.clear();
    if kms.set_dpms(Dpms::Off, &mut sink).is_err()
        || sink.sent != [DcsCommand::DisplayOff, DcsCommand::SleepIn]
        || kms.panel().state() != PanelState::Off
    {
        return TestResult::Fail("DPMS On->Off");
    }
    sink.sent.clear();
    if kms.set_dpms(Dpms::On, &mut sink).is_err()
        || sink.sent
            != [
                DcsCommand::SleepOut,
                DcsCommand::DisplayOn,
                DcsCommand::WriteBrightness(200),
            ]
    {
        return TestResult::Fail("DPMS Off->On");
    }
    // Disable: panel off, planes/mode cleared, Disabled.
    sink.sent.clear();
    if kms.disable(&mut sink).is_err()
        || kms.state() != KmsState::Disabled
        || kms.plane(0).is_some()
    {
        return TestResult::Fail("disable");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/gpu/gs201_decon", smoke_gs201_panel_dpms_brightness);

fn smoke_gs201_decon_trigger_and_policy() -> TestResult {
    let (mut kms, _sink) = initialised();
    let mut sink = RecordingSink::default();
    // Trigger before Active / without primary refuses.
    if kms
        .trigger_flip(TriggerEvidence::CommunityLeadUnverified)
        .is_ok()
    {
        return TestResult::Fail("trigger while not Active");
    }
    kms.set_dpms(drm::connector_state::Dpms::On, &mut sink)
        .unwrap();
    if kms
        .trigger_flip(TriggerEvidence::CommunityLeadUnverified)
        .is_ok()
    {
        return TestResult::Fail("trigger without primary plane");
    }
    kms.set_plane(
        0,
        Some(Plane {
            fb_width: 1080,
            fb_height: 2400,
            pitch: 1080 * 4,
            format: PlaneFormat::Argb8888,
            dst_x: 0,
            dst_y: 0,
            dst_w: 1080,
            dst_h: 2400,
            zpos: 0,
        }),
    )
    .unwrap();
    // Unknown trigger programming fails closed naming it.
    match kms.trigger_flip(TriggerEvidence::Unknown) {
        Err(DeconError::UnknownSequence(_)) => {}
        _ => return TestResult::Fail("unknown trigger does not fail closed"),
    }
    // The community lead, explicitly presented, is the
    // evidenced address/value and labelled unverified.
    match kms.trigger_flip(TriggerEvidence::CommunityLeadUnverified) {
        Ok(w) if w.addr == 0x1c24_0030 && w.value == 0x3061 && w.unverified_lead => {}
        _ => return TestResult::Fail("community trigger lead write"),
    }
    // Rail/PD/clock gating refused; lanes unknown.
    if !matches!(
        kms.request_power_down(),
        Err(DeconError::BootloaderOwned(_))
    ) || !matches!(kms.gate_clocks(), Err(DeconError::BootloaderOwned(_)))
    {
        return TestResult::Fail("bootloader-owned gating not refused");
    }
    if !matches!(kms.dsim_set_lanes(4), Err(DeconError::UnknownSequence(_))) {
        return TestResult::Fail("lane count invented");
    }
    // Raw DSIM link cells carried uninterpreted.
    if kms.dsim_link_raw() != (0x44e, 0x14, [2, 0xb3, 2, 0x5cab]) {
        return TestResult::Fail("dsim raw link cells");
    }
    // DSI packet encoding: short no-param / 1-param / long.
    let p = dsi_encode(&DcsCommand::DisplayOn);
    if p.data_type != 0x05 || p.payload != [0x29] {
        return TestResult::Fail("dsi short write");
    }
    let p = dsi_encode(&DcsCommand::WriteBrightness(0x80));
    if p.data_type != 0x15 || p.payload != [0x51, 0x80] {
        return TestResult::Fail("dsi 1-param write");
    }
    let p = dsi_encode(&DcsCommand::Vendor {
        opcode: 0xF0,
        params: &[1, 2, 3],
    });
    if p.data_type != 0x39 || p.payload != [0xF0, 1, 2, 3] {
        return TestResult::Fail("dsi long write");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/gs201_decon",
    smoke_gs201_decon_trigger_and_policy
);
