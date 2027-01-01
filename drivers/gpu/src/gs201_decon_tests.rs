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

fn primary_window() -> WindowConfig {
    WindowConfig::opaque(Plane {
        fb_width: 1080,
        fb_height: 2400,
        pitch: 1080 * 4,
        format: PlaneFormat::Xrgb8888,
        dst_x: 0,
        dst_y: 0,
        dst_w: 1080,
        dst_h: 2400,
        zpos: 0,
    })
}

fn overlay_window(zpos: u32) -> WindowConfig {
    let mut w = WindowConfig::opaque(Plane {
        fb_width: 128,
        fb_height: 128,
        pitch: 128 * 4,
        format: PlaneFormat::Argb8888,
        dst_x: 16,
        dst_y: 16,
        dst_w: 128,
        dst_h: 128,
        zpos,
    });
    w.blend = BlendMode::Coverage;
    w
}

fn smoke_gs201_decon_atomic_commit() -> TestResult {
    let (mut kms, _sink) = initialised();
    let mut sink = RecordingSink::default();
    // Full modeset commit: mode + primary + overlay +
    // brightness + active, allowed as a modeset.
    let commit = AtomicCommit {
        allow_modeset: true,
        mode: Some(Some(PanelMode::EVIDENCED)),
        active: Some(true),
        windows: alloc::vec![(0, Some(primary_window())), (1, Some(overlay_window(1)))],
        brightness_percent: Some(50),
        ..Default::default()
    };
    // TEST_ONLY checks and mutates/sends nothing.
    let mut test = commit.clone();
    test.test_only = true;
    match kms.atomic_commit(&test, &mut sink) {
        Ok(r) if r.modeset && r.test_only && r.windows_changed == 2 => {}
        _ => return TestResult::Fail("atomic TEST_ONLY receipt"),
    }
    if kms.window(0).is_some() || !sink.sent.is_empty() || kms.frame_seq() != 0 {
        return TestResult::Fail("TEST_ONLY mutated state");
    }
    // Same commit without ALLOW_MODESET refuses whole.
    let mut no_modeset = commit.clone();
    no_modeset.allow_modeset = false;
    if kms.atomic_commit(&no_modeset, &mut sink).is_ok() || kms.window(0).is_some() {
        return TestResult::Fail("modeset without ALLOW_MODESET applied");
    }
    // Real commit applies all; brightness restored once on
    // wake (panel was already On from init, so one write).
    match kms.atomic_commit(&commit, &mut sink) {
        Ok(r)
            if r.modeset
                && r.frame_seq == 1
                && r.bytes_per_frame == 1080 * 2400 * 4 + 128 * 128 * 4 => {}
        _ => return TestResult::Fail("atomic modeset receipt"),
    }
    if kms.state() != KmsState::Active
        || kms.window(1).is_none()
        || sink.sent != [DcsCommand::WriteBrightness(127)]
        || !kms.flip_pending()
    {
        return TestResult::Fail("atomic modeset applied state");
    }
    if kms.complete_flip() != Ok(1) || kms.complete_flip().is_ok() {
        return TestResult::Fail("flip completion lifecycle");
    }
    // Plane-only flip commit needs no modeset permission.
    let mut moved = overlay_window(1);
    moved.plane.dst_x = 32;
    let flip = AtomicCommit {
        windows: alloc::vec![(1, Some(moved))],
        ..Default::default()
    };
    if kms.atomic_commit(&flip, &mut sink).is_err()
        || kms.window(1).map(|w| w.plane.dst_x) != Some(32)
    {
        return TestResult::Fail("atomic plane-only flip");
    }
    kms.complete_flip().unwrap();
    // One bad window rejects the whole commit: the good
    // window in the same commit is not applied.
    let mut bad = overlay_window(2);
    bad.src_x = 64; // src rect runs past the 128-wide fb
    let mixed = AtomicCommit {
        windows: alloc::vec![(1, None), (2, Some(bad))],
        ..Default::default()
    };
    if kms.atomic_commit(&mixed, &mut sink).is_ok() || kms.window(1).is_none() {
        return TestResult::Fail("partial atomic commit applied");
    }
    // Clearing the primary while Active, duplicate plane
    // entries, duplicate zpos and over-budget all refuse.
    for bad_commit in [
        AtomicCommit {
            windows: alloc::vec![(0, None)],
            ..Default::default()
        },
        AtomicCommit {
            windows: alloc::vec![(1, None), (1, Some(overlay_window(1)))],
            ..Default::default()
        },
        AtomicCommit {
            windows: alloc::vec![(2, Some(overlay_window(1)))],
            ..Default::default()
        },
        AtomicCommit {
            bandwidth_budget: Some(1024),
            ..Default::default()
        },
    ] {
        if kms.atomic_check(&bad_commit).is_ok() {
            return TestResult::Fail("invalid atomic commit checks ok");
        }
    }
    // Disable is a modeset: mode+active+windows together.
    sink.sent.clear();
    let disable = AtomicCommit {
        allow_modeset: true,
        mode: Some(None),
        active: Some(false),
        windows: alloc::vec![(0, None), (1, None)],
        ..Default::default()
    };
    if kms.atomic_commit(&disable, &mut sink).is_err()
        || kms.state() != KmsState::Disabled
        || kms.window(0).is_some()
        || sink.sent != [DcsCommand::DisplayOff, DcsCommand::SleepIn]
    {
        return TestResult::Fail("atomic disable");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/gpu/gs201_decon", smoke_gs201_decon_atomic_commit);

fn smoke_gs201_decon_windows_blending() -> TestResult {
    // Blend math fixtures (truncating rounding, stated).
    // Coverage, half-alpha white over opaque black.
    if blend_pixel(0xff00_0000, 0x80ff_ffff, 0xffff, BlendMode::Coverage) != 0xff80_8080 {
        return TestResult::Fail("coverage blend");
    }
    // Premultiplied: src already scaled, dst shows through.
    if blend_pixel(0xff00_0000, 0x8080_8080, 0xffff, BlendMode::Premultiplied) != 0xff80_8080 {
        return TestResult::Fail("premultiplied blend");
    }
    // Plane alpha halves a coverage blend again.
    if blend_pixel(0xff00_0000, 0xffff_ffff, 0x8000, BlendMode::Coverage) != 0xff7f_7f7f {
        return TestResult::Fail("plane alpha blend");
    }
    // None replaces and forces opaque.
    if blend_pixel(0xff11_2233, 0x00aa_bbcc, 0, BlendMode::None) != 0xffaa_bbcc {
        return TestResult::Fail("blend none");
    }
    // Window validation: Xrgb alpha, zpos ceiling, damage
    // outside dst, scaled source.
    let mode = PanelMode::EVIDENCED;
    let mut w = primary_window();
    w.alpha = 0x8000;
    if w.validate(&mode, DECON0_MAX_WIN).is_ok() {
        return TestResult::Fail("translucent Xrgb window");
    }
    let mut w = overlay_window(DECON0_MAX_WIN);
    if w.validate(&mode, DECON0_MAX_WIN).is_ok() {
        return TestResult::Fail("zpos at max_win");
    }
    w = overlay_window(1);
    w.damage = Some(DamageRect {
        x: 16,
        y: 16,
        w: 8,
        h: 8,
    });
    if w.validate(&mode, DECON0_MAX_WIN).is_err() {
        return TestResult::Fail("in-window damage refused");
    }
    w.damage = Some(DamageRect {
        x: 16,
        y: 16,
        w: 256,
        h: 8,
    });
    if w.validate(&mode, DECON0_MAX_WIN).is_ok() {
        return TestResult::Fail("damage outside dst");
    }
    w = overlay_window(1);
    w.src_w = 64;
    if w.validate(&mode, DECON0_MAX_WIN).is_ok() {
        return TestResult::Fail("scaled source window");
    }
    // Z-order + occlusion: opaque full-screen primary hides
    // a lower overlay; a translucent top window hides none.
    let mut lower = overlay_window(0);
    lower.plane.zpos = 0;
    let mut cover = primary_window();
    cover.plane.zpos = 1;
    let mut top = overlay_window(2);
    top.alpha = 0x8000;
    let windows = alloc::vec![Some(lower), Some(cover), Some(top), None];
    let (order, occluded) = composite_order(&windows);
    if order != [0, 1, 2] || occluded != [0] {
        return TestResult::Fail("composite order/occlusion");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/gs201_decon",
    smoke_gs201_decon_windows_blending
);

fn smoke_gs201_panel_mode_brightness_seam() -> TestResult {
    // Evidenced mode resolves with unknown refresh.
    match resolve_panel_mode(1080, 2400, None, ModeEvidence::Unknown) {
        Ok(m) if m.refresh_hz.is_none() => {}
        _ => return TestResult::Fail("evidenced mode resolve"),
    }
    // Any refresh claim without evidence fails closed.
    match resolve_panel_mode(1080, 2400, Some(60), ModeEvidence::Unknown) {
        Err(DeconError::UnknownSequence(_)) => {}
        _ => return TestResult::Fail("unevidenced refresh accepted"),
    }
    // Presented evidence resolves exactly what it states.
    if resolve_panel_mode(
        1080,
        2400,
        Some(60),
        ModeEvidence::EvidencedRefreshHz(&[60]),
    )
    .is_err()
        || resolve_panel_mode(
            1080,
            2400,
            Some(90),
            ModeEvidence::EvidencedRefreshHz(&[60]),
        )
        .is_ok()
    {
        return TestResult::Fail("evidenced refresh seam");
    }
    // Brightness curves: linear model labelled, evidenced
    // table monotonic with its own ceiling, bad tables out.
    if BrightnessCurve::LinearModel.percent_to_byte(50) != Ok(127)
        || BrightnessCurve::LinearModel.max_byte() != Ok(255)
    {
        return TestResult::Fail("linear brightness model");
    }
    let mut table = [0u8; 101];
    for (i, v) in table.iter_mut().enumerate() {
        *v = (i * 2).min(200) as u8;
    }
    let curve = BrightnessCurve::EvidencedTable(&table);
    if curve.percent_to_byte(50) != Ok(100) || curve.max_byte() != Ok(200) {
        return TestResult::Fail("evidenced brightness table");
    }
    table[50] = 0; // non-monotonic
    if BrightnessCurve::EvidencedTable(&table)
        .percent_to_byte(50)
        .is_ok()
    {
        return TestResult::Fail("non-monotonic brightness table");
    }
    if BrightnessCurve::EvidencedTable(&[0; 10])
        .percent_to_byte(50)
        .is_ok()
    {
        return TestResult::Fail("short brightness table");
    }
    // Through the panel: curve byte is what DCS receives.
    let (mut kms, _sink) = initialised();
    let mut sink = RecordingSink::default();
    let mut table = [0u8; 101];
    for (i, v) in table.iter_mut().enumerate() {
        *v = (i * 2).min(200) as u8;
    }
    if kms
        .panel_mut()
        .set_brightness_curve(100, BrightnessCurve::EvidencedTable(&table), &mut sink)
        .is_err()
        || sink.sent != [DcsCommand::WriteBrightness(200)]
    {
        return TestResult::Fail("panel brightness curve seam");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/gs201_decon",
    smoke_gs201_panel_mode_brightness_seam
);

fn smoke_gs201_decon_present_lifecycle() -> TestResult {
    let (mut kms, _sink) = initialised();
    let mut sink = RecordingSink::default();
    kms.set_plane(0, Some(primary_window().plane)).unwrap();
    kms.set_dpms(drm::connector_state::Dpms::On, &mut sink)
        .unwrap();
    // Unknown trigger: present refuses, queues nothing.
    match kms.present(TriggerEvidence::Unknown) {
        Err(DeconError::UnknownSequence(_)) => {}
        _ => return TestResult::Fail("present with unknown trigger"),
    }
    if kms.flip_pending() {
        return TestResult::Fail("refused present queued a flip");
    }
    // Community lead presented explicitly: labelled
    // unverified, one flip in flight, second present busy.
    match kms.present(TriggerEvidence::CommunityLeadUnverified) {
        Ok(r)
            if r.trigger
                == Some(MmioWrite {
                    addr: 0x1c24_0030,
                    value: 0x3061,
                    unverified_lead: true,
                }) => {}
        _ => return TestResult::Fail("present with community lead"),
    }
    if kms
        .present(TriggerEvidence::CommunityLeadUnverified)
        .is_ok()
    {
        return TestResult::Fail("second present while flip pending");
    }
    if kms.complete_flip().is_err() || kms.flip_pending() {
        return TestResult::Fail("present completion");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/gs201_decon",
    smoke_gs201_decon_present_lifecycle
);

fn smoke_gs201_decon_trigger_evidence() -> TestResult {
    let kms = probed();
    // Lead bit semantics: ABL masked -> unmasked is exactly
    // clear BIT4 / set BIT0, other bits preserved.
    if classify_trigger(TRIGGER_LEAD_BOOT_MASKED) != TriggerState::Masked
        || classify_trigger(TRIGGER_LEAD_UNMASKED) != TriggerState::Unmasked
        || classify_trigger(0x3071) != TriggerState::Other
        || classify_trigger(0x3060) != TriggerState::Other
    {
        return TestResult::Fail("trigger classification");
    }
    // Without the lead presented every write fails closed.
    for r in [
        kms.trigger_unmask_write(0x3070, TriggerEvidence::Unknown),
        kms.trigger_mask_write(0x3061, TriggerEvidence::Unknown),
        kms.trigger_restore_write(0x3061, 0x3070, TriggerEvidence::Unknown),
    ] {
        if !matches!(r, Err(DeconError::UnknownSequence(_))) {
            return TestResult::Fail("trigger write without lead presented");
        }
    }
    let lead = TriggerEvidence::CommunityLeadUnverified;
    // RMW form: boot value unmasks to the lead value; an
    // unrelated high bit survives (not a blind 0x3061).
    match kms.trigger_unmask_write(0x3070, lead) {
        Ok(w) if w.addr == 0x1c24_0030 && w.value == 0x3061 && w.unverified_lead => {}
        _ => return TestResult::Fail("trigger unmask RMW boot value"),
    }
    match kms.trigger_unmask_write(0x8000_3070, lead) {
        Ok(w) if w.value == 0x8000_3061 => {}
        _ => return TestResult::Fail("trigger unmask preserves other bits"),
    }
    // Mask preserves EN; restore returns boot bits only.
    match kms.trigger_mask_write(0x3061, lead) {
        Ok(w) if w.value == 0x3071 => {}
        _ => return TestResult::Fail("trigger mask RMW"),
    }
    match kms.trigger_restore_write(0x8000_3061, 0x3070, lead) {
        Ok(w) if w.value == 0x8000_3070 => {}
        _ => return TestResult::Fail("trigger restore RMW"),
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/gs201_decon",
    smoke_gs201_decon_trigger_evidence
);

fn smoke_gs201_panel_p10_init_fixtures() -> TestResult {
    // CASET/PASET ends are the panel geometry.
    let caset = P10_INIT_STEPS[2];
    let paset = P10_INIT_STEPS[3];
    match (caset.kind, paset.kind) {
        (
            InitStepKind::Dcs(DcsCommand::Vendor {
                opcode: 0x2A,
                params: &[0, 0, hi, lo],
            }),
            InitStepKind::Dcs(DcsCommand::Vendor {
                opcode: 0x2B,
                params: &[0, 0, phi, plo],
            }),
        ) if u32::from(hi) * 256 + u32::from(lo) + 1 == PANEL_WIDTH
            && u32::from(phi) * 256 + u32::from(plo) + 1 == PANEL_HEIGHT => {}
        _ => return TestResult::Fail("CASET/PASET geometry"),
    }
    if P10_DSC_PPS.len() != 128 || P10_DATA_LANES != 4 {
        return TestResult::Fail("p10 DSC/lane facts");
    }
    // Mode timings: clock = htotal*vtotal*hz/1000 (vendor
    // rounding), 90Hz is 1.5x the 60Hz clock.
    for m in [P10_MODE_60, P10_MODE_90] {
        let expect = m.htotal * m.vtotal * u32::from(m.refresh_hz) / 1000;
        if m.clock_khz.abs_diff(expect) > 1 {
            return TestResult::Fail("p10 mode clock");
        }
    }
    // Revision gating: PreEvt1 drops the EM-off pair, Evt1
    // adds IRC, PostEvt1 keeps EM-off but no IRC.
    let count = |rev| {
        p10_enable_sequence(rev, 60, false, false, false)
            .unwrap()
            .len()
    };
    let (pre, evt1, post) = (
        count(PanelRev::PreEvt1),
        count(PanelRev::Evt1),
        count(PanelRev::PostEvt1),
    );
    if post != pre + 2 || evt1 != post + P10_EVT1_IRC_STEPS.len() {
        return TestResult::Fail("p10 revision gating counts");
    }
    // Unevidenced refresh and WRCTRLD flags in the static
    // sequence refuse rather than emit a guessed byte.
    if p10_enable_sequence(PanelRev::Evt1, 120, false, false, false).is_ok()
        || p10_enable_sequence(PanelRev::Evt1, 60, true, false, false).is_ok()
        || p10_frequency_step(30).is_ok()
    {
        return TestResult::Fail("p10 unevidenced refresh/flags accepted");
    }
    // Full vendor init through the panel: sleep-out first
    // with its 120ms delay, display-on last, DSC packets
    // present, state On. Re-init refuses.
    let mut kms = probed();
    let mut sink = RecordingSink::default();
    if kms
        .panel_mut()
        .init_p10_vendor(PanelRev::PostEvt1, 90, &mut sink)
        .is_err()
        || kms.panel().state() != PanelState::On
        || sink.sent.first()
            != Some(&DcsCommand::Vendor {
                opcode: 0x11,
                params: &[],
            })
        || sink.sent.last()
            != Some(&DcsCommand::Vendor {
                opcode: 0x29,
                params: &[],
            })
        || sink.delays_ms != [120]
        || sink.packets.len() != 2
        || sink.packets[0] != (0x07, alloc::vec![1])
        || sink.packets[1].0 != 0x0A
        || sink.packets[1].1 != P10_DSC_PPS
    {
        return TestResult::Fail("p10 vendor init sequence");
    }
    if kms
        .panel_mut()
        .init_p10_vendor(PanelRev::PostEvt1, 90, &mut sink)
        .is_ok()
    {
        return TestResult::Fail("p10 double init");
    }
    // 90Hz frequency step is in the sent stream; 60Hz differs.
    if !sink.sent.contains(&DcsCommand::Vendor {
        opcode: 0x60,
        params: &[0x08],
    }) {
        return TestResult::Fail("p10 90Hz frequency step");
    }
    // Vendor off: display off + sleep in + 120ms, idempotent.
    sink.sent.clear();
    sink.delays_ms.clear();
    if kms.panel_mut().off_p10_vendor(&mut sink).is_err()
        || sink.sent
            != [
                DcsCommand::Vendor {
                    opcode: 0x28,
                    params: &[],
                },
                DcsCommand::Vendor {
                    opcode: 0x10,
                    params: &[],
                },
            ]
        || sink.delays_ms != [120]
        || kms.panel().state() != PanelState::Off
    {
        return TestResult::Fail("p10 vendor off sequence");
    }
    // WRCTRLD byte composition.
    if p10_wrctrld(false, false, false) != 0x20
        || p10_wrctrld(true, false, true) != 0xE8
        || p10_wrctrld(false, true, false) != 0x30
    {
        return TestResult::Fail("p10 WRCTRLD composition");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/gs201_decon",
    smoke_gs201_panel_p10_init_fixtures
);

fn smoke_gs201_panel_p10_brightness_level() -> TestResult {
    // 11-bit little-endian wire order, range 4..=4095.
    match brightness_level_command(1023) {
        Ok(DcsCommand::WriteBrightnessLevel([0xFF, 0x03])) => {}
        _ => return TestResult::Fail("brightness level encoding"),
    }
    let p = dsi_encode(&brightness_level_command(4095).unwrap());
    if p.data_type != 0x39 || p.payload != [0x51, 0xFF, 0x0F] {
        return TestResult::Fail("brightness level packet");
    }
    for bad in [0, 3, 4096] {
        if brightness_level_command(bad).is_ok() {
            return TestResult::Fail("brightness level out of range");
        }
    }
    // Through the panel: sent while On, recorded-only dark
    // (nothing sent), refused before init.
    let mut kms = probed();
    let mut sink = RecordingSink::default();
    if kms
        .panel_mut()
        .set_brightness_level(1023, &mut sink)
        .is_ok()
    {
        return TestResult::Fail("brightness level before init");
    }
    kms.panel_mut()
        .init_p10_vendor(PanelRev::PreEvt1, 60, &mut sink)
        .unwrap();
    sink.sent.clear();
    if kms
        .panel_mut()
        .set_brightness_level(2047, &mut sink)
        .is_err()
        || sink.sent != [DcsCommand::WriteBrightnessLevel([0xFF, 0x07])]
    {
        return TestResult::Fail("brightness level while On");
    }
    kms.panel_mut().off_p10_vendor(&mut sink).unwrap();
    sink.sent.clear();
    if kms
        .panel_mut()
        .set_brightness_level(512, &mut sink)
        .is_err()
        || !sink.sent.is_empty()
    {
        return TestResult::Fail("brightness level lit a dark panel");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/gs201_decon",
    smoke_gs201_panel_p10_brightness_level
);

fn boot_display() -> BootDisplay {
    BootDisplay {
        fb_base: 0xfac0_0000,
        fb_size: 1080 * 2400 * 4,
        width: 1080,
        height: 2400,
        pitch: 1080 * 4,
        trig_con: Some(TRIGGER_LEAD_BOOT_MASKED),
        simpledrm_published: true,
    }
}

fn smoke_gs201_simpledrm_decon_handoff() -> TestResult {
    let kms = probed();
    let lead = TriggerEvidence::CommunityLeadUnverified;
    // Happy path: check -> unmask (lead write) -> evict ->
    // hold -> register, in that order.
    let mut h = Handoff::new(boot_display());
    if h.run(&kms, lead).is_err() || h.state() != HandoffState::DeconOwns {
        return TestResult::Fail("handoff happy path");
    }
    match h.actions() {
        [HandoffAction::CheckBootState { .. }, HandoffAction::WriteTrigger(w), HandoffAction::EvictSimpledrm { base, size }, HandoffAction::HoldAperture { .. }, HandoffAction::RegisterDeconCard]
            if w.value == 0x3061
                && w.unverified_lead
                && *base == 0xfac0_0000
                && *size == 1080 * 2400 * 4 => {}
        _ => return TestResult::Fail("handoff action order"),
    }
    // No rollback after registration.
    if h.rollback(&kms, lead).is_ok() {
        return TestResult::Fail("handoff rollback after register");
    }
    // Without the lead: stops at unmask, simpledrm not
    // evicted, rollback restores nothing (nothing written).
    let mut h = Handoff::new(boot_display());
    if h.run(&kms, TriggerEvidence::Unknown).is_ok()
        || h.state() != HandoffState::BootStateChecked
        || h.actions().len() != 1
    {
        return TestResult::Fail("handoff without lead evicted simpledrm");
    }
    if h.rollback(&kms, lead).is_err() || h.state() != HandoffState::RolledBack {
        return TestResult::Fail("handoff early rollback");
    }
    // No TRIG_CON read-back: fail closed, no blind write.
    let mut boot = boot_display();
    boot.trig_con = None;
    let mut h = Handoff::new(boot);
    if h.run(&kms, lead).is_ok() || h.actions().len() != 1 {
        return TestResult::Fail("handoff blind trigger write");
    }
    // Already unmasked (init did it): no write emitted.
    let mut boot = boot_display();
    boot.trig_con = Some(TRIGGER_LEAD_UNMASKED);
    let mut h = Handoff::new(boot);
    if h.run(&kms, lead).is_err()
        || h.actions()
            .iter()
            .any(|a| matches!(a, HandoffAction::WriteTrigger(_)))
    {
        return TestResult::Fail("handoff rewrote unmasked trigger");
    }
    // Wrong geometry refuses before any action.
    let mut boot = boot_display();
    boot.width = 1440;
    let mut h = Handoff::new(boot);
    if h.run(&kms, lead).is_ok() || !h.actions().is_empty() {
        return TestResult::Fail("handoff wrong geometry");
    }
    // Rollback after eviction restores boot trigger bits.
    let mut h = Handoff::new(boot_display());
    h.check_boot_state().unwrap();
    h.unmask_trigger(&kms, lead).unwrap();
    h.evict_simpledrm().unwrap();
    if h.rollback(&kms, lead).is_err() || h.state() != HandoffState::RolledBack {
        return TestResult::Fail("handoff rollback state");
    }
    match h.actions().last() {
        Some(HandoffAction::RestoreTrigger(w)) if w.value == TRIGGER_LEAD_BOOT_MASKED => {}
        _ => return TestResult::Fail("handoff rollback restore write"),
    }
    // Out-of-order transitions refuse.
    let mut h = Handoff::new(boot_display());
    if h.evict_simpledrm().is_ok() || h.register_decon().is_ok() {
        return TestResult::Fail("handoff out-of-order transition");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/gs201_decon",
    smoke_gs201_simpledrm_decon_handoff
);

/// Sink that fails on the Nth send (0-based), recording the rest.
#[derive(Debug, Default)]
struct FailSink {
    sent: alloc::vec::Vec<DcsCommand>,
    fail_at: usize,
}

impl DcsSink for FailSink {
    fn send(&mut self, cmd: DcsCommand) -> Result<(), DeconError> {
        if self.sent.len() == self.fail_at {
            return Err(DeconError::UnknownSequence("fixture sink failure"));
        }
        self.sent.push(cmd);
        Ok(())
    }
}

/// Round 5 exactness (#5684): probe refuses duplicate /
/// overlapping / wrapping windows, duplicate supplies and an
/// empty clock binding; DRM objects carry stable non-zero ids
/// and the presented refresh; a sink failure mid-DPMS/init
/// marks the panel unknown instead of claiming a state the
/// sent commands may have moved past, and a failed brightness
/// write keeps the recorded value.
fn smoke_gs201_decon_probe_abi_sink_exactness() -> TestResult {
    let mut p = Probe::panther_fixture();
    let dup = p.decon_windows[0];
    p.decon_windows.push(dup);
    if DeconKms::probe(p).is_ok() {
        return TestResult::Fail("duplicate decon window probes");
    }
    let mut p = Probe::panther_fixture();
    p.dsim_windows[0].base = p.decon_windows[0].base;
    if DeconKms::probe(p).is_ok() {
        return TestResult::Fail("overlapping decon/dsim windows probe");
    }
    let mut p = Probe::panther_fixture();
    p.decon_windows[0].base = u64::MAX - 0xfff;
    if DeconKms::probe(p).is_ok() {
        return TestResult::Fail("wrapping window probes");
    }
    let mut p = Probe::panther_fixture();
    let supply = p.supplies[0];
    p.supplies.push(supply);
    if DeconKms::probe(p).is_ok() {
        return TestResult::Fail("duplicate supply probes");
    }
    let mut p = Probe::panther_fixture();
    p.clocks = ClockBinding::DtGeneric { count: 0 };
    if DeconKms::probe(p).is_ok() {
        return TestResult::Fail("empty clock binding probes");
    }
    // Adjacent windows do not overlap; empty overlaps nothing.
    let a = DtWindow {
        name: "a",
        base: 0x1000,
        size: 0x1000,
    };
    let b = DtWindow {
        name: "b",
        base: 0x2000,
        size: 0x1000,
    };
    if a.overlaps(&b)
        || a.overlaps(&DtWindow { size: 0, ..b })
        || !a.contains(0x1fff)
        || a.contains(0x2000)
    {
        return TestResult::Fail("window overlap arithmetic");
    }
    // Stable ids + presented refresh in the connector mode.
    let (mut kms, _sink) = initialised();
    let (conn, enc, crtc) = kms.kms_objects();
    if (crtc.id, enc.id, conn.id) != (1, 2, 3)
        || conn.connector_type_id != 1
        || conn.encoder_id != Some(2)
        || enc.crtc_id != Some(1)
    {
        return TestResult::Fail("kms object ids not stable non-zero");
    }
    if kms
        .set_mode(PanelMode {
            width: 1080,
            height: 2400,
            refresh_hz: Some(90),
        })
        .is_err()
        || kms.kms_objects().0.modes[0].refresh_hz != 90
    {
        return TestResult::Fail("connector mode hides presented refresh");
    }
    // Failed brightness write keeps the recorded value.
    let mut sink = RecordingSink::default();
    if kms.panel_mut().set_brightness(80, &mut sink).is_err() {
        return TestResult::Fail("brightness write");
    }
    let mut failing = FailSink {
        sent: alloc::vec::Vec::new(),
        fail_at: 0,
    };
    if kms.panel_mut().set_brightness(200, &mut failing).is_ok()
        || kms.panel().brightness() != 80
        || kms.panel().state() != PanelState::On
    {
        return TestResult::Fail("failed brightness replaced recorded value");
    }
    // Partial DPMS edge: DisplayOff sent, SleepIn fails.
    let mut failing = FailSink {
        sent: alloc::vec::Vec::new(),
        fail_at: 1,
    };
    if kms
        .panel_mut()
        .set_dpms(drm::connector_state::Dpms::Off, &mut failing)
        .is_ok()
        || failing.sent != [DcsCommand::DisplayOff]
        || kms.panel().state() != PanelState::Uninitialised
    {
        return TestResult::Fail("partial DPMS edge did not mark panel unknown");
    }
    // DPMS/brightness now refuse until re-init.
    let mut sink = RecordingSink::default();
    if kms
        .panel_mut()
        .set_dpms(drm::connector_state::Dpms::On, &mut sink)
        .is_ok()
    {
        return TestResult::Fail("DPMS after sink failure without re-init");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/gs201_decon",
    smoke_gs201_decon_probe_abi_sink_exactness
);
