// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

use super::*;
use crate::amdgpu_dcn_inventory::{Connector as Kind, Path};
use crate::amdgpu_navi22_display::Sink;
use alloc::vec;
use narf_kernel_test::{kernel_test_in, TestResult};

fn hd() -> Timing {
    Timing {
        pixel_clock_khz: 148_500,
        h_active: 1920,
        h_total: 2200,
        h_front_porch: 88,
        h_sync_width: 44,
        v_active: 1080,
        v_total: 1125,
        v_front_porch: 4,
        v_sync_width: 5,
        h_sync_positive: true,
        v_sync_positive: true,
    }
}
fn xga() -> Timing {
    Timing {
        pixel_clock_khz: 65_000,
        h_active: 1024,
        h_total: 1344,
        h_front_porch: 24,
        h_sync_width: 136,
        v_active: 768,
        v_total: 806,
        v_front_porch: 3,
        v_sync_width: 6,
        h_sync_positive: false,
        v_sync_positive: false,
    }
}
fn port(kind: Kind, signal: Signal, line: u8) -> Port {
    Port {
        path: Path {
            connector: kind,
            connector_instance: line + 1,
            transmitter: line,
            aux: Some(line),
            hpd: line + 1,
            device_tag: 0,
            max_speed_mhz: 0,
        },
        signal,
        line,
        hpd: Some(line),
    }
}
/// The RX 6750 XT's board: DP-1..3 then HDMI-A-1.
fn reports(hdmi: bool, edid: u8) -> Vec<Report> {
    let mut out: Vec<Report> = (0..3)
        .map(|n| Report {
            connector: port(Kind::DisplayPort, Signal::DisplayPort, n),
            detection: Detection::Disconnected,
        })
        .collect();
    out.push(Report {
        connector: port(Kind::HdmiTypeA, Signal::Hdmi, 3),
        detection: if hdmi {
            Detection::Connected(Sink {
                edid: vec![edid; 128],
                preferred: None,
                hdmi: true,
                dpcd: None,
            })
        } else {
            Detection::Disconnected
        },
    });
    out
}
fn admitted(_: &Port, _: &[u8]) -> Option<Vec<Timing>> {
    Some(vec![hd(), xga()])
}

/// Distinct DCN30 timings can round to the same Mode (size and integer Hz).
/// GETCONNECTOR must still offer the exact timings accepted by SETCRTC,
/// rather than replacing the whole list with synthesized timings.
fn navi22_kms_duplicate_geometry_keeps_exact_connector_timings() -> TestResult {
    use crate::drm::ioctl::{dispatch, DrmIoctlResult};
    use crate::drm::render_node::DrmFileCtx;
    let mut card = Card::new("amdgpu", "DCN30 timing fixture", (3, 60, 0));
    let preferred = Timing {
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
        v_sync_positive: false,
    };
    let alternate = Timing {
        pixel_clock_khz: 594_000,
        h_total: 4400,
        h_front_porch: 176,
        h_sync_width: 88,
        v_total: 2250,
        v_front_porch: 8,
        v_sync_width: 10,
        ..preferred
    };
    let offered = [preferred, alternate];
    let edid = [1; 128];
    let crtcs = [Some(crate::amdgpu_navi48_kms::Sink {
        edid: &edid,
        timing: &preferred,
        offered: &offered,
    })];
    let connectors = [crate::amdgpu_navi48_kms::RoutedConnector {
        index: 3,
        kind: ConnectorType::HdmiA,
        edid: Some(&edid),
        offered: &offered,
        crtc: Some(0),
        possible_crtcs: 1,
    }];
    apply_card(&mut card, &crtcs, &connectors);
    if card.connectors[0].modes.len() != 1 || card.native[0].timings.len() != 2 {
        return TestResult::Fail("fixture does not reproduce rounded-mode deduplication");
    }
    let id = card.connectors[0].id;
    let mut request = [0u8; 80];
    request[48..52].copy_from_slice(&id.to_le_bytes());
    let Ok(DrmIoctlResult::GetConnector(info, modes)) = dispatch(
        &mut card,
        0xc050_64a7,
        &request,
        &DrmFileCtx::primary_master(),
    ) else {
        return TestResult::Fail("GETCONNECTOR of the DCN30 fixture failed");
    };
    if info.count_modes != 2 || modes.len() != 2 {
        return TestResult::Fail("GETCONNECTOR lost exact timings sharing rounded geometry");
    }
    for (wire, timing) in modes.iter().zip(offered) {
        let expected = crate::amdgpu_navi48_kms::timing_wire(&timing);
        if wire.clock != expected.clock
            || wire.hdisplay != expected.hdisplay
            || wire.hsync_start != expected.hsync_start
            || wire.hsync_end != expected.hsync_end
            || wire.htotal != expected.htotal
            || wire.vdisplay != expected.vdisplay
            || wire.vsync_start != expected.vsync_start
            || wire.vsync_end != expected.vsync_end
            || wire.vtotal != expected.vtotal
            || wire.flags != expected.flags
            || !card.accepts_mode(wire)
        {
            return TestResult::Fail("GETCONNECTOR offered a synthesized or rejected timing");
        }
    }
    let synthesized = crate::drm::ioctl::mode_to_wire(&card.connectors[0].modes[0]);
    if card.accepts_mode(&synthesized) {
        return TestResult::Fail("fixture unexpectedly accepts the old synthesized timing");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/drm/native_modes",
    navi22_kms_duplicate_geometry_keeps_exact_connector_timings
);

fn navi22_kms_publishes_dcn30_overlays_not_rdna4_planes() -> TestResult {
    let mut card = Card::new("amdgpu", "DCN30 publication fixture", (3, 60, 0));
    let edid = [1; 128];
    let timing = hd();
    let offered = [timing];
    let crtcs = [Some(crate::amdgpu_navi48_kms::Sink {
        edid: &edid,
        timing: &timing,
        offered: &offered,
    })];
    let connectors = [crate::amdgpu_navi48_kms::RoutedConnector {
        index: 3,
        kind: ConnectorType::HdmiA,
        edid: Some(&edid),
        offered: &offered,
        crtc: Some(0),
        possible_crtcs: 1,
    }];
    apply_card(&mut card, &crtcs, &connectors);
    // DCN 3.0 publishes a native primary per CRTC (immutable zpos 2 =
    // dc caps' max_slave_planes), two shared overlays with the 19-format
    // list, and one cursor plane per CRTC after them. GFX12 tiling stays
    // out.
    let overlays = crate::drm_native_planes::overlay_ids(&card);
    let primaries: alloc::vec::Vec<_> = card
        .native_planes
        .iter()
        .filter(|p| p.primary_of.is_some())
        .collect();
    if card.gfx12_modifiers
        || card.overlay_formats != Some(&crate::amdgpu_navi48_kms::PLANE_FORMATS[..])
        || overlays != [0x44, 0x45]
        || primaries.len() != card.crtcs.len()
        || primaries.iter().enumerate().any(|(k, p)| {
            p.id != 0x40 + k as u32
                || p.primary_of != Some(card.crtcs[k].id)
                || p.props.zpos != crate::drm_native_planes::DCN30_PRIMARY_ZPOS
        })
        || !crate::drm_native_planes::is_dcn30(&card)
        || card.native_planes.len() != overlays.len() + 2 * card.crtcs.len()
    {
        return TestResult::Fail("DCN30 plane publication missing or wrong");
    }
    for (k, &id) in overlays.iter().enumerate() {
        let Some(p) = card.native_plane(id) else {
            return TestResult::Fail("DCN30 overlay plane missing");
        };
        if p.props.zpos != crate::drm_native_planes::dcn30_overlay_zpos(k) {
            return TestResult::Fail("DCN30 overlay zpos is not 7 + k");
        }
    }
    // amdgpu_dm_crtc_init: a DRM_PLANE_TYPE_CURSOR plane per CRTC, possible
    // on its own CRTC, ARGB8888 with LINEAR only.
    let cursors = crate::drm_native_planes::cursor_ids(&card);
    if cursors.len() != card.crtcs.len()
        || cursors.iter().enumerate().any(|(k, &id)| {
            id != crate::drm_native_planes::DCN30_CURSOR_PLANE_ID_BASE + k as u32
                || card.native_plane(id).and_then(|p| p.cursor_of) != Some(card.crtcs[k].id)
        })
    {
        return TestResult::Fail("DCN30 cursor planes not one per CRTC");
    }
    let Some(blob) = crate::drm_native_planes::in_formats_blob(
        &card,
        crate::drm_native_planes::in_formats_blob_id(cursors[0]),
    ) else {
        return TestResult::Fail("cursor plane has no IN_FORMATS");
    };
    let word = |i: usize| u32::from_le_bytes(blob[i..i + 4].try_into().unwrap());
    if word(8) != 1 || word(16) != 1 || word(24) != 0x3432_5241 {
        return TestResult::Fail("cursor plane formats are not ARGB8888 alone");
    }
    if !card.native_atomic
        || card.plane_formats != Some(&PLANE_FORMATS[..])
        || !crate::amdgpu_native_kms::linear_gem_card(&card)
    {
        return TestResult::Fail("DCN30 linear primary/atomic capability missing");
    }
    let Some(blob) = crate::drm_native_planes::in_formats_blob(
        &card,
        crate::drm_native_planes::in_formats_blob_id(0x40),
    ) else {
        return TestResult::Fail("DCN30 primary has no explicit LINEAR format blob");
    };
    let word = |i| u32::from_le_bytes(blob[i..i + 4].try_into().unwrap());
    let modifiers = word(20) as usize;
    if word(8) != 2 || word(16) != 1 || blob[modifiers + 16..modifiers + 24] != [0u8; 8] {
        return TestResult::Fail("DCN30 format blob advertises a tiled layout");
    }
    let native = card
        .native
        .iter_mut()
        .find(|n| n.connector == crate::amdgpu_navi48_kms::connector_id(3))
        .unwrap();
    if native.colorspace != Some(0)
        || native.hdr_output_metadata != Some(0)
        || native.max_bpc.is_none()
        || native.color_format != Some(crate::amdgpu_hdr::ColorFormat::Auto)
    {
        return TestResult::Fail("HDMI output controls absent");
    }
    native.max_bpc = Some(10);
    native.colorspace = Some(crate::amdgpu_hdr::DRM_MODE_COLORIMETRY_BT2020_RGB);
    native.color_format = Some(crate::amdgpu_hdr::ColorFormat::Ycbcr422);
    // An overlay committed to the CRTC keeps its state across
    // re-publication, as the cursor planes' state does.
    let crtc_id = card.crtcs[0].id;
    card.native_planes
        .iter_mut()
        .find(|p| p.id == 0x44)
        .unwrap()
        .crtc_id = Some(crtc_id);
    // Re-publishing keeps committed controls and the DCN30 planes.
    apply_card(&mut card, &crtcs, &connectors);
    if card.gfx12_modifiers
        || crate::drm_native_planes::overlay_ids(&card) != [0x44, 0x45]
        || card.native_plane(0x44).and_then(|p| p.crtc_id) != Some(crtc_id)
        || card.native[0].max_bpc != Some(10)
        || card.native[0].colorspace != Some(crate::amdgpu_hdr::DRM_MODE_COLORIMETRY_BT2020_RGB)
        || card.native[0].color_format != Some(crate::amdgpu_hdr::ColorFormat::Ycbcr422)
    {
        return TestResult::Fail(
            "republication changed the DCN30 plane ABI or committed output state",
        );
    }
    apply_card_vrr(&mut card, &crtcs, &connectors, Some(&[true]));
    if card.native[0].vrr_capable != Some(true) || card.vrr_enabled != [(1, false)] {
        return TestResult::Fail("VRR properties absent");
    }
    card.vrr_enabled[0].1 = true;
    apply_card_vrr(&mut card, &crtcs, &connectors, Some(&[false]));
    if card.native[0].vrr_capable != Some(false) || card.vrr_enabled != [(1, true)] {
        return TestResult::Fail("VRR republication lost committed CRTC request");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/amdgpu/navi22",
    navi22_kms_publishes_dcn30_overlays_not_rdna4_planes
);

fn navi22_kms_routes_the_hdmi_sink_and_offers_admitted_modes() -> TestResult {
    let mut k = Kms::new();
    k.reconcile(&reports(true, 1), admitted);
    k.assign_route();
    if k.connectors.len() != 4
        || k.connectors[..3]
            .iter()
            .any(|c| c.kind != ConnectorType::DisplayPort || c.lightable())
        || k.connectors[3].kind != ConnectorType::HdmiA
        || k.crtc.route != Some(3)
    {
        return TestResult::Fail("board connectors / automatic route");
    }
    if k.next(None)
        != (Action::Light {
            route: 3,
            want: None,
        })
    {
        return TestResult::Fail("dark CRTC with a sink not lit");
    }
    let wire = crate::amdgpu_navi48_kms::timing_wire(&xga());
    if k.find_mode(None, &wire) != Some(xga()) {
        return TestResult::Fail("admitted mode refused");
    }
    let mut odd = wire;
    odd.htotal += 1;
    if k.find_mode(None, &odd).is_some() || k.find_mode(Some(0), &wire).is_some() {
        return TestResult::Fail("unadmitted mode or undrivable connector accepted");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/amdgpu/navi22",
    navi22_kms_routes_the_hdmi_sink_and_offers_admitted_modes
);

/// A DP sink's `dp_sst_caps` range publishes VRR-capable for an offered
/// mode in range, and nothing when the DPCD MSA-ignore bit is clear, the
/// range is too narrow for DRR, or the sink is absent. The HDMI VSDB
/// state stays untouched by the DP range.
fn navi22_kms_dp_freesync_range_publishes_vrr_capable() -> TestResult {
    use crate::amdgpu_freesync::{dp_sst_caps, VrrRange};
    // An EDID with a 48-144 Hz range-limits-only descriptor.
    let mut edid = vec![0u8; 128];
    edid[0x13] = 4;
    edid[0x18] = 1;
    edid[54..72].copy_from_slice(&[0, 0, 0, 0xfd, 0, 48, 144, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0]);
    let mut dpcd = [0u8; 16];
    dpcd[7] = 0x41;
    let range = dp_sst_caps(&edid, &dpcd);
    if range
        != Some(VrrRange {
            min_hz: 48,
            max_hz: 144,
        })
    {
        return TestResult::Fail("DP SST caps");
    }
    let mut k = Kms::new();
    let report = Report {
        connector: port(Kind::DisplayPort, Signal::DisplayPort, 0),
        detection: Detection::Connected(Sink {
            edid: edid.clone(),
            preferred: None,
            hdmi: false,
            dpcd: Some(dpcd),
        }),
    };
    k.reconcile_sinks(core::slice::from_ref(&report), |_, _| Some(vec![hd()]));
    if k.connectors.len() != 1 {
        return TestResult::Fail("connector count");
    }
    // Reconciliation carries no DP range of its own (the platform fills
    // it from the detection's DPCD); the HDMI VSDB stays empty.
    if k.connectors[0].dp_vrr.is_some() || k.connectors[0].vrr.is_some() {
        return TestResult::Fail("reconcile invented a VRR range");
    }
    k.connectors[0].dp_vrr = range;
    if !vrr_capable(&k.connectors[0]) {
        return TestResult::Fail("DP sink not VRR-capable");
    }
    // No MSA-ignore bit: no DP range, fixed refresh.
    let mut dpcd_off = [0u8; 16];
    dpcd_off[7] = 0x01;
    k.connectors[0].dp_vrr = dp_sst_caps(&edid, &dpcd_off);
    if vrr_capable(&k.connectors[0]) {
        return TestResult::Fail("DP sink without MSA ignore advertised VRR");
    }
    // A range too narrow for DRR admits nothing.
    k.connectors[0].dp_vrr = Some(VrrRange {
        min_hz: 58,
        max_hz: 60,
    });
    if vrr_capable(&k.connectors[0]) {
        return TestResult::Fail("narrow DP range advertised VRR");
    }
    // An absent sink never advertises VRR.
    k.connectors[0].present = false;
    k.connectors[0].dp_vrr = range;
    if vrr_capable(&k.connectors[0]) {
        return TestResult::Fail("absent DP sink advertised VRR");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/amdgpu/navi22",
    navi22_kms_dp_freesync_range_publishes_vrr_capable
);

fn navi22_kms_converges_requests() -> TestResult {
    let mut k = Kms::new();
    k.reconcile(&reports(true, 1), admitted);
    k.assign_route();
    // Running the preferred mode: nothing to do.
    if k.next(Some((3, hd()))) != Action::Nothing {
        return TestResult::Fail("steady state");
    }
    // Another mode: tear down, then light at it.
    k.crtc.requested = Some(xga());
    if k.next(Some((3, hd()))) != Action::Unlight
        || k.next(None)
            != (Action::Light {
                route: 3,
                want: Some(xga()),
            })
    {
        return TestResult::Fail("mode switch");
    }
    // A failed attempt is not repeated until something changes.
    k.attempted = Some((3, Some(xga())));
    if k.next(None) != Action::Nothing {
        return TestResult::Fail("failed light retried");
    }
    // CRTC off: unlight, and stay dark.
    k.crtc.active = false;
    k.attempted = None;
    if k.next(Some((3, xga()))) != Action::Unlight || k.next(None) != Action::Nothing {
        return TestResult::Fail("CRTC off");
    }
    // Unplug: the route drops and nothing lights.
    k.crtc.active = true;
    k.reconcile(&reports(false, 1), admitted);
    k.assign_route();
    if k.crtc.route.is_some() || k.next(Some((3, hd()))) != Action::Unlight {
        return TestResult::Fail("unplug");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/gpu/amdgpu/navi22", navi22_kms_converges_requests);

fn navi22_kms_new_monitor_voids_requested_mode() -> TestResult {
    let mut k = Kms::new();
    k.reconcile(&reports(true, 1), admitted);
    k.assign_route();
    k.crtc.requested = Some(xga());
    k.reconcile(&reports(true, 1), admitted);
    if k.crtc.requested != Some(xga()) {
        return TestResult::Fail("same monitor lost its mode");
    }
    k.reconcile(&reports(true, 2), admitted);
    if k.crtc.requested.is_some() {
        return TestResult::Fail("new monitor inherited the old mode");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/amdgpu/navi22",
    navi22_kms_new_monitor_voids_requested_mode
);

fn navi22_kms_first_light_needs_no_prior_admission() -> TestResult {
    let mut k = Kms::new();
    k.reconcile(&reports(true, 1), |_, _| None);
    k.assign_route();
    if k.crtc.route != Some(3)
        || k.next(None)
            != (Action::Light {
                route: 3,
                want: None,
            })
    {
        return TestResult::Fail("unadmitted HDMI sink not lit at its preferred mode");
    }
    // Nothing is offered to DRM before an admission exists.
    let wire = crate::amdgpu_navi48_kms::timing_wire(&hd());
    if k.find_mode(None, &wire).is_some() {
        return TestResult::Fail("mode offered without admission");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/amdgpu/navi22",
    navi22_kms_first_light_needs_no_prior_admission
);

fn navi22_display_admission_reports_only_what_dml30_proved() -> TestResult {
    use crate::amdgpu_dml30 as dml30;
    let soc = dml30::Soc {
        dcn_revision: 0,
        dcfclk_khz: 1_200_000,
        fabric_khz: 1_200_000,
        socclk_khz: 1_000_000,
        dram_speed_mts: 16_000,
        channels: 12,
        channel_width_bytes: 2,
        max_dispclk_khz: 1_330_000,
        max_dppclk_khz: 1_330_000,
        max_phyclk_khz: 810_000,
        dentist_vco_khz: 3_650_000,
        dchub_refclk_khz: 50_000,
    };
    let config = crate::amdgpu_dml::Config {
        dcn: crate::amdgpu_dml::Dcn::Dcn314,
        timing: hd(),
        plane: crate::amdgpu_dml::Plane {
            format: crate::amdgpu_dml::Format::Rgb32,
            surface_width: 1920,
            surface_height: 1080,
            viewport_width: 1920,
            viewport_height: 1080,
            pitch: 1920,
            h_taps: 1,
            v_taps: 1,
        },
        dentist_vco_khz: 3_650_000,
        cursors: 0,
    };
    let Ok(plan) = dml30::plan(&config, &soc) else {
        return TestResult::Fail("1080p not admitted");
    };
    let a = crate::amdgpu_navi22_modeset::Admitted {
        soc,
        refclk_khz: 50_000,
        vco_khz: 3_650_000,
        plan,
        offered: vec![hd()],
    };
    let d = display_admission(&a, 1);
    if d.active_streams != 1
        || d.dram_clock_change != (plan.dram_clock_change != dml30::DramClockChange::Unsupported)
        || d.fclk_change
        || d.stutter
        || !d.watermarks
        || d.deep_sleep_dcefclk
        || d.min_uclk_mhz != 1000
        || d.min_fclk_mhz != 1200
        || u32::from(d.min_dcefclk_mhz) != plan.clocks.dcfclk_khz / 1000
    {
        return TestResult::Fail("admission fields");
    }
    if display_admission(&a, 0).dram_clock_change || display_admission(&a, 0).watermarks {
        return TestResult::Fail("retired pipes claim a p-state guarantee");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/amdgpu/navi22",
    navi22_display_admission_reports_only_what_dml30_proved
);

/// DP sinks are lightable with the offers their link admits (the whole
/// sink, DPCD included, reaches the offer function); HDMI routes first,
/// then the first DP sink; DRM may route any board port.
fn navi22_kms_dp_sinks_offer_their_link_modes() -> TestResult {
    let mut r = reports(false, 1);
    let dp = |edid| {
        Detection::Connected(Sink {
            edid: vec![edid; 128],
            preferred: None,
            hdmi: false,
            dpcd: Some([0x12, 0x14, 0x84, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]),
        })
    };
    r[1].detection = dp(5);
    r[2].detection = dp(6);
    let mut k = Kms::new();
    // Only a DP sink with receiver caps gets modes; the link bounds them.
    k.reconcile_sinks(&r, |_, sink| {
        Some(if sink.dpcd.is_some() {
            vec![xga()]
        } else {
            vec![]
        })
    });
    k.assign_route();
    if !k.connectors[1].lightable() || k.connectors[1].modes != [xga()] || k.crtc.route != Some(1) {
        return TestResult::Fail("DP sink not routed with its link modes");
    }
    let wire = crate::amdgpu_navi48_kms::timing_wire(&xga());
    if k.find_mode(None, &wire) != Some(xga())
        || k.find_mode(None, &crate::amdgpu_navi48_kms::timing_wire(&hd()))
            .is_some()
    {
        return TestResult::Fail("DP offers");
    }
    // An HDMI sink is preferred when both are connected.
    let mut both = r.clone();
    both[3] = reports(true, 1).pop().unwrap();
    let mut k = Kms::new();
    k.reconcile_sinks(&both, |_, _| Some(vec![hd(), xga()]));
    k.assign_route();
    if k.crtc.route != Some(3) {
        return TestResult::Fail("HDMI not preferred");
    }
    // A sink without admitted modes on its link is not lightable.
    let mut k = Kms::new();
    k.reconcile_sinks(&r, |_, _| Some(vec![]));
    k.assign_route();
    if k.connectors[1].lightable() || k.crtc.route.is_some() {
        return TestResult::Fail("DP sink lit without modes");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/amdgpu/navi22",
    navi22_kms_dp_sinks_offer_their_link_modes
);

fn navi22_kms_secondary_crtcs_light_as_one_context() -> TestResult {
    let mut r = reports(true, 1);
    r[0].detection = Detection::Connected(Sink {
        edid: vec![2; 128],
        preferred: None,
        hdmi: false,
        dpcd: None,
    });
    let mut k = Kms::new();
    k.reconcile(&r, admitted);
    // Without the opt-in only CRTC 0 routes itself: no context.
    k.assign_route();
    if k.crtc.route != Some(3)
        || k.secondary.iter().any(|c| c.route.is_some())
        || k.next_group(None) != GroupAction::Nothing
    {
        return TestResult::Fail("automatic secondary routing without the opt-in");
    }
    // With it, the next free CRTC takes DP-1; CRTC 0 keeps HDMI.
    set_auto_multi(true);
    k.assign_route();
    set_auto_multi(false);
    if k.secondary[0].route != Some(0) || k.crtc_of(0) != Some(1) || k.crtc_of(3) != Some(0) {
        return TestResult::Fail("automatic secondary route");
    }
    let both = vec![(0, 3, None), (1, 0, None)];
    if k.next_group(None) != GroupAction::Light(both.clone()) {
        return TestResult::Fail("two wanted CRTCs not lit together");
    }
    // A failed attempt is not retried until something changes.
    k.attempted_group = Some(both.iter().map(|t| (t.1, t.2)).collect());
    if k.next_group(None) != GroupAction::Nothing {
        return TestResult::Fail("failed context retried");
    }
    let lit = [(0, 3, hd()), (1, 0, hd())];
    if k.next_group(Some(&lit)) != GroupAction::Nothing {
        return TestResult::Fail("running context relit");
    }
    // A new mode on one CRTC relights the whole context; CRTC 1 off leaves
    // CRTC 0 to the single-pipe owner.
    k.secondary[0].requested = Some(xga());
    if k.next_group(Some(&lit)) != GroupAction::Unlight {
        return TestResult::Fail("mode change kept the context");
    }
    k.secondary[0].requested = None;
    k.secondary[0].active = false;
    if k.next_group(Some(&lit)) != GroupAction::Unlight
        || k.next_group(None) != GroupAction::Nothing
    {
        return TestResult::Fail("context kept without a secondary");
    }
    // Each CRTC publishes only its own shown sink.
    k.secondary[0].active = true;
    k.secondary[0].shown = Some(([2; 128], hd(), vec![hd()]));
    if k.published_at(1).map(|s| s.1) != Some(hd()) || k.published_at(2).is_some() {
        return TestResult::Fail("per-CRTC publication");
    }
    // An unplugged secondary sink drops its automatic route.
    k.reconcile(&reports(true, 1), admitted);
    k.assign_route();
    if k.secondary[0].route.is_some() {
        return TestResult::Fail("route kept to an unplugged sink");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/amdgpu/navi22",
    navi22_kms_secondary_crtcs_light_as_one_context
);

fn navi22_kms_connector_color_requests_converge_and_survive_reprobe() -> TestResult {
    use crate::amdgpu_hdr::{ColorFormat, DRM_MODE_COLORIMETRY_BT2020_RGB};
    use crate::amdgpu_native_kms::ConnectorColorRequest;
    let mut k = Kms::new();
    let r = reports(true, 1);
    k.reconcile(&r, admitted);
    k.assign_route();
    let connector = crate::amdgpu_navi48_kms::connector_id(3);
    let mut color = ConnectorColorRequest {
        connector,
        color_format: ColorFormat::Rgb,
        colorspace: DRM_MODE_COLORIMETRY_BT2020_RGB,
        hdr_output_metadata: Some(vec![0; 32]),
    };
    if !k.set_max_bpc(connector, 10)
        || !k.set_color(&color)
        || k.next(Some((3, hd()))) != Action::Unlight
    {
        return TestResult::Fail("color request never reached convergence");
    }
    k.connectors[3].shown_output = k.connectors[3].output;
    if k.next(Some((3, hd()))) != Action::Nothing {
        return TestResult::Fail("applied state keeps relighting");
    }
    color.hdr_output_metadata.as_mut().unwrap()[26] = 1;
    if !k.set_color(&color)
        || k.next(Some((3, hd()))) != Action::Nothing
        || k.connectors[3].shown_output == k.connectors[3].output
    {
        return TestResult::Fail("metadata-only update causes a modeset or loses pending state");
    }
    let old = k.connectors[3].output;
    k.reconcile(&r, admitted);
    if k.connectors[3].output != old || k.connectors[3].shown_output == old {
        return TestResult::Fail("reprobe erased requested or applied state");
    }
    color.hdr_output_metadata = None;
    if !k.set_color(&color) || k.next(Some((3, hd()))) != Action::Unlight {
        return TestResult::Fail("HDR exit did not relight");
    }
    let before = k.connectors[3].output;
    color.hdr_output_metadata = Some(vec![0; 31]);
    if k.set_color(&color) || k.set_max_bpc(connector, 7) || k.connectors[3].output != before {
        return TestResult::Fail("invalid state mutated connector");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/amdgpu/navi22",
    navi22_kms_connector_color_requests_converge_and_survive_reprobe
);

fn navi22_kms_hdmi_format_check_is_exact_and_side_effect_free() -> TestResult {
    use crate::amdgpu_dcn30_hdmi::tests::{edid, vsdb, DTD_1080P};
    use crate::amdgpu_hdr::ColorFormat;
    use crate::amdgpu_native_kms::{OutputFormatRequest, OutputRoute};
    let mut r = reports(true, 1);
    let Detection::Connected(sink) = &mut r[3].detection else {
        return TestResult::Fail("fixture");
    };
    sink.edid = edid(DTD_1080P, &[vsdb(0, 68)]);
    crate::amdgpu_dcn30_hdmi::tests::cta_byte(&mut sink.edid, 131, 0x10);
    let mut k = Kms::new();
    k.reconcile(&r, admitted);
    k.assign_route();
    let connector = crate::amdgpu_navi48_kms::connector_id(3);
    let request = OutputFormatRequest {
        display: 0,
        connector,
        color_format: ColorFormat::Ycbcr422,
        mode: Some(crate::amdgpu_navi48_kms::timing_wire(&hd())),
        max_bpc: Some(12),
        planes: None,
    };
    let route = OutputRoute {
        display: 0,
        connector,
        mode: request.mode,
        planes: None,
    };
    let before = k.connectors[3].clone();
    if !k.formats_supported(&[request], &[route]) || k.connectors[3] != before {
        return TestResult::Fail("valid TEST_ONLY changed state or failed");
    }
    if k.formats_supported(
        &[OutputFormatRequest {
            color_format: ColorFormat::Ycbcr444,
            ..request
        }],
        &[route],
    ) || k.formats_supported(&[request], &[route, route])
        || k.formats_supported(
            &[OutputFormatRequest {
                max_bpc: Some(7),
                ..request
            }],
            &[route],
        )
    {
        return TestResult::Fail("invalid explicit format/routing/depth admitted");
    }
    k.connectors[3].hdmi_limits.max_phy_khz = 100_000;
    if k.formats_supported(&[request], &[route]) {
        return TestResult::Fail("immutable board PHY bound ignored");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/amdgpu/navi22",
    navi22_kms_hdmi_format_check_is_exact_and_side_effect_free
);

/// The RX 6750 XT desktop sink (LEN T27p-10).
fn t27p10_edid() -> Vec<u8> {
    vec![
        0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x00, 0x30, 0xae, 0xda, 0x61, 0x01, 0x01, 0x01,
        0x01, 0x1f, 0x1d, 0x01, 0x03, 0x80, 0x3c, 0x22, 0x78, 0x3e, 0x1c, 0x95, 0xa7, 0x55, 0x49,
        0xa2, 0x26, 0x0f, 0x50, 0x54, 0xa1, 0x08, 0x00, 0xd1, 0xc0, 0x81, 0xc0, 0x81, 0x00, 0x81,
        0x80, 0x95, 0x00, 0xa9, 0xc0, 0xb3, 0x00, 0xd1, 0x00, 0x4d, 0xd0, 0x00, 0xa0, 0xf0, 0x70,
        0x3e, 0x80, 0x30, 0x20, 0x35, 0x00, 0x55, 0x50, 0x21, 0x00, 0x00, 0x1a, 0xa3, 0x66, 0x00,
        0xa0, 0xf0, 0x70, 0x1f, 0x80, 0x30, 0x20, 0x35, 0x00, 0x55, 0x50, 0x21, 0x00, 0x00, 0x1a,
        0x00, 0x00, 0x00, 0xfd, 0x00, 0x17, 0x50, 0x1e, 0xa0, 0x3c, 0x00, 0x0a, 0x20, 0x20, 0x20,
        0x20, 0x20, 0x20, 0x00, 0x00, 0x00, 0xfc, 0x00, 0x4c, 0x45, 0x4e, 0x20, 0x54, 0x32, 0x37,
        0x70, 0x2d, 0x31, 0x30, 0x0a, 0x20, 0x01, 0xcf, 0x02, 0x03, 0x33, 0xf1, 0x4e, 0x01, 0x02,
        0x03, 0x12, 0x11, 0x13, 0x04, 0x14, 0x90, 0x61, 0x5f, 0x05, 0x1f, 0x5d, 0x23, 0x09, 0x07,
        0x07, 0x83, 0x01, 0x00, 0x00, 0x6b, 0x03, 0x0c, 0x00, 0x10, 0x00, 0x39, 0x44, 0x20, 0x00,
        0x20, 0x01, 0x67, 0xd8, 0x5d, 0xc4, 0x01, 0x78, 0x80, 0x03, 0xe3, 0x0f, 0x00, 0x02, 0x56,
        0x5e, 0x00, 0xa0, 0xa0, 0xa0, 0x29, 0x50, 0x30, 0x20, 0x35, 0x00, 0x55, 0x50, 0x21, 0x00,
        0x00, 0x1a, 0xe2, 0x68, 0x00, 0xa0, 0xa0, 0x40, 0x2e, 0x60, 0x30, 0x20, 0x36, 0x00, 0x55,
        0x50, 0x21, 0x00, 0x00, 0x1a, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0xde,
    ]
}
fn probe_soc() -> crate::amdgpu_dml30::Soc {
    crate::amdgpu_dml30::Soc {
        dcn_revision: 0,
        dcfclk_khz: 1_200_000,
        fabric_khz: 1_200_000,
        socclk_khz: 1_000_000,
        dram_speed_mts: 16_000,
        channels: 12,
        channel_width_bytes: 2,
        max_dispclk_khz: 1_330_000,
        max_dppclk_khz: 1_330_000,
        max_phyclk_khz: 810_000,
        dentist_vco_khz: 3_650_000,
        dchub_refclk_khz: 50_000,
    }
}
/// KWin's saved Linux mode on the RX 6750 XT desktop is CTA VIC 97 (594 MHz
/// 4K60, +H +V). Every DRM check-time predicate an atomic modeset to it
/// reaches on Navi22 must admit it, as amdgpu_dm does: the offered list
/// (MODE_ID decode, `display_offers`), and the exact HDMI format search
/// (`formats_supported`) at the connector's default and any requested
/// `max bpc`.
fn navi22_atomic_modeset_to_offered_cta_4k60() -> TestResult {
    use crate::amdgpu_hdr::ColorFormat;
    use crate::amdgpu_native_kms::{OutputFormatRequest, OutputRoute};
    let mut r = reports(true, 1);
    let Detection::Connected(sink) = &mut r[3].detection else {
        return TestResult::Fail("fixture");
    };
    sink.edid = t27p10_edid();
    let soc = probe_soc();
    let mut k = Kms::new();
    k.reconcile_sinks(&r, |_, s| {
        Some(crate::amdgpu_navi22_modeset::offered_on(
            s,
            &soc,
            soc.dentist_vco_khz,
            None,
        ))
    });
    k.assign_route();
    let Some(vic97) = k.connectors[3]
        .modes
        .iter()
        .copied()
        .find(|t| t.h_active == 3840 && t.pixel_clock_khz == 594_000 && t.h_total == 4400)
    else {
        return TestResult::Fail("CTA VIC 97 not offered on the HDMI connector");
    };
    if !(vic97.h_sync_positive && vic97.v_sync_positive) {
        return TestResult::Fail("VIC 97 offered with the wrong sync polarity");
    }
    let wire = crate::amdgpu_navi48_kms::timing_wire(&vic97);
    if k.find_mode_at(0, Some(3), &wire) != Some(vic97) {
        return TestResult::Fail("VIC 97 MODE_ID not matched to the HDMI connector's offer");
    }
    let connector = crate::amdgpu_navi48_kms::connector_id(3);
    for max_bpc in [None, Some(8u8), Some(10), Some(16)] {
        let request = OutputFormatRequest {
            display: 0,
            connector,
            color_format: ColorFormat::Auto,
            mode: Some(wire),
            max_bpc,
            planes: None,
        };
        let route = OutputRoute {
            display: 0,
            connector,
            mode: request.mode,
            planes: None,
        };
        if !k.formats_supported(&[request], &[route]) {
            return TestResult::Fail("VIC 97 refused by the HDMI format search");
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/amdgpu/navi22",
    navi22_atomic_modeset_to_offered_cta_4k60
);

/// amdgpu_dm_connector_init_helper on DCN3.0: a non-MST DP connector has
/// "max bpc", Colorspace and HDR_OUTPUT_METADATA too (not the HDMI-only
/// color format), and takes every listed value as HDMI does: a new
/// colorimetry or HDR on/off relights the stream, new metadata alone does
/// not.
fn navi22_kms_dp_connector_output_properties() -> TestResult {
    use crate::amdgpu_hdr::{ColorFormat, DRM_MODE_COLORIMETRY_BT2020_RGB};
    use crate::amdgpu_native_kms::ConnectorColorRequest;
    let mut card = Card::new("amdgpu", "DCN30 DP fixture", (3, 60, 0));
    let crtcs: [Option<crate::amdgpu_navi48_kms::Sink>; 1] = [None];
    let connectors = [crate::amdgpu_navi48_kms::RoutedConnector {
        index: 0,
        kind: ConnectorType::DisplayPort,
        edid: None,
        offered: &[],
        crtc: None,
        possible_crtcs: 1,
    }];
    apply_card(&mut card, &crtcs, &connectors);
    let native = &card.native[0];
    if native.colorspace != Some(0)
        || native.hdr_output_metadata != Some(0)
        || native.max_bpc.is_none()
        || native.color_format.is_some()
    {
        return TestResult::Fail("DP connector output properties differ from amdgpu_dm's");
    }
    let mut k = Kms::new();
    k.reconcile(&reports(true, 1), admitted);
    let dp = crate::amdgpu_navi48_kms::connector_id(0);
    if !k.set_max_bpc(dp, 10) || k.connectors[0].output.max_bpc != 10 {
        return TestResult::Fail("DP max bpc not stored");
    }
    let mut color = ConnectorColorRequest {
        connector: dp,
        color_format: ColorFormat::Auto,
        colorspace: DRM_MODE_COLORIMETRY_BT2020_RGB,
        hdr_output_metadata: Some(alloc::vec![0; 32]),
    };
    if !k.set_color(&color)
        || k.connectors[0].output.colorspace != DRM_MODE_COLORIMETRY_BT2020_RGB
        || k.connectors[0].output.hdr.is_none()
    {
        return TestResult::Fail("DP refused BT2020 colorimetry with HDR metadata");
    }
    let applied = k.connectors[0].output;
    color.hdr_output_metadata.as_mut().unwrap()[26] = 1;
    if !k.set_color(&color) || k.connectors[0].output.needs_modeset(applied) {
        return TestResult::Fail("DP metadata-only update needs a modeset");
    }
    color.hdr_output_metadata = Some(alloc::vec![0; 31]);
    let before = k.connectors[0].output;
    if k.set_color(&color) || k.connectors[0].output != before {
        return TestResult::Fail("DP accepted a malformed metadata blob");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/amdgpu/navi22",
    navi22_kms_dp_connector_output_properties
);

/// DCN 3.0 publishes CTM, GAMMA_LUT and GAMMA_LUT_SIZE with a 4096-entry
/// DEGAMMA_LUT (`drm_crtc_enable_color_mgmt(crtc, 4096, true, 4096)` in
/// amdgpu_dm_crtc.c), the legacy 256-entry gamma included; committed blobs
/// survive republication.
fn navi22_kms_publishes_crtc_color_with_degamma() -> TestResult {
    let mut card = Card::new("amdgpu", "DCN30 color fixture", (3, 60, 0));
    let crtcs: [Option<crate::amdgpu_navi48_kms::Sink>; 2] = [None, None];
    let connectors = [crate::amdgpu_navi48_kms::RoutedConnector {
        index: 0,
        kind: ConnectorType::HdmiA,
        edid: None,
        offered: &[],
        crtc: None,
        possible_crtcs: 1,
    }];
    apply_card(&mut card, &crtcs, &connectors);
    if card.crtc_color.len() != 2 {
        return TestResult::Fail("CRTC color count");
    }
    for (k, color) in card.crtc_color.iter().enumerate() {
        if color.crtc != crate::amdgpu_navi48_kms::crtc_id(k)
            || color.ctm != 0
            || color.gamma_lut != 0
            || color.degamma_lut != 0
            || color.degamma_size != 4096
            || color.gamma_store.len() != 3 * crate::drm::card::LEGACY_GAMMA_SIZE
        {
            return TestResult::Fail("CRTC color published");
        }
    }
    // Committed blobs survive republication.
    card.crtc_color[0].ctm = 7;
    card.crtc_color[0].gamma_lut = 9;
    card.crtc_color[0].degamma_lut = 11;
    apply_card(&mut card, &crtcs, &connectors);
    let kept = &card.crtc_color[0];
    if kept.ctm != 7 || kept.gamma_lut != 9 || kept.degamma_lut != 11 || kept.degamma_size != 4096 {
        return TestResult::Fail("committed color blobs lost");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/amdgpu/navi22",
    navi22_kms_publishes_crtc_color_with_degamma
);

/// A CRTC color commit is stored as the DCN30 program for the monitor to
/// converge; an identical commit changes nothing, and clearing every blob
/// returns the CRTC to bypass.
fn navi22_kms_crtc_color_request_is_recorded() -> TestResult {
    use crate::amdgpu_native_kms::CrtcColorRequest;
    let inverse4096: Vec<u8> = (0..4096)
        .flat_map(|i| {
            let v = (0xffff - i * 0xffff / 4095) as u16;
            [v, v, v, 0].into_iter().flat_map(u16::to_le_bytes)
        })
        .collect();
    let mut identity = [0u8; 72];
    for k in [0, 4, 8] {
        identity[k * 8..k * 8 + 8].copy_from_slice(&(1u64 << 32).to_le_bytes());
    }
    let request = CrtcColorRequest {
        ctm: Some(identity.to_vec()),
        gamma_lut: Some(inverse4096),
        degamma_lut: None,
    };
    request_crtc_color(0, request.clone());
    let stored = KMS.lock().crtc_at(0).and_then(|c| c.color.clone());
    let Some(program) = stored else {
        return TestResult::Fail("color request not stored");
    };
    if program.gamut.is_none() || program.ogam.is_none() || program.degamma.is_some() {
        return TestResult::Fail("stored program");
    }
    // An identical commit changes nothing.
    request_crtc_color(0, request);
    if !KMS
        .lock()
        .crtc_at(0)
        .is_some_and(|c| c.color.as_ref().is_some_and(|p| Arc::ptr_eq(p, &program)))
    {
        return TestResult::Fail("identical commit replaced the program");
    }
    // Clearing every blob returns the CRTC to bypass.
    request_crtc_color(0, CrtcColorRequest::default());
    if KMS.lock().crtc_at(0).is_some_and(|c| c.color.is_some()) {
        return TestResult::Fail("cleared color still stored");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/amdgpu/navi22",
    navi22_kms_crtc_color_request_is_recorded
);

/// HDR on HDMI, end to end at the KMS layer: a new colorspace or HDR
/// on/off relights the stream (a modeset), while new metadata alone goes
/// to the running stream at once.
fn navi22_kms_hdmi_hdr_metadata_is_live_but_colorspace_relights() -> TestResult {
    use crate::amdgpu_hdr::{ColorFormat, DRM_MODE_COLORIMETRY_BT2020_RGB};
    use crate::amdgpu_native_kms::ConnectorColorRequest;
    let mut k = Kms::new();
    k.reconcile(&reports(true, 1), admitted);
    let hdmi = crate::amdgpu_navi48_kms::connector_id(3);
    let before = k.connectors[3].output;
    let mut color = ConnectorColorRequest {
        connector: hdmi,
        color_format: ColorFormat::Auto,
        colorspace: DRM_MODE_COLORIMETRY_BT2020_RGB,
        hdr_output_metadata: Some(vec![0; 32]),
    };
    if !k.set_color(&color) || !k.connectors[3].output.needs_modeset(before) {
        return TestResult::Fail("BT2020 with HDR metadata must relight");
    }
    // New metadata alone, HDR staying on, is a live update.
    let applied = k.connectors[3].output;
    color.hdr_output_metadata.as_mut().unwrap()[26] = 1;
    if !k.set_color(&color) || k.connectors[3].output.needs_modeset(applied) {
        return TestResult::Fail("HDMI metadata-only update needs a modeset");
    }
    // Leaving HDR (metadata gone) is a modeset again.
    let applied = k.connectors[3].output;
    color.hdr_output_metadata = None;
    if !k.set_color(&color) || !k.connectors[3].output.needs_modeset(applied) {
        return TestResult::Fail("leaving HDR must relight");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/amdgpu/navi22",
    navi22_kms_hdmi_hdr_metadata_is_live_but_colorspace_relights
);
