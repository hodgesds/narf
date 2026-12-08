// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! DRM/KMS connector model for Intel HDMI outputs.
//!
//! The HDMI modeset stack (`intel_gpu_hdmi`, `Modeset::modeset_hdmi`) ran
//! on the legacy `hdmi_connect` / `HDMI_SESSION` path, invisible to DRM
//! userspace: `intel_gpu_kms.rs` had no connector for it. This module
//! registers one [`Connector`] (`HdmiA`), one TMDS [`Encoder`] and one
//! [`Crtc`] per HDMI-capable DDI in the card's mode state, and keeps their
//! state in step with the HPD connect/disconnect machinery.
//!
//! The DDI census follows the HPD monitor's realized port sets
//! (`HpdProfile::ports()` in `intel_gpu_dp.rs`): Broxton [B, C], Skylake
//! [B], IceLake [B], TigerLake [B], RocketLake [B, D, E], AlderLake [B].
//! Meteor Lake's external route is held per #1837 and Lunar/Panther Lake
//! run owned display routes, so they register no HDMI connector here.
//!
//! IDs continue the panel's 1/2/3 pattern per DDI ordinal `n = ddi as u8`
//! (B=1..I=8): CRTC `3n+1`, Encoder `3n+2`, Connector `3n+3` — all below
//! `PLANE_ID_BASE` (0x40) and reversible without a generation input, which
//! is what the KMS stage code needs to recover the DDI from a CRTC id.
//!
//! A connector advertises exactly one mode — the sink's preferred EDID
//! timing — because that is all the legacy path (and the `Edid` API, which
//! exposes only `preferred_timing()`) can time. Full EDID mode enumeration
//! is a separate lane. The advertised timing is published exactly in
//! `NativeOutput.timings`, so `Card::accepts_mode` / `mode_wire` already
//! gate SETCRTC to it.

use alloc::{format, vec::Vec};

use crate::{
    drm::{
        card::{
            Card, ColorFormat, Connector, ConnectorStatus, ConnectorType, Crtc, Encoder,
            EncoderType, NativeOutput,
        },
        ioctl::DrmModeModeInfo,
    },
    intel_gpu::Generation,
    intel_gpu_ddi::Ddi,
    intel_gpu_hdmi::{HdmiConnection, SinkFormat},
    intel_gpu_modeset::Mode as ModesetMode,
};

/// Linux `DRM_MODE_FLAG_{P,N}{H,V}SYNC` (`include/uapi/drm/drm_mode.h`).
const PHSYNC: u32 = 1;
const NHSYNC: u32 = 2;
const PVSYNC: u32 = 4;
const NVSYNC: u32 = 8;
/// `DRM_MODE_TYPE_PREFERRED | DRM_MODE_TYPE_DRIVER`.
const PREFERRED_DRIVER: u32 = 0x8 | 0x40;

/// A staged KMS modeset on an HDMI connector: the connector and CRTC ids,
/// the DDI, and whether the CRTC is lit (`false` = the request turns it
/// off). The mode itself is not carried: execution re-times the live
/// session's preferred mode, which is the one the stage admitted against
/// the connector's advertised timing.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) struct HdmiRoute {
    pub connector: u32,
    pub crtc: u32,
    pub ddi: Ddi,
    pub enable: bool,
}

/// The CRTC id of an HDMI connector's CRTC for `ddi` (`3n+1`).
pub(crate) fn hdmi_crtc_id(ddi: Ddi) -> u32 {
    3 * ddi as u32 + 1
}

/// The encoder id of an HDMI connector's encoder for `ddi` (`3n+2`).
pub(crate) fn hdmi_encoder_id(ddi: Ddi) -> u32 {
    3 * ddi as u32 + 2
}

/// The connector id of an HDMI connector for `ddi` (`3n+3`).
pub(crate) fn hdmi_connector_id(ddi: Ddi) -> u32 {
    3 * ddi as u32 + 3
}

/// The DDI an HDMI connector id names, or `None` for any other id
/// (including the panel's connector 3).
pub(crate) fn ddi_for_hdmi_connector(connector_id: u32) -> Option<Ddi> {
    let n = connector_id.checked_sub(3)? / 3;
    if connector_id != 3 * n + 3 || n == 0 {
        return None;
    }
    Ddi::try_from(n as u8).ok()
}

/// The DDI an HDMI CRTC id names, or `None` for any other id
/// (including the panel's CRTC 1).
pub(crate) fn ddi_for_hdmi_crtc(crtc_id: u32) -> Option<Ddi> {
    let n = crtc_id.checked_sub(1)? / 3;
    if crtc_id != 3 * n + 1 || n == 0 {
        return None;
    }
    Ddi::try_from(n as u8).ok()
}

/// The DDIs whose HDMI connector this driver registers, following the HPD
/// monitor's realized port sets (`HpdProfile::ports()`).
pub(crate) fn hdmi_capable_ddis(generation: Generation) -> &'static [Ddi] {
    match generation {
        Generation::Broxton => &[Ddi::B, Ddi::C],
        Generation::Skylake => &[Ddi::B],
        Generation::IceLake => &[Ddi::B],
        Generation::TigerLake => &[Ddi::B],
        Generation::RocketLake => &[Ddi::B, Ddi::D, Ddi::E],
        Generation::AlderLake => &[Ddi::B],
        _ => &[],
    }
}

/// Register the HDMI connectors (with their TMDS encoders and CRTCs) for
/// `generation` in `card`. All start Disconnected with no modes; the HPD
/// path publishes a sink into them on connect. A no-op on generations
/// with no HDMI-capable DDI.
pub(crate) fn register_hdmi_connectors(card: &mut Card, generation: Generation) {
    for (index, ddi) in hdmi_capable_ddis(generation).iter().enumerate() {
        let ddi = *ddi;
        let crtc = hdmi_crtc_id(ddi);
        let encoder = hdmi_encoder_id(ddi);
        let connector = hdmi_connector_id(ddi);
        // The CRTC's index in the card is its position: the panel CRTC
        // (when present) is index 0 and HDMI CRTCs follow in
        // capable-list order. `possible_crtcs` is a bitmask over CRTC
        // indices (Linux `drm_crtc_index`), as the panel encoder's 0x1.
        let crtc_index = card.crtcs.len() as u32;
        card.crtcs.push(Crtc {
            id: crtc,
            mode: None,
            enabled: false,
            primary_fb: None,
            x: 0,
            y: 0,
        });
        card.encoders.push(Encoder {
            id: encoder,
            encoder_type: EncoderType::Tmds,
            possible_crtcs: 1u32 << crtc_index,
            possible_clones: 0,
            crtc_id: None,
        });
        card.connectors.push(Connector {
            id: connector,
            connector_type: ConnectorType::HdmiA,
            connector_type_id: (index + 1) as u32,
            status: ConnectorStatus::Disconnected,
            encoder_id: Some(encoder),
            modes: Vec::new(),
        });
        card.native.push(NativeOutput {
            connector,
            edid: None,
            timings: Vec::new(),
            broadcast_rgb: Some(0),
            vrr_capable: None,
            colorspace: Some(0),
            hdr_output_metadata: Some(0),
            max_bpc: None,
            color_format: None,
        });
    }
}

/// The `crate::Mode` form of a modeset timing: active size, rounded
/// refresh, 32 bpp (the same shape the panel's fixed mode uses).
pub(crate) fn crate_mode(mode: &ModesetMode) -> crate::Mode {
    crate::Mode {
        width: u32::from(mode.h_active),
        height: u32::from(mode.v_active),
        refresh_hz: refresh_hz(mode),
        bpp: 32,
    }
}

/// Rounded refresh in Hz for a modeset timing (navi48 `timing_wire`'s
/// rounding: `(clock * 1000 + total / 2) / total`).
fn refresh_hz(mode: &ModesetMode) -> u16 {
    let total = u64::from(mode.h_total) * u64::from(mode.v_total);
    if total == 0 {
        return 0;
    }
    ((u64::from(mode.pixel_clock_khz) * 1000 + total / 2) / total) as u16
}

/// Exact DRM wire timing for a modeset timing (navi48 `timing_wire`
/// shape): the full clock/sync/total set, sync-polarity flags, and
/// `PREFERRED|DRIVER`. This is what `GETCONNECTOR` reports and what
/// `Card::accepts_mode` gates SETCRTC to.
pub(crate) fn hdmi_mode_wire(mode: &ModesetMode) -> DrmModeModeInfo {
    let mut info = DrmModeModeInfo {
        clock: mode.pixel_clock_khz,
        hdisplay: mode.h_active,
        hsync_start: mode.h_sync_start,
        hsync_end: mode.h_sync_end,
        htotal: mode.h_total,
        vdisplay: mode.v_active,
        vsync_start: mode.v_sync_start,
        vsync_end: mode.v_sync_end,
        vtotal: mode.v_total,
        vrefresh: u32::from(refresh_hz(mode)),
        flags: (if mode.h_sync_positive { PHSYNC } else { NHSYNC })
            | (if mode.v_sync_positive { PVSYNC } else { NVSYNC }),
        r#type: PREFERRED_DRIVER,
        ..Default::default()
    };
    let name = format!("{}x{}", mode.h_active, mode.v_active);
    let n = name.len().min(info.name.len() - 1);
    info.name[..n].copy_from_slice(&name.as_bytes()[..n]);
    info
}

/// Publish a live HDMI connection into the card's connector: Connected
/// with the preferred mode, the CRTC lit with that mode (the legacy
/// session already scans it out; `primary_fb` stays `None` as for the
/// firmware-lit panel), the encoder attached, and the exact EDID timing
/// in the native output. A no-op when the connector was never registered.
pub(crate) fn publish_hdmi_connected(card: &mut Card, conn: &HdmiConnection, edid: &[u8], bpc: u8) {
    let connector_id = hdmi_connector_id(conn.ddi);
    let mode = crate_mode(&conn.mode);
    if let Some(connector) = card.connectors.iter_mut().find(|c| c.id == connector_id) {
        connector.status = ConnectorStatus::Connected;
        connector.modes = alloc::vec![mode];
    } else {
        return;
    }
    let crtc_id = hdmi_crtc_id(conn.ddi);
    if let Some(crtc) = card.crtcs.iter_mut().find(|c| c.id == crtc_id) {
        crtc.mode = Some(mode);
        crtc.enabled = true;
    }
    let encoder_id = hdmi_encoder_id(conn.ddi);
    if let Some(encoder) = card.encoders.iter_mut().find(|e| e.id == encoder_id) {
        encoder.crtc_id = Some(crtc_id);
    }
    if let Some(native) = card.native.iter_mut().find(|n| n.connector == connector_id) {
        native.edid = Some(edid.to_vec());
        native.timings = alloc::vec![hdmi_mode_wire(&conn.mode)];
        native.max_bpc = Some(bpc);
        native.color_format = Some(match conn.format {
            SinkFormat::Rgb => ColorFormat::Rgb,
            SinkFormat::Ycbcr420 => ColorFormat::Ycbcr420,
        });
    }
}

/// Withdraw a disconnected HDMI sink from the card's connector: back to
/// Disconnected with no modes, the CRTC off, the encoder detached, the
/// native output cleared. A no-op when the connector was never registered.
pub(crate) fn withdraw_hdmi_connected(card: &mut Card, ddi: Ddi) {
    let connector_id = hdmi_connector_id(ddi);
    if let Some(connector) = card.connectors.iter_mut().find(|c| c.id == connector_id) {
        connector.status = ConnectorStatus::Disconnected;
        connector.modes.clear();
    } else {
        return;
    }
    let crtc_id = hdmi_crtc_id(ddi);
    if let Some(crtc) = card.crtcs.iter_mut().find(|c| c.id == crtc_id) {
        crtc.mode = None;
        crtc.enabled = false;
        crtc.primary_fb = None;
        crtc.x = 0;
        crtc.y = 0;
    }
    let encoder_id = hdmi_encoder_id(ddi);
    if let Some(encoder) = card.encoders.iter_mut().find(|e| e.id == encoder_id) {
        encoder.crtc_id = None;
    }
    if let Some(native) = card.native.iter_mut().find(|n| n.connector == connector_id) {
        native.edid = None;
        native.timings.clear();
        native.max_bpc = None;
        native.color_format = None;
    }
}

/// Publish a live HDMI connection into the registered mode state of the
/// display behind `bar`. A no-op when that display has no registered card
/// (no mode state) or the connector was never registered.
pub(crate) fn publish_hdmi_for_bar(
    bar: &narf_bus::MmioRegion,
    conn: &HdmiConnection,
    edid: &[u8],
    bpc: u8,
) {
    let Some(display) = crate::intel_gpu_kms::display_for_bar(bar) else {
        return;
    };
    let Some(state) = crate::drm_registry::mode_state(display.card_index()) else {
        return;
    };
    publish_hdmi_connected(&mut state.lock(), conn, edid, bpc);
    // intel_hpd_irq_handler → drm_kms_helper_connector_hotplug_event.
    crate::drm_connector_sysfs::hpd_irq_event(display.card_index());
}

/// Withdraw a disconnected HDMI sink from the registered mode state of the
/// display behind `bar`. A no-op when that display has no registered card
/// or the connector was never registered.
pub(crate) fn withdraw_hdmi_for_bar(bar: &narf_bus::MmioRegion, ddi: Ddi) {
    let Some(display) = crate::intel_gpu_kms::display_for_bar(bar) else {
        return;
    };
    let Some(state) = crate::drm_registry::mode_state(display.card_index()) else {
        return;
    };
    withdraw_hdmi_connected(&mut state.lock(), ddi);
    crate::drm_connector_sysfs::hpd_irq_event(display.card_index());
}

/// The HDMI connectors' `->detect` (`intel_hdmi_detect`) for card `card`,
/// for the DRM core's `status` reprobe (`crate::drm::connector_detect`):
/// the driver's own hotplug pass, run now as the hotplug interrupt or the
/// runtime drain would run it — live HPD, then for a new sink the DDC EDID
/// read and its publication, for a sink gone the withdrawal. The pass
/// publishes what it finds, so the callback reports no separate sense.
/// The panel connector has none: an eDP panel stays connected.
///
/// LINUX-GAP: an unchanged HPD level reads no EDID (a monitor swapped
/// within one pass keeps the old one until its next hotplug), and a pass
/// the display's KMS presenter keeps out (`Display::legacy`) leaves the
/// last published detection, as it leaves the drain's.
pub(crate) fn install_connector_detect(card: u32) {
    crate::drm::connector_detect::set_connector_detect(
        card,
        alloc::sync::Arc::new(move |connector| {
            let hdmi = crate::drm_registry::mode_state(card).is_some_and(|state| {
                state
                    .lock()
                    .connector(connector)
                    .is_ok_and(|c| c.connector_type == ConnectorType::HdmiA)
            });
            if hdmi {
                crate::intel_gpu::poll_dp_hpd_events();
            }
            None
        }),
    );
}

#[cfg(any(test, feature = "kernel-test"))]
mod tests {
    use super::*;
    use crate::intel_gpu_aux::SourceFamily;
    use crate::intel_gpu_ddi::Ddi;
    use crate::intel_gpu_gmbus::PinPair;
    use crate::intel_gpu_gt::Gen12Platform;
    use crate::intel_gpu_pipes::Pipe;
    use narf_kernel_test::{kernel_test_in, TestResult};

    fn mode_1080p() -> ModesetMode {
        ModesetMode {
            pixel_clock_khz: 148_500,
            h_active: 1920,
            h_total: 2200,
            h_sync_start: 2008,
            h_sync_end: 2052,
            v_active: 1080,
            v_total: 1125,
            v_sync_start: 1084,
            v_sync_end: 1089,
            h_sync_positive: true,
            v_sync_positive: true,
        }
    }

    fn card_with_hdmi(generation: Generation) -> Card {
        let mut card = Card::new("intel-gpu", "Intel test", (1, 0, 0));
        card.crtcs.push(Crtc {
            id: 1,
            mode: Some(crate::Mode {
                width: 64,
                height: 32,
                refresh_hz: 60,
                bpp: 32,
            }),
            enabled: true,
            primary_fb: None,
            x: 0,
            y: 0,
        });
        card.encoders.push(Encoder {
            id: 2,
            encoder_type: EncoderType::Tmds,
            possible_crtcs: 0x1,
            possible_clones: 0,
            crtc_id: Some(1),
        });
        card.connectors.push(Connector {
            id: 3,
            connector_type: ConnectorType::Edp,
            connector_type_id: 1,
            status: ConnectorStatus::Connected,
            encoder_id: Some(2),
            modes: alloc::vec![crate::Mode {
                width: 64,
                height: 32,
                refresh_hz: 60,
                bpp: 32,
            }],
        });
        register_hdmi_connectors(&mut card, generation);
        card
    }

    fn connection_1080p() -> HdmiConnection {
        HdmiConnection {
            family: SourceFamily::Gen12(Gen12Platform::TigerLake),
            ddi: Ddi::B,
            pipe: Pipe::B,
            format: SinkFormat::Rgb,
            mode: mode_1080p(),
            audio_published: false,
            scrambling: false,
            pin: PinPair::Pin2Bxt,
            scrambler_status: None,
            audio_infoframe: None,
        }
    }

    fn smoke_hdmi_kms_ids_round_trip() -> TestResult {
        for (ddi, crtc, encoder, connector) in [
            (Ddi::B, 4, 5, 6),
            (Ddi::C, 7, 8, 9),
            (Ddi::D, 10, 11, 12),
            (Ddi::E, 13, 14, 15),
            (Ddi::F, 16, 17, 18),
            (Ddi::I, 25, 26, 27),
        ] {
            if hdmi_crtc_id(ddi) != crtc
                || hdmi_encoder_id(ddi) != encoder
                || hdmi_connector_id(ddi) != connector
                || ddi_for_hdmi_crtc(crtc) != Some(ddi)
                || ddi_for_hdmi_connector(connector) != Some(ddi)
            {
                return TestResult::Fail("HDMI KMS ids must round-trip through the DDI");
            }
        }
        // The panel's ids and neighbours of the scheme name nothing.
        // Connector 6 is DDI B's HDMI connector (3*1+3), not a
        // neighbour: the (5, 6) pair this list used to carry failed
        // because 6 genuinely resolves. 5 and 8 are the B/C encoder
        // ids, which resolve as neither a CRTC nor a connector.
        for (crtc, connector) in [(1, 3), (2, 4), (3, 5), (5, 8), (6, 7)] {
            if ddi_for_hdmi_crtc(crtc).is_some() || ddi_for_hdmi_connector(connector).is_some() {
                return TestResult::Fail("non-HDMI ids must not resolve to a DDI");
            }
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/gpu/intel_gpu_hdmi_kms",
        smoke_hdmi_kms_ids_round_trip
    );

    fn smoke_hdmi_kms_capable_ddis() -> TestResult {
        let cases = [
            (Generation::Broxton, &[Ddi::B, Ddi::C][..]),
            (Generation::Skylake, &[Ddi::B][..]),
            (Generation::IceLake, &[Ddi::B][..]),
            (Generation::TigerLake, &[Ddi::B][..]),
            (Generation::RocketLake, &[Ddi::B, Ddi::D, Ddi::E][..]),
            (Generation::AlderLake, &[Ddi::B][..]),
            (Generation::MeteorLake, &[][..]),
            (Generation::LunarLake, &[][..]),
            (Generation::PantherLake, &[][..]),
        ];
        for (generation, expected) in cases {
            if hdmi_capable_ddis(generation) != expected {
                return TestResult::Fail("HDMI-capable DDIs must follow the HPD port sets");
            }
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/gpu/intel_gpu_hdmi_kms",
        smoke_hdmi_kms_capable_ddis
    );

    fn smoke_hdmi_kms_register() -> TestResult {
        let card = card_with_hdmi(Generation::RocketLake);
        // Panel objects first, then one triple per capable DDI.
        if card.crtcs.len() != 4 || card.encoders.len() != 4 || card.connectors.len() != 4 {
            return TestResult::Fail("Rocket Lake must register three HDMI connectors");
        }
        for (i, ddi) in [Ddi::B, Ddi::D, Ddi::E].iter().enumerate() {
            let connector = &card.connectors[1 + i];
            let encoder = &card.encoders[1 + i];
            let crtc = &card.crtcs[1 + i];
            if connector.id != hdmi_connector_id(*ddi)
                || connector.connector_type != ConnectorType::HdmiA
                || connector.connector_type_id != (i + 1) as u32
                || connector.status != ConnectorStatus::Disconnected
                || connector.encoder_id != Some(hdmi_encoder_id(*ddi))
                || !connector.modes.is_empty()
                || encoder.id != hdmi_encoder_id(*ddi)
                || encoder.encoder_type != EncoderType::Tmds
                || encoder.possible_crtcs != 1u32 << (1 + i as u32)
                || encoder.crtc_id.is_some()
                || crtc.id != hdmi_crtc_id(*ddi)
                || crtc.mode.is_some()
                || crtc.enabled
                || crtc.primary_fb.is_some()
            {
                return TestResult::Fail("HDMI connector must start Disconnected and unbound");
            }
            let Some(native) = card.native_output(connector.id) else {
                return TestResult::Fail("HDMI connector must carry a native output");
            };
            if native.edid.is_some() || !native.timings.is_empty() || native.max_bpc.is_some() {
                return TestResult::Fail("disconnected native output must be empty");
            }
        }
        // The panel connector is untouched by registration.
        if card.connectors[0].id != 3 || card.connectors[0].connector_type != ConnectorType::Edp {
            return TestResult::Fail("registration must not disturb the panel connector");
        }
        // No connectors on generations without an HDMI-capable DDI.
        if card_with_hdmi(Generation::MeteorLake).connectors.len() != 1 {
            return TestResult::Fail("Meteor Lake must register no HDMI connector");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/gpu/intel_gpu_hdmi_kms", smoke_hdmi_kms_register);

    fn smoke_hdmi_kms_mode_wire_1080p() -> TestResult {
        let wire = hdmi_mode_wire(&mode_1080p());
        if wire.clock != 148_500
            || wire.hdisplay != 1920
            || wire.hsync_start != 2008
            || wire.hsync_end != 2052
            || wire.htotal != 2200
            || wire.vdisplay != 1080
            || wire.vsync_start != 1084
            || wire.vsync_end != 1089
            || wire.vtotal != 1125
            || wire.vrefresh != 60
            || wire.flags != PHSYNC | PVSYNC
            || wire.r#type != PREFERRED_DRIVER
            || wire.name[..7] != *b"1920x10"
        {
            return TestResult::Fail("1080p60 wire timing must carry the exact EDID timing");
        }
        let mode = crate_mode(&mode_1080p());
        if mode.width != 1920 || mode.height != 1080 || mode.refresh_hz != 60 || mode.bpp != 32 {
            return TestResult::Fail("1080p60 crate mode must be 1920x1080@60");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/gpu/intel_gpu_hdmi_kms",
        smoke_hdmi_kms_mode_wire_1080p
    );

    fn smoke_hdmi_kms_publish_withdraw() -> TestResult {
        let mut card = card_with_hdmi(Generation::TigerLake);
        let conn = connection_1080p();
        let edid = [0xabu8; 128];
        publish_hdmi_connected(&mut card, &conn, &edid, 10);
        let Some(connector) = card.connectors.iter().find(|c| c.id == 6) else {
            return TestResult::Fail("HDMI connector must exist after publish");
        };
        if connector.status != ConnectorStatus::Connected
            || connector.modes
                != alloc::vec![crate::Mode {
                    width: 1920,
                    height: 1080,
                    refresh_hz: 60,
                    bpp: 32,
                }]
        {
            return TestResult::Fail("publish must connect the HDMI connector with its mode");
        }
        let Some(crtc) = card.crtcs.iter().find(|c| c.id == 4) else {
            return TestResult::Fail("HDMI CRTC must exist after publish");
        };
        if !crtc.enabled || crtc.mode.is_none() || crtc.primary_fb.is_some() {
            return TestResult::Fail("publish must light the HDMI CRTC with no DRM fb");
        }
        let Some(encoder) = card.encoders.iter().find(|e| e.id == 5) else {
            return TestResult::Fail("HDMI encoder must exist after publish");
        };
        if encoder.crtc_id != Some(4) {
            return TestResult::Fail("publish must attach the encoder to the HDMI CRTC");
        }
        let Some(native) = card.native_output(6) else {
            return TestResult::Fail("native output must exist after publish");
        };
        if native.edid.as_deref() != Some(edid.as_slice())
            || native.timings.len() != 1
            || native.timings[0].hdisplay != 1920
            || native.timings[0].clock != 148_500
            || native.max_bpc != Some(10)
            || native.color_format != Some(ColorFormat::Rgb)
        {
            return TestResult::Fail("publish must carry EDID, exact timing, bpc and format");
        }
        // The exact published timing is what SETCRTC must match.
        if !card.accepts_mode(&native.timings[0]) {
            return TestResult::Fail("the card must accept its own published HDMI timing");
        }
        withdraw_hdmi_connected(&mut card, Ddi::B);
        let Some(connector) = card.connectors.iter().find(|c| c.id == 6) else {
            return TestResult::Fail("HDMI connector must exist after withdraw");
        };
        if connector.status != ConnectorStatus::Disconnected || !connector.modes.is_empty() {
            return TestResult::Fail("withdraw must disconnect the HDMI connector");
        }
        let Some(crtc) = card.crtcs.iter().find(|c| c.id == 4) else {
            return TestResult::Fail("HDMI CRTC must exist after withdraw");
        };
        if crtc.enabled || crtc.mode.is_some() {
            return TestResult::Fail("withdraw must switch the HDMI CRTC off");
        }
        let Some(encoder) = card.encoders.iter().find(|e| e.id == 5) else {
            return TestResult::Fail("HDMI encoder must exist after withdraw");
        };
        if encoder.crtc_id.is_some() {
            return TestResult::Fail("withdraw must detach the encoder");
        }
        let Some(native) = card.native_output(6) else {
            return TestResult::Fail("native output must exist after withdraw");
        };
        if native.edid.is_some() || !native.timings.is_empty() || native.max_bpc.is_some() {
            return TestResult::Fail("withdraw must clear the native output");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/gpu/intel_gpu_hdmi_kms",
        smoke_hdmi_kms_publish_withdraw
    );
}
