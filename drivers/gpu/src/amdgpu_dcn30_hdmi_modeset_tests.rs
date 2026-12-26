// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! End-to-end HDMI 2.0 modesets on the combined Navi22 register model: the
//! SCDC handshake in `enable_link_hdmi`'s place, deep colour through the PHY
//! PLL, encoder and FMT, and YCbCr 4:2:0 through OTG, FMT, OCSC and DPG.
use super::{edid, hf_vsdb, vsdb, DTD_640X480, DTD_720P};
use crate::{
    amdgpu_dcn30_dp::Aux,
    amdgpu_navi22_bios::Tables,
    amdgpu_navi22_display::{Signal, Sink},
    amdgpu_navi22_modeset::{Board, Error as M, Pipeline, Resources},
    amdgpu_navi22_modeset_model::{self as m, d1, d2, d3, Bench, Vram, MARK},
};
use alloc::{sync::Arc, vec, vec::Vec};
use narf_capabilities::Cap;
use narf_kernel_test::{kernel_test_in, TestResult};

/// SCDC transactions in the model log: `SCDC_WRITE | offset` = value.
const SCDC_WRITE: u32 = 0x2000_0000;
const SCDC_READ: u32 = 0x1000_0000;
const BOARD: Board = Board {
    crystal_khz: 100_000,
    channels: 12,
    channel_width_bytes: 2,
};

/// An HDMI 2.0 sink's SCDC on the far end of the DDC, logged in the model.
struct HdmiSink {
    model: Arc<m::Model>,
    regs: [u8; 256],
}
impl Aux for HdmiSink {
    async fn read(&mut self, _: u32, _: &mut [u8]) -> Result<(), M> {
        Err(M::Aux)
    }
    async fn write(&mut self, _: u32, _: &[u8]) -> Result<(), M> {
        Err(M::Aux)
    }
    async fn scdc_read(&mut self, offset: u8) -> Result<u8, M> {
        let v = self.regs[usize::from(offset)];
        self.model.0.lock().log.push(m::Write {
            dword: SCDC_READ | u32::from(offset),
            value: u32::from(v),
        });
        Ok(v)
    }
    async fn scdc_write(&mut self, offset: u8, value: u8) -> Result<(), M> {
        self.regs[usize::from(offset)] = value;
        self.model.0.lock().log.push(m::Write {
            dword: SCDC_WRITE | u32::from(offset),
            value: u32::from(value),
        });
        Ok(())
    }
}

fn run<T>(f: impl core::future::Future<Output = T>) -> T {
    narf_scheduler::block_on_spin(f)
}
fn pos(log: &[m::Write], from: usize, f: impl Fn(&m::Write) -> bool) -> Option<usize> {
    log[from..].iter().position(f).map(|i| from + i)
}
fn last(log: &[m::Write], dword: u32) -> Option<u32> {
    log.iter().rev().find(|w| w.dword == dword).map(|w| w.value)
}

struct Lit {
    bench: Bench,
    pipeline: Pipeline,
    sink: HdmiSink,
    enabled: usize,
    pipe: u32,
    fe: u32,
    image: Vec<u8>,
}
/// Light `edid` on HDMI transmitter 3 at `max_bpc`.
fn light(edid: Vec<u8>, max_bpc: u8, vram: &Vram) -> Result<Lit, &'static str> {
    light_with(edid, max_bpc, vram, |_| {})
}
fn light_with(
    edid: Vec<u8>,
    max_bpc: u8,
    vram: &Vram,
    prepare: impl FnOnce(&Bench),
) -> Result<Lit, &'static str> {
    light_config(
        edid,
        crate::amdgpu_dcn30_hdmi::OutputSettings {
            max_bpc,
            ..Default::default()
        },
        vram,
        prepare,
    )
}
fn light_config(
    edid: Vec<u8>,
    settings: crate::amdgpu_dcn30_hdmi::OutputSettings,
    vram: &Vram,
    prepare: impl FnOnce(&Bench),
) -> Result<Lit, &'static str> {
    let bench = Bench::new();
    bench.set(m::MP1 + 0x274, 1);
    prepare(&bench);
    let image = m::vbios(7);
    let connector = m::connector(Signal::Hdmi, 3, 3);
    let route = Resources::new().acquire(&connector).map_err(|_| "route")?;
    // SAFETY: the bench's model owns every register the pipeline reaches.
    let mut pipeline = unsafe {
        Pipeline::new(
            &bench.gpu,
            Cap::bootstrap_with(&crate::creator::creator()).expect("creator-gated mint (#1538)"),
            connector,
            route,
        )
    }
    .map_err(|_| "pipeline")?;
    let mut sink = HdmiSink {
        model: bench.model.clone(),
        regs: [0; 256],
    };
    sink.regs[1] = 1;
    let target = Sink {
        edid,
        preferred: None,
        hdmi: true,
        dpcd: None,
    };
    pipeline.set_hdmi_settings(settings);
    let result = {
        let tables = Tables::new(&image).map_err(|_| "tables")?;
        let links = [connector];
        // SAFETY: model-backed owners and a heap-backed pool.
        run(unsafe {
            pipeline.enable(
                core::future::ready(Ok(())),
                &vram.pool,
                &tables,
                BOARD,
                &links,
                &target,
                &mut sink,
                crate::amdgpu_navi22_modeset::test_pattern,
            )
        })
    };
    result.map_err(|_| "enable")?;
    let enabled = bench.writes();
    Ok(Lit {
        bench,
        pipeline,
        sink,
        enabled,
        pipe: u32::from(route.pipe),
        fe: u32::from(route.stream),
        image,
    })
}
fn stop(lit: &mut Lit) -> Result<(), &'static str> {
    let tables = Tables::new(&lit.image).map_err(|_| "tables")?;
    run(lit.pipeline.disable(&tables, &mut lit.sink)).map_err(|_| "disable")
}

fn dcn30_hdmi_progressive_output_retires_stereo_state() -> TestResult {
    let vram = Vram::new(2 << 20);
    let e = edid(DTD_640X480, &[vsdb(0, 68)]);
    let mut lit = match light_with(e, 8, &vram, |b| {
        b.set(d2(0x1840), 1);
        b.set(d2(0x1b54), 1 << 24);
        b.set(d2(0x1b83), 0x1001);
        b.set(d2(0x1884), 0x8000_3fff);
        b.set(d2(0x1885), 0x800f_ffff);
    }) {
        Ok(lit) => lit,
        Err(why) => return TestResult::Fail(why),
    };
    let clean = lit.bench.get(d2(0x1840)) & 1 == 0
        && lit.bench.get(d2(0x1b54)) == 0
        && lit.bench.get(d2(0x1b83)) == 0
        && lit.bench.get(d2(0x1884)) == 0x8000_0000
        && lit.bench.get(d2(0x1885)) == 0x8000_0000;
    if let Err(why) = stop(&mut lit) {
        return TestResult::Fail(why);
    }
    if !clean {
        return TestResult::Fail("HDMI inherited stereo/frame-packing state");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/dcn30-hdmi",
    dcn30_hdmi_progressive_output_retires_stereo_state
);

fn dcn30_hdmi_running_link_observes_lock_and_lost_configuration() -> TestResult {
    let vram = Vram::new(2 << 20);
    let e = edid(DTD_640X480, &[vsdb(0, 68), hf_vsdb(120, 0x88)]);
    let mut lit = match light(e, 8, &vram) {
        Ok(lit) => lit,
        Err(why) => return TestResult::Fail(why),
    };
    lit.sink.regs[0x40] = 15;
    lit.sink.regs[0x21] = 1;
    if run(lit.pipeline.hdmi_link_health(&mut lit.sink)) != super::LinkHealth::Locked {
        return TestResult::Fail("running HDMI did not observe reception");
    }
    // The sink went through a power cycle without dropping HPD.
    lit.sink.regs[0x20] = 0;
    if run(lit.pipeline.hdmi_link_health(&mut lit.sink)) != super::LinkHealth::ConfigurationLost {
        return TestResult::Fail("lost TMDS configuration was hidden");
    }
    if let Err(why) = stop(&mut lit) {
        return TestResult::Fail(why);
    }
    if run(lit.pipeline.hdmi_link_health(&mut lit.sink)) != super::LinkHealth::Unmonitored {
        return TestResult::Fail("stopped HDMI stream kept monitoring DDC");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/dcn30-hdmi/link",
    dcn30_hdmi_running_link_observes_lock_and_lost_configuration
);

fn dcn30_hdmi_modeset_deep_colour_scrambled_with_scdc_in_linux_order() -> TestResult {
    // 640x480 on an HDMI 2.0 sink with DC_36 and LTE_340Mcsc_scramble, at
    // amdgpu.max_bpc=12: 37.755 MHz 12-bpc TMDS, scrambled at the
    // character rate.
    let vram = Vram::new(2 << 20);
    let e = edid(DTD_640X480, &[vsdb(0x38, 68), hf_vsdb(120, 0x88)]);
    let mut lit = match light(e, 12, &vram) {
        Ok(l) => l,
        Err(why) => return TestResult::Fail(why),
    };
    let log = lit.bench.log();
    let (p, f) = (lit.pipe, lit.fe);
    let marker = |slot: u32, i: u32| lit.bench.get(MARK + 16 * slot + i);
    // dcn3_get_pix_clk_dividers: 25.17 MHz x 3/2 in 100 Hz; DCCG 3:2 DTO.
    if marker(m::SLOT_PIXEL_CLOCK, 0) != 377_550 || lit.bench.get(d1(0x40)) & 0x30 != 0x20 {
        return TestResult::Fail("12-bpc pixel clock");
    }
    let timing = lit.pipeline.output().unwrap().timing;
    if lit.pipeline.audio_stream(&timing).timing.pixel_clock_khz != 25_170 {
        return TestResult::Fail("audio pixel clock incorrectly includes deep-colour PLL scale");
    }
    // dcn3_program_pix_clk → dce112_program_pix_clk leaves color_depth 0:
    // set_pixel_clock_v7's deep_color_ratio (PS byte 9) is RATIO_DIS even at
    // 12 bpc, and miscinfo (byte 7) carries no YUV420 bit (DCN2+ never sets
    // SUPPORT_YCBCR420); only the DCCG resync carries the depth.
    if (marker(m::SLOT_PIXEL_CLOCK, 2) >> 8) & 0xff != 0
        || (marker(m::SLOT_PIXEL_CLOCK, 1) >> 24) & 0x04 != 0
    {
        return TestResult::Fail("SetPixelClock v7 deep_color_ratio / miscinfo");
    }
    // Deep colour 2 + enable, scrambler at the character rate.
    let control = lit.bench.get(d2(0x2093 + f * 0x100));
    if control & 0x3100_0006 != 0x2100_0002 {
        return TestResult::Fail("HDMI_CONTROL");
    }
    // 12 bpc: no dither; full-range clamp; RGB.
    if lit.bench.get(d2(0x1841 + p * 0x5a)) != 0
        || lit.bench.get(d2(0x1845 + p * 0x5a)) != 1
        || lit.bench.get(d3(0x599 + p * 0xd)) != 1
        || lit.bench.get(d3(0x59a + p * 0xd)) != 0x2000
    {
        return TestResult::Fail("12-bpc FMT / sRGB OCSC");
    }
    // enable_link_hdmi order: attributes, InfoFrames, SCDC (Source_Version,
    // TMDS_Config 1), backend <- frontend, transmitter ENABLE, read_scdc_data.
    let attr = pos(&log, 0, |w| w.dword == d2(0x2093 + f * 0x100));
    let source = attr.and_then(|a| pos(&log, a, |w| w.dword == SCDC_WRITE | 2 && w.value == 1));
    let config =
        source.and_then(|a| pos(&log, a, |w| w.dword == SCDC_WRITE | 0x20 && w.value == 1));
    let be = config.and_then(|a| {
        pos(&log, a, |w| {
            w.dword == d2(0x20b0 + 3 * 0x100) && w.value & 1 << (8 + f) != 0
        })
    });
    let tx = be.and_then(|a| {
        pos(&log, a, |w| {
            w.dword == MARK + 16 * m::SLOT_TRANSMITTER && (w.value >> 8) & 0xff == 1
        })
    });
    let status = tx.and_then(|a| pos(&log, a, |w| w.dword == SCDC_READ | 0x20));
    if status.is_none() {
        return TestResult::Fail("SCDC before the transmitter");
    }
    // The first sample precedes pixels. A second sample must observe the
    // final unblank/unlock, rather than treating early zero lock bits as
    // evidence that the running HDMI link failed.
    let unlock = status.and_then(|a| {
        pos(&log, a, |w| {
            w.dword == d2(0x1b8b + p * 0x80) && w.value == 0
        })
    });
    let settled = unlock.and_then(|a| pos(&log, a, |w| w.dword == SCDC_READ | 0x40));
    if settled.is_none() {
        return TestResult::Fail("no settled HDMI sink status after final unlock");
    }
    // Teardown: AVMUTE, legacy TMDS_Config 0, then the transmitter DISABLE.
    if let Err(why) = stop(&mut lit) {
        return TestResult::Fail(why);
    }
    let log = lit.bench.log();
    let mute = pos(&log, lit.enabled, |w| {
        w.dword == d2(0x209d + f * 0x100) && w.value & 1 != 0
    });
    let legacy = mute.and_then(|a| pos(&log, a, |w| w.dword == SCDC_WRITE | 0x20 && w.value == 0));
    let off = legacy.and_then(|a| {
        pos(&log, a, |w| {
            w.dword == MARK + 16 * m::SLOT_TRANSMITTER && (w.value >> 8) & 0xff == 0
        })
    });
    if off.is_none() || lit.sink.regs[0x20] != 0 {
        return TestResult::Fail("legacy SCDC on disable");
    }
    if lit.pipeline.hdmi_output().is_none_or(|s| !s.scdc) {
        return TestResult::Fail("retained stream");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/dcn30-hdmi",
    dcn30_hdmi_modeset_deep_colour_scrambled_with_scdc_in_linux_order
);

fn dcn30_hdmi_modeset_unscrambled_sink_gets_legacy_tmds_config() -> TestResult {
    // An SCDC sink a warm reboot left scrambled: an 8-bpc 640x480 stream
    // writes TMDS_Config 0 before the transmitter starts.
    let vram = Vram::new(2 << 20);
    let e = edid(DTD_640X480, &[vsdb(0, 68), hf_vsdb(120, 0x80)]);
    let mut lit = match light(e, 8, &vram) {
        Ok(l) => l,
        Err(why) => return TestResult::Fail(why),
    };
    let log = lit.bench.log();
    let config = pos(&log, 0, |w| w.dword == SCDC_WRITE | 0x20 && w.value == 0);
    let tx = config.and_then(|a| {
        pos(&log, a, |w| {
            w.dword == MARK + 16 * m::SLOT_TRANSMITTER && (w.value >> 8) & 0xff == 1
        })
    });
    // SPATIAL8 dither on the 8-bpc stream, no scrambler.
    if tx.is_none()
        || lit.bench.get(d2(0x1841 + lit.pipe * 0x5a)) != 0xc900
        || lit.bench.get(d2(0x2093 + lit.fe * 0x100)) & 0x3100_0006 != 0
    {
        return TestResult::Fail("legacy TMDS_Config before enable");
    }
    if let Err(why) = stop(&mut lit) {
        return TestResult::Fail(why);
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/dcn30-hdmi",
    dcn30_hdmi_modeset_unscrambled_sink_gets_legacy_tmds_config
);

fn dcn30_hdmi_modeset_ycbcr420_through_otg_fmt_ocsc_and_dpg() -> TestResult {
    // 720p60 that the sink takes only as 4:2:0 (Y420VDB VIC 4): the TMDS
    // pixel clock halves to 37.125 MHz.
    let vram = Vram::new(4 << 20);
    let e = edid(DTD_720P, &[vsdb(0, 68), vec![0x41, 4], vec![0xe2, 14, 4]]);
    let mut lit = match light(e, 8, &vram) {
        Ok(l) => l,
        Err(why) => return TestResult::Fail(why),
    };
    let log = lit.bench.log();
    let (p, f) = (lit.pipe, lit.fe);
    let get = |d| lit.bench.get(d);
    if get(MARK + 16 * m::SLOT_PIXEL_CLOCK) != 371_250 || get(d1(0x40)) & 0x30 != 0 {
        return TestResult::Fail("4:2:0 pixel clock");
    }
    let timing = lit.pipeline.output().unwrap().timing;
    if lit.pipeline.audio_stream(&timing).timing.pixel_clock_khz != 37_125 {
        return TestResult::Fail("4:2:0 audio DTO/ACR uses the unhalved pixel clock");
    }
    // OTG: two pixels per container, set after the timing, before enable.
    let timing = pos(&log, 0, |w| w.dword == d2(0x1b2a + p * 0x80));
    let div = timing.and_then(|a| {
        pos(&log, a, |w| {
            w.dword == d2(0x1b2e + p * 0x80) && w.value & 3 == 1
        })
    });
    let crtc = div.and_then(|a| {
        pos(&log, a, |w| {
            w.dword == d2(0x1b41 + p * 0x80) && w.value & 1 != 0
        })
    });
    if crtc.is_none() || get(d2(0x1acc + p * 0x10)) & 3 != 2 {
        return TestResult::Fail("4:2:0 OTG");
    }
    // FMT 4:2:0 subsampling, OCSC YCbCr709, DPG black in YUV.
    let dup = |c: u32| (c << 6) << 16 | c << 6;
    if get(d2(0x1840 + p * 0x5a)) & 0x2f_0000 != 0x2a_0000
        || get(d3(0x599 + p * 0xd)) != 1
        || get(d3(0x59a + p * 0xd)) != 0xf345 << 16 | 0xe04
        || last(&log, d2(0x1857 + p * 0x5a)) != Some(dup(0x1f4))
        || last(&log, d2(0x1858 + p * 0x5a)) != Some(dup(0x40))
    {
        return TestResult::Fail("4:2:0 FMT / OCSC / black");
    }
    // AVI: Y = 4:2:0 in PB1, VIC 4.
    let avi = pos(&log, 0, |w| w.dword == d2(0x2069 + f * 0x100));
    let words: Vec<u32> = match avi {
        Some(a) => log[a..a + 3].iter().map(|w| w.value).collect(),
        None => return TestResult::Fail("AVI"),
    };
    if (words[1] >> 13) & 3 != 3 || words[2] & 0xff != 4 {
        return TestResult::Fail("4:2:0 AVI");
    }
    // No SCDC (none declared).
    if log.iter().any(|w| matches!(w.dword >> 28, 1 | 2)) {
        return TestResult::Fail("SCDC without SCDC_Present");
    }
    if let Err(why) = stop(&mut lit) {
        return TestResult::Fail(why);
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/dcn30-hdmi",
    dcn30_hdmi_modeset_ycbcr420_through_otg_fmt_ocsc_and_dpg
);

/// Unplug teardown (`Pipeline::disable_unplugged`): Linux's
/// `link_set_dpms_off` still sends the legacy TMDS_Config write to an SCDC
/// sink, unchecked, before the transmitter stops; a sink without SCDC gets
/// no DDC traffic.
fn dcn30_hdmi_unplug_teardown_sends_legacy_scdc_only_to_scdc_sinks() -> TestResult {
    for scdc in [true, false] {
        let vram = Vram::new(2 << 20);
        let blocks = if scdc {
            vec![vsdb(0, 68), hf_vsdb(120, 0x80)]
        } else {
            vec![vsdb(0, 68)]
        };
        let mut lit = match light(edid(DTD_640X480, &blocks), 8, &vram) {
            Ok(l) => l,
            Err(why) => return TestResult::Fail(why),
        };
        let from = lit.bench.log().len();
        let tables = Tables::new(&lit.image).unwrap();
        if run(lit.pipeline.disable_unplugged(&tables, &mut lit.sink)).is_err() {
            return TestResult::Fail("unplugged disable");
        }
        let log = lit.bench.log();
        let legacy = pos(&log, from, |w| w.dword == SCDC_WRITE | 0x20 && w.value == 0);
        let off = pos(&log, from, |w| {
            w.dword == MARK + 16 * m::SLOT_TRANSMITTER && (w.value >> 8) & 0xff == 0
        });
        let ddc = log[from..]
            .iter()
            .any(|w| w.dword & (SCDC_WRITE | SCDC_READ) != 0);
        let ok = if scdc {
            legacy.zip(off).is_some_and(|(l, o)| l < o)
        } else {
            !ddc && off.is_some()
        };
        if !ok {
            return TestResult::Fail("legacy SCDC on unplug");
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/dcn30-hdmi",
    dcn30_hdmi_unplug_teardown_sends_legacy_scdc_only_to_scdc_sinks
);

fn dcn30_hdmi_modeset_y422_hdr_and_live_metadata_update() -> TestResult {
    use crate::amdgpu_dcn30_hdmi::OutputSettings;
    use crate::amdgpu_hdr::{
        ColorFormat, HdrMetadataInfoframe, HdrOutputMetadata, DRM_MODE_COLORIMETRY_BT2020_YCC,
    };
    let vram = Vram::new(8 << 20);
    let mut e = edid(DTD_720P, &[vsdb(0, 68), hf_vsdb(120, 0x80)]);
    super::cta_byte(&mut e, 131, 0x10);
    let settings = OutputSettings {
        max_bpc: 12,
        color_format: ColorFormat::Ycbcr422,
        colorspace: DRM_MODE_COLORIMETRY_BT2020_YCC,
        hdr: Some(HdrOutputMetadata {
            hdmi_metadata_type1: HdrMetadataInfoframe {
                eotf: 2,
                max_cll: 1000,
                ..Default::default()
            },
            ..Default::default()
        }),
    };
    let mut lit = match light_config(e, settings, &vram, |_| {}) {
        Ok(l) => l,
        Err(e) => return TestResult::Fail(e),
    };
    if lit.bench.get(d2(0x1840 + lit.pipe * 0x5a)) & 0x2f_0000 != 0x9_0000
        || lit.bench.get(d2(0x208b + lit.fe * 0x100)) & (1 << 28) == 0
        || lit.bench.get(d2(0x2093 + lit.fe * 0x100)) & 0x3100_0000 != 0x2000_0000
        || lit.bench.get(d3(0x59a + lit.pipe * 0xd)) != 0xf149_1000
    {
        return TestResult::Fail("422/HDR format stages");
    }
    let before = lit.bench.writes();
    let mut next = settings;
    next.hdr.as_mut().unwrap().hdmi_metadata_type1.max_cll = 2000;
    if run(lit.pipeline.update_hdmi_metadata(next)).is_err()
        || lit
            .pipeline
            .hdmi_output()
            .and_then(|s| s.hdr)
            .is_none_or(|p| p[27..29] != 2000u16.to_le_bytes())
    {
        return TestResult::Fail("live HDR metadata update");
    }
    let log = lit.bench.log();
    if log[before..]
        .iter()
        .any(|w| w.dword & 0xf000_0000 != 0 || w.dword == d2(0x1b41 + lit.pipe * 0x80))
        || !log[before..]
            .iter()
            .any(|w| w.dword == d2(0x2069 + lit.fe * 0x100) && w.value == 0x001a_0187)
    {
        return TestResult::Fail("metadata-only update retrained or missed HDR packet RAM");
    }
    let before = lit.bench.writes();
    if run(lit
        .pipeline
        .update_hdmi_metadata(OutputSettings { hdr: None, ..next }))
    .is_ok()
        || before != lit.bench.writes()
    {
        return TestResult::Fail("HDR disable bypassed modeset");
    }
    if let Err(why) = stop(&mut lit) {
        return TestResult::Fail(why);
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/dcn30-hdmi",
    dcn30_hdmi_modeset_y422_hdr_and_live_metadata_update
);

fn dcn30_hdmi_freesync_timing_packet_and_metadata_share_one_live_stream() -> TestResult {
    use crate::amdgpu_dcn30_hdmi::OutputSettings;
    use crate::amdgpu_freesync::AmdVsdb;
    use crate::amdgpu_hdr::{HdrMetadataInfoframe, HdrOutputMetadata};
    let vram = Vram::new(8 << 20);
    let settings = OutputSettings {
        max_bpc: 8,
        hdr: Some(HdrOutputMetadata {
            hdmi_metadata_type1: HdrMetadataInfoframe {
                eotf: 2,
                ..Default::default()
            },
            ..Default::default()
        }),
        ..Default::default()
    };
    let e = edid(DTD_720P, &[vsdb(0, 68)]);
    let mut lit = match light_config(e, settings, &vram, |_| {}) {
        Ok(l) => l,
        Err(e) => return TestResult::Fail(e),
    };
    let caps = AmdVsdb {
        version: 1,
        min_hz: 40,
        max_hz: 75,
        vcp_code: 0,
    };
    let bounds = match run(lit.pipeline.configure_hdmi_vrr(Some(caps), true)) {
        Ok(Some(bounds)) => bounds,
        _ => return TestResult::Fail("FreeSync enable"),
    };
    if bounds.v_total_min != 750
        || bounds.v_total_max != 1125
        || lit.bench.get(d2(0x1b31 + lit.pipe * 0x80)) != 1124
        || lit.bench.get(d2(0x1b33 + lit.pipe * 0x80)) & 0xffff_ff9f != 0x0002_0003
        || lit
            .pipeline
            .hdmi_output()
            .and_then(|s| s.spd)
            .is_none_or(|p| p[10] != 7 || p[11] != 40 || p[12] != 60)
    {
        return TestResult::Fail("FreeSync timing/packet range disagreement");
    }
    let mut metadata = settings;
    metadata.hdr.as_mut().unwrap().hdmi_metadata_type1.max_cll = 1000;
    if run(lit.pipeline.update_hdmi_metadata(metadata)).is_err()
        || lit
            .pipeline
            .hdmi_output()
            .and_then(|s| s.spd)
            .is_none_or(|p| p[10] != 7)
    {
        return TestResult::Fail("HDR update retired active FreeSync SPD");
    }
    if run(lit.pipeline.configure_hdmi_vrr(Some(caps), false)) != Ok(None)
        || lit.bench.get(d2(0x1b31 + lit.pipe * 0x80)) != 749
        || lit.bench.get(d2(0x1b33 + lit.pipe * 0x80)) & 0xffff_ff9f != 0
        || lit
            .pipeline
            .hdmi_output()
            .and_then(|s| s.spd)
            .is_none_or(|p| p[10] != 1 || p[11] != 60)
    {
        return TestResult::Fail("FreeSync disable left variable timing or enabled packet flags");
    }
    let writes = lit.bench.writes();
    if run(lit.pipeline.configure_hdmi_vrr(Some(caps), false)).is_err()
        || lit.bench.writes() != writes
    {
        return TestResult::Fail("unchanged FreeSync state reprogrammed hardware");
    }
    if run(lit.pipeline.configure_hdmi_vrr(None, false)).is_err()
        || lit.pipeline.hdmi_output().and_then(|s| s.spd).is_some()
    {
        return TestResult::Fail("departed FreeSync capability kept vendor SPD");
    }
    if let Err(why) = stop(&mut lit) {
        return TestResult::Fail(why);
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/dcn30-hdmi",
    dcn30_hdmi_freesync_timing_packet_and_metadata_share_one_live_stream
);

/// 1280x720 CEA geometry at 371.25 MHz (5x 720p60): a scrambled stream
/// whose surface stays small enough for the model's VRAM.
const DTD_720P_371: [u8; 18] = [
    0x05, 0x91, 0x00, 0x72, 0x51, 0xd0, 0x1e, 0x20, 0x6e, 0x28, 0x55, 0x00, 0, 0, 0, 0, 0, 0x1e,
];

fn dcn30_hdmi_odm_stream_halves_otg_pixel_clock() -> TestResult {
    let vram = Vram::new(8 << 20);
    let e = edid(DTD_720P_371, &[vsdb(0, 68), hf_vsdb(120, 0x88)]);
    // DISPCLK capped at 350 MHz: DML30 needs both pipes for 371.25 MHz.
    let mut lit = match light_with(e, 8, &vram, |b| b.display_cap(350)) {
        Ok(l) => l,
        Err(why) => return TestResult::Fail(why),
    };
    let p = lit.pipe;
    let marker = |slot: u32, i: u32| lit.bench.get(MARK + 16 * slot + i);
    let Some([(left, 0, 640), (5, 640, 640)]) = lit.pipeline.odm_pipes() else {
        return TestResult::Fail("no ODM 2:1 slices under a 350 MHz DISPCLK cap");
    };
    if u32::from(left) != p {
        return TestResult::Fail("ODM master is not the route's pipe");
    }
    // get_pixel_clock_parameters halves the PLL target for the OTG's two
    // pixels per clock; the transmitter keeps the character rate.
    if marker(m::SLOT_PIXEL_CLOCK, 0) != 1_856_250 {
        return TestResult::Fail("SetPixelClock not at the halved OTG rate");
    }
    if marker(m::SLOT_TRANSMITTER, 1) != 37_125 {
        return TestResult::Fail("transmitter not at the TMDS character rate");
    }
    // optc3_set_odm_combine survives the HDMI format stages: both OPPs as
    // segments, 640-wide, H timing divided by two.
    if lit.bench.get(d2(0x1acb + p * 0x10)) != 1 | p << 8 | 5 << 12
        || lit.bench.get(d2(0x1ace + p * 0x10)) & 0x1fff != 640
        || lit.bench.get(d2(0x1b2e + p * 0x80)) & 0x3 != 1
    {
        return TestResult::Fail("ODM combine lost after HDMI format");
    }
    // The right half: HUBP 5 on the master's VTG from x 640, OPP 5 at the
    // slice size, MPCC 5 into OPP 5.
    if (lit.bench.get(d2(0x5f3 + 5 * 0xdc)) >> 4) & 0xf != p
        || lit.bench.get(d2(0x5e9 + 5 * 0xdc)) != 640
        || lit.bench.get(d2(0x1856 + 5 * 0x5a)) != 720 | 640 << 16
        || lit.bench.get(d2(0x1856 + p * 0x5a)) != 720 | 640 << 16
        || lit.bench.get(d3(0x580 + 5 * 4)) & 0xf != 5
    {
        return TestResult::Fail("ODM slice front end");
    }
    // opp_program_fmt and the output CSC on both ODM OPPs.
    let fmt = |pipe: u32, reg: u32| lit.bench.get(d2(reg + pipe * 0x5a));
    let csc = |pipe: u32, reg: u32| lit.bench.get(d3(reg + pipe * 0xd));
    if fmt(p, 0x1841) != fmt(5, 0x1841)
        || fmt(p, 0x1845) != fmt(5, 0x1845)
        || csc(p, 0x599) != csc(5, 0x599)
        || csc(p, 0x59a) != csc(5, 0x59a)
        || csc(5, 0x599) != 1
    {
        return TestResult::Fail("slice OPP format differs from the master's");
    }
    if let Err(why) = stop(&mut lit) {
        return TestResult::Fail(why);
    }
    // optc3_set_odm_bypass after the OTG stops.
    if lit.bench.get(d2(0x1acb + p * 0x10)) & 0x3 != 0
        || lit.bench.get(d2(0x1b2e + p * 0x80)) & 0x3 != 0
    {
        return TestResult::Fail("ODM bypass not restored on stop");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/dcn30-hdmi",
    dcn30_hdmi_odm_stream_halves_otg_pixel_clock
);

fn dcn30_hdmi_above_340mhz_stays_on_one_pipe_when_dispclk_allows() -> TestResult {
    // Working Linux lights this board's 533.25 MHz 4K60 on one OTG and OPP
    // at the full pixel clock (its two HUBPs are an MPC split): above
    // 340 MHz alone is no reason to divide the OTG.
    let vram = Vram::new(8 << 20);
    let e = edid(DTD_720P_371, &[vsdb(0, 68), hf_vsdb(120, 0x88)]);
    let mut lit = match light(e, 8, &vram) {
        Ok(l) => l,
        Err(why) => return TestResult::Fail(why),
    };
    if lit.pipeline.odm_pipes().is_some()
        || lit.bench.get(MARK + 16 * m::SLOT_PIXEL_CLOCK) != 3_712_500
    {
        return TestResult::Fail("a stream one pipe carries was split");
    }
    if let Err(why) = stop(&mut lit) {
        return TestResult::Fail(why);
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/dcn30-hdmi",
    dcn30_hdmi_above_340mhz_stays_on_one_pipe_when_dispclk_allows
);
