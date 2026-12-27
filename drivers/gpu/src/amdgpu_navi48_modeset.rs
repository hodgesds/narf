// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Orchestrated native Navi48 modeset on legacy DP SST and TMDS HDMI
//! connectors: one display (the first answering DisplayPort sink, else the
//! first HDMI sink), or every lightable sink as one configuration of up to
//! four displays, each on the head pipe and encoders it acquires as DC
//! acquires them. Each sink takes its EDID preferred
//! (or a requested) mode; the configuration is admitted jointly, its clocks
//! programmed once, then each display runs the retained owners' preparations
//! in their dependency order in its own records and its uploaded surface is
//! made visible. Inherited (GOP) consumers must already be retired; the
//! clock owners refuse otherwise.
use super::*;
use crate::amdgpu_dcn401_dml as dml;
pub use crate::amdgpu_dcn401_resource::{StreamEncoders, StreamOutput};
use crate::amdgpu_dml::Timing;
use crate::dp_link_training::LinkRate;

#[path = "amdgpu_navi48_sst.rs"]
mod sst;
pub use sst::SstOutput;
#[path = "amdgpu_navi48_planes.rs"]
mod planes;
pub use planes::{FirstFrames, PlanesChange};
#[path = "amdgpu_navi48_pipes.rs"]
mod pipes;
pub use pipes::{
    beside_pipes, dc_state, display_pipes, head_pipes, light_pipes, live_pipes, plan_pipes,
    StreamPipes,
};

/// The DIO stream and pipe are independent of the PHY; the first native
/// scanout uses one index for both.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ModesetError {
    /// No routed DP connector answered with DPCD and an EDID preferred mode,
    /// and no HDMI connector with an HDMI (not DVI) sink.
    NoSink,
    /// The preferred mode cannot be carried by the sink's maximum link.
    Link,
    Boot(Error),
    /// The sink's SCDC could not be configured for a scrambled mode.
    Scdc(crate::amdgpu_ddc_navi48::Error),
    Clocks(clocks::Error),
    PipeClocks(dccg::Error),
    Display(otg::Error),
    /// The port's MST branch or a payload on its link failed.
    Mst(super::MstFailure),
    /// Every 8b/10b setting carrying the selected stream (its DSC/PPS
    /// unchanged) was refused, and training proved a lower verified link
    /// (Linux's dp_verify_link_cap). Selection must run again: the sink's
    /// caps are now bounded by that link, which may need new DSC geometry.
    LinkReduced,
}
impl From<super::MstFailure> for ModesetError {
    fn from(e: super::MstFailure) -> Self {
        match e {
            super::MstFailure::Display(e) => Self::Display(e),
            e => Self::Mst(e),
        }
    }
}
impl From<otg::Error> for ModesetError {
    fn from(e: otg::Error) -> Self {
        Self::Display(e)
    }
}

/// A sink chosen for the first native scanout.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Selection {
    /// Index into `display_paths()`, the `port` of every DP operation.
    pub port: usize,
    pub timing: Timing,
    /// DP link settings; unused (zero lanes) for HDMI.
    pub lanes: u8,
    pub rate: DpRate,
    /// The DP sink's usable links; `DpCaps::NONE` for HDMI, with the HF DSC
    /// decoder (`DscSinkCaps::from_hdmi`) of a compressed FRL stream.
    pub caps: DpCaps,
    /// The sink's base EDID block, reported to DRM verbatim.
    pub edid: [u8; 128],
    /// An HDMI sink (TMDS or FRL) rather than DP.
    pub hdmi: bool,
    /// Requested DRM connector format; explicit formats never fall back.
    pub color_format: crate::amdgpu_hdr::ColorFormat,
    /// The HDMI sink declared SCDC (HF-VSDB/HF-SCDB SCDC_Present).
    pub scdc: bool,
    /// Output depth: for DP SST the deepest depth up to the sink's EDID bpc
    /// and `max_bpc` a link carries, uncompressed or compressed
    /// (`dp_sst_stream`; a compressed stream's `DscConfig::bpc`); for MST
    /// the deepest the port and the link's fairness search take when the
    /// link has a DSC decoder, else 8; for HDMI the deepest the sink, the
    /// link capacity and the requested maximum allow.
    pub depth: otg::ColorDepth,
    /// The sink's audio; FRL retains only supported LPCM modes.
    pub audio: Option<otg::AudioInfo>,
    /// The HDMI AVI InfoFrame's VIC, aspect and range for this timing.
    pub avi: otg::Avi,
    /// Limited-range RGB output (COLOR_SPACE_SRGB_LIMITED).
    pub limited: bool,
    /// Actual RGB/YCbCr HDMI output encoding; DP remains RGB.
    pub encoding: crate::amdgpu_hdr::PixelEncoding,
    /// HDMI over FRL at this rate rather than TMDS.
    pub frl: Option<FrlRate>,
    /// HDMI decoder/depth/subsampling caps and verified raw FRL cap, retained
    /// so final admission can retry shallower uncompressed link candidates.
    pub frl_caps: Option<(HdmiCaps, FrlRate)>,
    /// DP compressed by the pipe's DSC on this link.
    pub dsc: Option<crate::amdgpu_dsc::DscConfig>,
    /// A stream to a device behind the port's MST branch, on the port's
    /// 8b/10b MST link.
    pub mst: Option<MstStream>,
    /// The sink's FreeSync range (amdgpu_dm_update_freesync_caps): DP SST
    /// sinks only; None when the sink is not VRR-capable.
    pub vrr: Option<crate::amdgpu_freesync::VrrRange>,
    /// The primary plane's surface format: what DRM's framebuffer on the
    /// display's CRTC holds (`plane_format`), XRGB8888 by default.
    pub format: otg::SurfaceFormat,
    /// DRM's "Colorspace" on the display's connector (a
    /// DRM_MODE_COLORIMETRY_*, `output_color`), Default by default.
    pub colorspace: u32,
    /// DRM's HDR_OUTPUT_METADATA on the display's connector: the stream
    /// sends the HDR InfoFrame (HDMI) or SDP (DP).
    pub hdr: Option<crate::amdgpu_hdr::HdrOutputMetadata>,
    /// A DP sink that takes colorimetry in the VSC SDP
    /// (use_vsc_sdp_for_colorimetry: DPCD 1.4 and DPRX feature bit 3).
    pub vsc_colorimetry: bool,
    /// DRM's planes on the display's CRTC beyond a full-frame unscaled
    /// primary (`plane_setup`): the primary's placement and the overlays.
    pub planes: PlaneSetup,
}

/// Where one plane shows, as DRM's plane state hands it to DC
/// (amdgpu_dm_plane_fill_dc_scaling_info): its source rectangle (whose
/// size is the plane's surface; the presenter copies the framebuffer's
/// source rectangle into it) and its CRTC rectangle, with the plane's
/// rotation and blending (amdgpu_dm_plane_fill_blending_from_plane_state).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PlaneGeometry {
    pub src_x: u32,
    pub src_y: u32,
    pub width: u32,
    pub height: u32,
    pub dst: crate::amdgpu_dcn401_spl::Rect,
    pub rotation: crate::amdgpu_dcn401_spl::Rotation,
    pub blend: otg::Blend,
    /// The framebuffer's tiling, DCC and YCbCr color space.
    pub surface: otg::PlaneSurface,
    /// The framebuffer's size: a tiled, 4:2:0 or client plane stages its
    /// whole framebuffer (`whole_framebuffer`) and scans the source
    /// rectangle out of it, as DC scans a framebuffer's viewport.
    pub fb_size: (u32, u32),
    /// The framebuffer is an amdgpu GEM buffer scanned out in place (a
    /// client framebuffer), not a dumb buffer the presenter copies.
    pub client: bool,
}
impl PlaneGeometry {
    /// Whether the plane's surface is its whole framebuffer: a tiled or
    /// 4:2:0 one, which cannot be cropped by copying rows, and a client
    /// framebuffer of any layout, which DC fetches from its start with the
    /// source rectangle in the viewport (amdgpu_dm_plane_fill_plane_buffer_
    /// attributes: the buffer's address plus offsets[0], the framebuffer's
    /// size, and fill_dc_scaling_info's src_rect), so a crop at any byte
    /// shows. A linear RGB dumb plane's surface is its source rectangle,
    /// which the presenter copies.
    pub fn whole_framebuffer(&self, format: otg::SurfaceFormat) -> bool {
        self.client || format.is_video() || self.surface.tiling != otg::Tiling::LINEAR
    }
}

/// One overlay plane DRM enabled on a display.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OverlayPlane {
    pub geometry: PlaneGeometry,
    pub format: otg::SurfaceFormat,
    /// Its normalized zpos is below the primary's.
    pub underlay: bool,
    /// The DRM plane's id (0: none known): a seamless plane change keeps a
    /// plane on its pipes across commits by it.
    pub plane: u32,
}

/// One non-cursor plane's committed DRM state as amdgpu_dm's
/// should_reset_plane compares it: the source and destination sizes (not
/// positions), rotation, "pixel blend mode", "alpha", COLOR_RANGE and
/// COLOR_ENCODING, the framebuffer's format and modifier, and the
/// normalized zpos (drm_atomic_normalize_zpos).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DrmPlaneState {
    pub plane: u32,
    pub src_w: u32,
    pub src_h: u32,
    pub crtc_w: u32,
    pub crtc_h: u32,
    pub rotation: u8,
    pub blend: u8,
    pub alpha: u16,
    pub color_range: u8,
    pub color_encoding: u8,
    pub fourcc: u32,
    pub modifier: u64,
    pub normalized_zpos: u8,
}

/// A display's planes: the primary's placement (None: the whole
/// framebuffer unscaled at the mode's size, blended as its format's
/// default) and up to three overlays, bottom first, each on a free pipe.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PlaneSetup {
    pub primary: Option<PlaneGeometry>,
    pub overlays: [Option<OverlayPlane>; otg::MAX_OVERLAYS],
    /// The DRM plane states the setup was built from (the primary, then
    /// the overlays in the same order); all `None` for a setup not from a
    /// DRM commit (the console's, a legacy SETCRTC's).
    pub drm: [Option<DrmPlaneState>; 1 + otg::MAX_OVERLAYS],
}
impl PlaneSetup {
    /// The full-frame unscaled primary alone.
    pub const NONE: Self = Self {
        primary: None,
        overlays: [None; otg::MAX_OVERLAYS],
        drm: [None; 1 + otg::MAX_OVERLAYS],
    };
    pub fn overlay_count(&self) -> usize {
        self.overlays.iter().flatten().count()
    }
    /// The full-frame unscaled primary alone, whatever DRM plane states
    /// the setup records.
    pub fn is_full_frame(&self) -> bool {
        self.primary.is_none() && self.overlay_count() == 0
    }
}

/// One overlay plane's pipes: the pipe it is staged on, its stream's
/// further ODM segments' pipes, and on a stream in ODM bypass the pipes of
/// its further MPC slices.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PlanePipes {
    pub pipe: u8,
    pub odm: otg::SplitPipes,
    pub mpc: otg::SplitPipes,
}
impl PlanePipes {
    /// Every pipe the plane fetches on.
    pub fn all(&self) -> impl Iterator<Item = u8> {
        core::iter::once(self.pipe).chain(self.odm).chain(self.mpc)
    }
}

/// Each overlay's pipes, bottom first.
pub type OverlayPipes = [Option<PlanePipes>; otg::MAX_OVERLAYS];

/// The pipes one display lights on beyond its own: its stream's further
/// ODM segments, its primary's further MPC slices, and each overlay's
/// pipes.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DisplayPipes {
    pub odm: otg::SplitPipes,
    pub mpc: otg::SplitPipes,
    pub overlays: OverlayPipes,
    /// The encoders the stream's OTG master acquired on its output (all
    /// zero for a stream only admitted).
    pub encoders: StreamEncoders,
}
impl DisplayPipes {
    /// Every overlay pipe (all segments and slices), by bit.
    pub fn overlay_mask(&self) -> u8 {
        self.overlays
            .iter()
            .flatten()
            .flat_map(PlanePipes::all)
            .fold(0, |m, p| m | 1 << p)
    }
    /// Every pipe beyond the display's own, by bit.
    pub fn mask(&self) -> u8 {
        self.overlay_mask() | self.odm.mask() | self.mpc.mask()
    }
}

/// The surface requests of selection `s` lit on `pipe` with the further
/// pipes `pipes`: the primary, then each overlay on its pipes (pipe 0, and
/// stand-in segment pipes on an ODM stream, for an overlay without any:
/// DML and the checks do not depend on the pipe). Each plane's layout is
/// its source size at its CRTC rectangle on the stream; the unscaled
/// full-frame primary has none.
pub fn plane_requests(
    s: &Selection,
    pipe: u8,
    pipes: &DisplayPipes,
) -> (
    otg::SurfaceRequest,
    [Option<otg::SurfaceRequest>; otg::MAX_OVERLAYS],
) {
    stream_planes(
        &s.timing,
        s.encoding.is_420(),
        s.format,
        &s.planes,
        (pipe, pipes.odm, pipes.mpc),
        &pipes.overlays,
    )
}

/// `plane_requests` for planes `setup` (primary `format`) on a stream of
/// `timing`.
pub fn stream_planes(
    timing: &Timing,
    ycbcr420: bool,
    format: otg::SurfaceFormat,
    setup: &PlaneSetup,
    (pipe, odm, mpc): (u8, otg::SplitPipes, otg::SplitPipes),
    overlays: &OverlayPipes,
) -> (
    otg::SurfaceRequest,
    [Option<otg::SurfaceRequest>; otg::MAX_OVERLAYS],
) {
    use crate::amdgpu_dcn401_spl::Rect;
    // A plane's surface: its source rectangle, or (tiled / 4:2:0) its whole
    // framebuffer with the source rectangle placed in it.
    let request = |g: &PlaneGeometry, format: otg::SurfaceFormat, (p, q, m), underlay| {
        let whole = g.whole_framebuffer(format);
        let (x, y) = if whole { (g.src_x, g.src_y) } else { (0, 0) };
        let (width, height) = if whole {
            g.fb_size
        } else {
            (g.width, g.height)
        };
        otg::SurfaceRequest {
            pipe: p,
            width,
            height,
            format,
            odm: q,
            mpc: m,
            plane: Some(otg::PlaneLayout {
                src: Rect::new(x as i32, y as i32, g.width as i32, g.height as i32),
                dst: g.dst,
                stream_width: timing.h_active,
                stream_height: timing.v_active,
                ycbcr420,
                rotation: g.rotation,
                blend: g.blend,
                underlay,
            }),
            surface: g.surface,
        }
    };
    let primary = match &setup.primary {
        Some(g) => request(g, format, (pipe, odm, mpc), false),
        None => otg::SurfaceRequest {
            pipe,
            width: timing.h_active,
            height: timing.v_active,
            format,
            odm,
            mpc,
            plane: None,
            surface: otg::PlaneSurface::LINEAR,
        },
    };
    // Stand-in pipes 1.. for an overlay's segments beside stand-in pipe 0.
    let stand_in = PlanePipes {
        pipe: 0,
        odm: otg::SplitPipes::new(&[1, 2, 3][..odm.len()]).unwrap_or_default(),
        mpc: otg::SplitPipes::NONE,
    };
    let mut out = [None; otg::MAX_OVERLAYS];
    for ((slot, o), pipes) in out.iter_mut().zip(&setup.overlays).zip(overlays) {
        let Some(o) = o else { continue };
        let p = pipes.unwrap_or(stand_in);
        *slot = Some(request(
            &o.geometry,
            o.format,
            (p.pipe, p.odm, p.mpc),
            o.underlay,
        ));
    }
    (primary, out)
}

/// A selection's stream on an MST link: its end device and VC payload.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MstStream {
    pub sink: crate::dp_mst_mgr::Sink,
    pub pbn: u16,
    pub slots: u8,
    /// The depth `pbn` was sized for: an uncompressed stream on a link
    /// without DSC decoders reserves drm_dp_calc_pbn_mode at
    /// `requested_depth_bpc` (dm_encoder_helper_atomic_check), every other
    /// stream at its own depth (the fairness search's PBN).
    pub pbn_bpc: u8,
    /// DP_MSE_RATE X.Y (`otg::vc_rate`), from the stream's own depth.
    pub rate: (u32, u32),
    /// A compressed stream's decoder: where DP_DSC_ENABLE goes.
    pub dsc: Option<super::mst::MstDsc>,
    /// Owned downstream converter snapshot, including raw-only streams.
    pub pcon: Option<super::mst::Pcon>,
}

/// The sink's audio description as amdgpu_dm_fill_audio_info builds it from
/// the EDID: vendor and product codes, the 0xFC monitor name (up to 13
/// characters, ended by LF), all Short Audio Descriptors when the CTA
/// revision is at least 3, the first 3-byte Speaker Allocation block (else
/// FL/FR + FC), and the HDMI VSDB progressive latencies. None when the sink
/// declares no audio mode: Linux then assigns no audio endpoint.
pub fn sink_audio_info(edid: &[u8]) -> Option<otg::AudioInfo> {
    use narf_edid::cta861::{CtaExtension, DataBlock};
    let base = edid.get(..128)?;
    let mut info = otg::AudioInfo {
        manufacturer_id: u16::from_le_bytes([base[8], base[9]]),
        product_id: u16::from_le_bytes([base[10], base[11]]),
        name: [0; 18],
        speakers: 5,
        modes: [otg::AudioMode::default(); 16],
        mode_count: 0,
        video_latency: 0,
        audio_latency: 0,
    };
    for d in base[54..126].chunks_exact(18) {
        if d[..5] == [0, 0, 0, 0xfc, 0] {
            info.name = [0; 18];
            for (i, &c) in d[5..18].iter().enumerate() {
                if c == 0x0a {
                    break;
                }
                info.name[i] = c;
            }
        }
    }
    let mut speakers = None;
    for block in edid.chunks_exact(128).skip(1) {
        let Ok(cta) = CtaExtension::parse(block) else {
            continue;
        };
        for db in &cta.data_blocks {
            match db {
                DataBlock::Audio(sads) if cta.revision >= 3 => {
                    for sad in sads {
                        if usize::from(info.mode_count) < info.modes.len() {
                            info.modes[usize::from(info.mode_count)] = otg::AudioMode {
                                format: sad.format,
                                channels: sad.max_channels,
                                rates: sad.sample_rates & 0x7f,
                                byte2: sad.format_dep,
                            };
                            info.mode_count += 1;
                        }
                    }
                }
                DataBlock::Speaker(alloc) if speakers.is_none() => speakers = Some(alloc.0),
                DataBlock::Vendor(v) if v.is_hdmi_licensing() => {
                    // HDMI VSDB byte 8 bit 7: progressive latencies follow.
                    if v.payload.len() >= 9 && v.payload[7] & 0x80 != 0 {
                        info.video_latency = v.payload[8];
                        info.audio_latency = v.payload.get(9).copied().unwrap_or(0);
                    }
                }
                _ => {}
            }
        }
    }
    if let Some(s) = speakers {
        info.speakers = s;
    }
    (info.mode_count > 0).then_some(info)
}

/// HDMI FRL, off by default as amdgpu keeps it (dcfeaturemask's
/// DC_FRL_MASK, 0x400): only then does a sink's Max_FRL_Rate count.
static FRL: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

/// Allow HDMI FRL (`amdgpu.dcfeaturemask` bit 0x400).
pub fn set_frl(enabled: bool) {
    FRL.store(enabled, core::sync::atomic::Ordering::Relaxed);
}

pub fn frl_enabled() -> bool {
    FRL.load(core::sync::atomic::Ordering::Relaxed)
}

/// An HDMI FRL link: Linux's hdmi_frl_link_rate, the SCDC FRL_Rate code.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct FrlRate(u8);
impl FrlRate {
    /// The code, 1 (3 lanes x 3G) to 6 (4 lanes x 12G).
    pub fn new(code: u8) -> Option<Self> {
        (1..=6).contains(&code).then_some(Self(code))
    }
    pub fn code(self) -> u8 {
        self.0
    }
    /// Three lanes below 4 x 6G.
    pub fn lanes(self) -> u8 {
        if self.0 < 3 {
            3
        } else {
            4
        }
    }
    pub fn gbps(self) -> u8 {
        [3, 6, 6, 8, 10, 12][usize::from(self.0 - 1)]
    }
    /// The FRL character clock per lane, kHz (Gbps / 18 bits x 1e6).
    pub fn character_khz(self) -> u32 {
        [166_667, 333_333, 333_333, 444_444, 555_555, 666_667][usize::from(self.0 - 1)]
    }
    /// frl_link_bandwidth_kbps: lanes x the raw rate.
    pub fn kbps(self) -> u64 {
        u64::from(self.lanes()) * u64::from(self.gbps()) * 1_000_000
    }
}

/// hdmi_frl_retrieve_link_cap on DCN401: the encoder's 4 x 12G (forced on
/// while the VBIOS cannot say) bounded by the sink's Max_FRL_Rate; none
/// with FRL disabled or no SCDC.
pub fn frl_cap(caps: HdmiCaps) -> Option<FrlRate> {
    if !frl_enabled() || !caps.scdc {
        return None;
    }
    FrlRate::new(caps.max_frl_rate.min(6))
}

/// get_audio_check of the sink's audio modes with the timing's layout
/// (hpo_enc3_validate_hdmi_frl_output): audio sample packets, or 3D/HBR
/// packets above 192 kHz; layout 1 for more than two channels above 576
/// lines. A sink without audio still reserves ACR bandwidth.
pub fn frl_audio(audio: Option<otg::AudioInfo>, v_active: u32) -> crate::amdgpu_frl_cap::FrlAudio {
    const RATES: [u32; 7] = [32_000, 44_100, 48_000, 88_200, 96_000, 176_400, 192_000];
    let (mut rate, mut channels) = (0, 0);
    if let Some(info) = audio {
        for m in &info.modes[..usize::from(info.mode_count.min(16))] {
            let best = (0..7).rev().find(|&i| m.rates & 1 << i != 0);
            rate = rate.max(best.map_or(0, |i| RATES[i]));
            channels = channels.max(m.channels);
        }
    }
    crate::amdgpu_frl_cap::FrlAudio {
        packet_type: if rate > 192_000 { 9 } else { 2 },
        max_rate_hz: rate,
        layout: u8::from(channels > 2 && v_active > 576),
    }
}

/// frl_validate_mode_timing for RGB or YCbCr 4:2:0 at `bpc`: the stream within the raw
/// link rate, and Linux's capacity check passing.
pub fn frl_carries(
    t: &Timing,
    bpc: u8,
    ycbcr420: bool,
    rate: FrlRate,
    audio: crate::amdgpu_frl_cap::FrlAudio,
) -> Option<crate::amdgpu_frl_cap::FrlCap> {
    frl_carries_in(
        t,
        bpc,
        crate::amdgpu_hdr::PixelEncoding::from_420(ycbcr420),
        rate,
        audio,
    )
}

pub fn frl_carries_in(
    t: &Timing,
    bpc: u8,
    encoding: crate::amdgpu_hdr::PixelEncoding,
    rate: FrlRate,
    audio: crate::amdgpu_frl_cap::FrlAudio,
) -> Option<crate::amdgpu_frl_cap::FrlCap> {
    use crate::amdgpu_frl_cap::{frl_cap_check, FrlCap, FrlCapInput, FrlEncoding};
    let h_blank = t.h_total.checked_sub(t.h_active)?;
    if !matches!(bpc, 8 | 10 | 12)
        || t.pixel_clock_khz == 0
        || t.h_active == 0
        || h_blank == 0
        || encoding.subsampled() && (t.h_active | h_blank) & 1 != 0
        || u64::from(t.pixel_clock_khz) * u64::from(bpc) * if encoding.is_422() { 2 } else { 3 }
            > rate.kbps() * if encoding.is_420() { 2 } else { 1 }
    {
        return None;
    }
    let check = frl_cap_check(&FrlCapInput {
        lanes: rate.lanes(),
        gbps: rate.gbps(),
        pixel_clock_100hz: t.pixel_clock_khz.checked_mul(10)?,
        h_active: t.h_active,
        h_blank,
        bpc,
        encoding: match encoding {
            crate::amdgpu_hdr::PixelEncoding::Ycbcr420 => FrlEncoding::Ycbcr420,
            crate::amdgpu_hdr::PixelEncoding::Ycbcr422 => FrlEncoding::Ycbcr422,
            _ => FrlEncoding::Rgb444,
        },
        audio,
        dsc: None,
    });
    matches!(check, FrlCap::Ok { .. }).then_some(check)
}

/// A compressed HDMI FRL stream: its DSC configuration and VICs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FrlDscStream {
    pub cfg: crate::amdgpu_dsc::DscConfig,
    pub vic: crate::amdgpu_dsc::Vic,
}
impl FrlDscStream {
    /// A selection's compressed FRL stream.
    pub fn of(s: &Selection) -> Option<Self> {
        let cfg = s.dsc.filter(|c| c.frl.is_some())?;
        s.frl?;
        Some(Self {
            cfg,
            vic: crate::amdgpu_dsc::Vic {
                cta: s.avi.vic,
                hdmi: s.avi.hdmi_vic,
            },
        })
    }
}

/// frl_validate_mode_timing for a DSC stream (RGB at `cfg.bpc`): Linux's
/// compressed capacity check (hpo_enc3_validate_hdmi_frl_output) with no
/// raw bandwidth bound, at the sink's DSC_Max_FRL_Rate when `rate` is
/// faster.
pub fn frl_dsc_carries(
    t: &Timing,
    dsc: FrlDscStream,
    rate: FrlRate,
    audio: crate::amdgpu_frl_cap::FrlAudio,
) -> Option<crate::amdgpu_frl_cap::FrlCap> {
    use crate::amdgpu_frl_cap::{frl_cap_check, FrlCap, FrlCapInput, FrlDsc, FrlEncoding};
    let link = dsc.cfg.frl?;
    let h_blank = t.h_total.checked_sub(t.h_active)?;
    if t.pixel_clock_khz == 0 || t.h_active == 0 || h_blank == 0 || dsc.cfg.slices_h == 0 {
        return None;
    }
    let checked = if rate.code() > link.max_rate {
        FrlRate::new(link.max_rate)?
    } else {
        rate
    };
    let check = frl_cap_check(&FrlCapInput {
        lanes: checked.lanes(),
        gbps: checked.gbps(),
        pixel_clock_100hz: t.pixel_clock_khz.checked_mul(10)?,
        h_active: t.h_active,
        h_blank,
        // The compressed check reads no depth; the stream's, as Linux
        // passes it.
        bpc: dsc.cfg.bpc,
        encoding: FrlEncoding::Rgb444,
        audio,
        dsc: Some(FrlDsc {
            slices: dsc.cfg.slices_h,
            slice_width: t.h_active.div_ceil(dsc.cfg.slices_h),
            bpp_x16: dsc.cfg.bpp_x16,
            vic: dsc.vic.cta_equivalent(),
            all_bpp: link.all_bpp,
        }),
    });
    matches!(check, FrlCap::Ok { .. }).then_some(check)
}

/// hdmi_frl_decide_link_settings for a DSC stream: validated at the cap,
/// then the lowest rate code from 3 x 3G up that carries it.
pub fn frl_dsc_link(
    t: &Timing,
    dsc: FrlDscStream,
    cap: FrlRate,
    audio: crate::amdgpu_frl_cap::FrlAudio,
) -> Option<FrlRate> {
    frl_dsc_carries(t, dsc, cap, audio)?;
    (1..=cap.code())
        .filter_map(FrlRate::new)
        .find(|&r| frl_dsc_carries(t, dsc, r, audio).is_some())
}

/// What the HPO FRL stream encoder takes for a stream on `rate`: packets
/// per line, borrow mode and HCactive/HCblank. Uncompressed, Linux's
/// capacity check's (no tribyte targets); compressed, its compressed check
/// with the borrow mode update_borrow_mode_from_dsc_padding gives `rate`.
pub fn frl_video_params(
    t: &Timing,
    bpc: u8,
    ycbcr420: bool,
    dsc: Option<FrlDscStream>,
    rate: FrlRate,
    audio: crate::amdgpu_frl_cap::FrlAudio,
) -> Option<(u8, crate::amdgpu_frl_cap::FrlBorrow, u16, u16)> {
    frl_video_params_in(
        t,
        bpc,
        crate::amdgpu_hdr::PixelEncoding::from_420(ycbcr420),
        dsc,
        rate,
        audio,
    )
}

pub fn frl_video_params_in(
    t: &Timing,
    bpc: u8,
    encoding: crate::amdgpu_hdr::PixelEncoding,
    dsc: Option<FrlDscStream>,
    rate: FrlRate,
    audio: crate::amdgpu_frl_cap::FrlAudio,
) -> Option<(u8, crate::amdgpu_frl_cap::FrlBorrow, u16, u16)> {
    use crate::amdgpu_frl_cap::{dsc_borrow, FrlCap};
    let check = match dsc {
        Some(d) if encoding.is_rgb() => frl_dsc_carries(t, d, rate, audio)?,
        Some(_) => return None,
        None => frl_carries_in(t, bpc, encoding, rate, audio)?,
    };
    let FrlCap::Ok {
        audio_packets_line,
        mut borrow,
        hc_active,
        hc_blank,
    } = check
    else {
        return None;
    };
    if dsc.is_some() {
        borrow = dsc_borrow(
            t.pixel_clock_khz * 10,
            t.h_active,
            t.h_total - t.h_active,
            hc_active,
            hc_blank,
            rate.lanes(),
            rate.gbps(),
        );
    }
    Some((
        u8::try_from(audio_packets_line).ok()?,
        borrow,
        u16::try_from(hc_active).ok()?,
        u16::try_from(hc_blank).ok()?,
    ))
}

/// The DSC view of an RGB HDMI FRL stream at `bpc`.
fn frl_dsc_timing(t: &Timing, bpc: u8) -> crate::amdgpu_dsc::DscTiming {
    dsc_timing(t, bpc)
}

/// update_dsc_caps for an HDMI FRL sink: its HF DSC decoder
/// (dc_dsc_parse_dsc_edid) only with FRL and a DSC_Max_FRL_Rate.
pub fn frl_dsc_caps(caps: HdmiCaps) -> Option<(crate::amdgpu_dsc::DscSinkCaps, u8)> {
    let dsc = caps.dsc?;
    (frl_cap(caps).is_some() && dsc.max_frl_rate > 0).then(|| {
        (
            crate::amdgpu_dsc::DscSinkCaps::from_hdmi(&dsc),
            dsc.max_frl_rate,
        )
    })
}

/// amdgpu_dm's HDMI FRL DSC policy for an RGB stream at `bpc` the verified
/// FRL link `cap` cannot carry raw: dc_dsc_compute_config at the sink's DSC
/// rate (`frl_dsc_caps`; the HF-VSDB's DSC_10bpc/DSC_12bpc decide the
/// deeper inputs), as a provisional link candidate, then
/// the link for the compressed stream (`frl_dsc_link`).
#[allow(clippy::too_many_arguments)]
pub fn frl_dsc(
    t: &Timing,
    sink: &crate::amdgpu_dsc::DscSinkCaps,
    max_rate: u8,
    cap: FrlRate,
    audio: crate::amdgpu_frl_cap::FrlAudio,
    max_dispclk_khz: u32,
    vic: crate::amdgpu_dsc::Vic,
    bpc: u8,
) -> Option<(FrlRate, crate::amdgpu_dsc::DscConfig)> {
    let cfg = crate::amdgpu_dsc::compute_frl_config(
        sink,
        max_dispclk_khz,
        max_rate,
        &frl_dsc_timing(t, bpc),
        vic,
    )?;
    let rate = frl_dsc_link(t, FrlDscStream { cfg, vic }, cap, audio)?;
    Some((rate, cfg))
}

/// hdmi_frl_decide_link_settings: the lowest rate code from 3 x 3G up
/// that carries the mode, provided the sink's cap does (Linux validates the
/// mode at the cap, then searches upward).
pub fn frl_link(
    t: &Timing,
    bpc: u8,
    ycbcr420: bool,
    cap: FrlRate,
    audio: crate::amdgpu_frl_cap::FrlAudio,
) -> Option<FrlRate> {
    frl_link_in(
        t,
        bpc,
        crate::amdgpu_hdr::PixelEncoding::from_420(ycbcr420),
        cap,
        audio,
    )
}

pub fn frl_link_in(
    t: &Timing,
    bpc: u8,
    encoding: crate::amdgpu_hdr::PixelEncoding,
    cap: FrlRate,
    audio: crate::amdgpu_frl_cap::FrlAudio,
) -> Option<FrlRate> {
    frl_carries_in(t, bpc, encoding, cap, audio)?;
    (1..=cap.code())
        .filter_map(FrlRate::new)
        .find(|&r| frl_carries_in(t, bpc, encoding, r, audio).is_some())
}

/// FRL training on a ColdBoot port: SCDC over native DDC, the HPO FRL
/// encoder's patterns and the transmitter's TxFFE through the display
/// owner.
pub struct FrlPort<'a> {
    pub boot: &'a mut ColdBoot,
    pub port: usize,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FrlPortError {
    Scdc(crate::amdgpu_ddc_navi48::Error),
    Display(otg::Error),
}
impl crate::amdgpu_frl_training::FrlTrainer for FrlPort<'_> {
    type Error = FrlPortError;
    async fn scdc_read(&mut self, offset: u8) -> Result<u8, FrlPortError> {
        self.boot
            .display_scdc_read(self.port, offset)
            .await
            .map_err(FrlPortError::Scdc)
    }
    async fn scdc_write(&mut self, offset: u8, value: u8) -> Result<(), FrlPortError> {
        self.boot
            .display_scdc_write(self.port, offset, value)
            .await
            .map_err(FrlPortError::Scdc)
    }
    fn pattern(&mut self, patterns: [u8; 4]) -> Result<(), FrlPortError> {
        // SAFETY: the FRL link this trainer drives is the port's own.
        unsafe { self.boot.display_frl_pattern(self.port, patterns) }.map_err(FrlPortError::Display)
    }
    async fn ffe(&mut self, lane_set: u8) -> Result<(), FrlPortError> {
        // SAFETY: as for `pattern`.
        unsafe { self.boot.display_frl_ffe(self.port, lane_set).await }
            .map_err(FrlPortError::Display)
    }
    async fn delay(&mut self, us: u64) {
        narf_time::SleepUntil::new(narf_time::Deadline::after_us(us).as_instant()).await;
    }
}
impl crate::amdgpu_frl_training::FrlStatusIo for FrlPort<'_> {
    fn current_ffe(&mut self) -> Result<u8, FrlPortError> {
        self.boot
            .display_frl_current_ffe(self.port)
            .map_err(FrlPortError::Display)
    }
}
impl From<FrlPortError> for ModesetError {
    fn from(e: FrlPortError) -> Self {
        match e {
            FrlPortError::Scdc(e) => ModesetError::Scdc(e),
            FrlPortError::Display(e) => ModesetError::Display(e),
        }
    }
}

/// Highest output depth modesets may pick, like DRM's max_requested_bpc,
/// which amdgpu_dm_connector_init_helper sets to 16 when it attaches "max
/// bpc" (8..16; the 8 in amdgpu_dm_connector_funcs_reset is overwritten at
/// init). The stream still takes the deepest depth the link carries.
/// Lowered by `amdgpu.max_bpc`.
static MAX_BPC: core::sync::atomic::AtomicU8 = core::sync::atomic::AtomicU8::new(16);
/// Set the highest output depth (8, 10, 12 or 16; others leave it unchanged).
pub fn set_max_bpc(bpc: u8) {
    if matches!(bpc, 8 | 10 | 12 | 16) {
        MAX_BPC.store(bpc, core::sync::atomic::Ordering::Relaxed);
    }
}
pub fn max_bpc() -> u8 {
    MAX_BPC.load(core::sync::atomic::Ordering::Relaxed)
}

/// The "max bpc" range drm_connector_attach_max_bpc_property(connector, 8,
/// 16) gives every amdgpu_dm connector, and its initial value (the
/// connector state's max_requested_bpc).
pub const MIN_REQUESTED_BPC: u8 = 8;
pub const MAX_REQUESTED_BPC: u8 = 16;
/// Board ports and MST end devices per port the per-connector table holds.
const REQUESTED_PORTS: usize = 8;
const REQUESTED_SLOTS: usize = super::mst::MST_OUTPUTS;
/// DRM's per-connector "max bpc" (max_requested_bpc) for the next
/// selection: `[port][0]` board port `port`'s connector, `[port][1 + slot]`
/// its MST end device `slot`'s (`MstLink::outputs`).
static REQUESTED_BPC: [[core::sync::atomic::AtomicU8; 1 + REQUESTED_SLOTS]; REQUESTED_PORTS] = [const {
    [const { core::sync::atomic::AtomicU8::new(MAX_REQUESTED_BPC) }; 1 + REQUESTED_SLOTS]
};
    REQUESTED_PORTS];
fn requested_slot(
    port: usize,
    mst_slot: Option<u8>,
) -> Option<&'static core::sync::atomic::AtomicU8> {
    let column = mst_slot.map_or(Some(0), |s| {
        (usize::from(s) < REQUESTED_SLOTS).then_some(1 + usize::from(s))
    })?;
    REQUESTED_BPC.get(port)?.get(column)
}
/// Record connector (`port`, `mst_slot`)'s "max bpc" for later selections
/// (values outside 8..=16, which DRM refuses, are ignored).
pub fn set_requested_bpc(port: usize, mst_slot: Option<u8>, bpc: u8) {
    if let Some(slot) = requested_slot(port, mst_slot)
        .filter(|_| (MIN_REQUESTED_BPC..=MAX_REQUESTED_BPC).contains(&bpc))
    {
        slot.store(bpc, core::sync::atomic::Ordering::Relaxed);
    }
}
/// Connector (`port`, `mst_slot`)'s "max bpc" (16 until DRM sets one).
pub fn requested_bpc(port: usize, mst_slot: Option<u8>) -> u8 {
    requested_slot(port, mst_slot).map_or(MAX_REQUESTED_BPC, |slot| {
        slot.load(core::sync::atomic::Ordering::Relaxed)
    })
}
/// The deepest output depth a selection for connector (`port`,
/// `mst_slot`) may ask for: its max_requested_bpc, which amdgpu_dm caps
/// display_info.bpc with, within `amdgpu.max_bpc`.
pub fn connector_max_bpc(port: usize, mst_slot: Option<u8>) -> u8 {
    max_bpc().min(requested_bpc(port, mst_slot))
}

static REQUESTED_COLOR_FORMAT: [core::sync::atomic::AtomicU8; REQUESTED_PORTS] =
    [const { core::sync::atomic::AtomicU8::new(0) }; REQUESTED_PORTS];
pub fn set_requested_color_format(port: usize, format: crate::amdgpu_hdr::ColorFormat) {
    if let Some(slot) = REQUESTED_COLOR_FORMAT.get(port) {
        slot.store(format as u8, core::sync::atomic::Ordering::Relaxed);
    }
}
pub fn requested_color_format(port: usize) -> crate::amdgpu_hdr::ColorFormat {
    REQUESTED_COLOR_FORMAT
        .get(port)
        .and_then(|s| {
            crate::amdgpu_hdr::ColorFormat::from_linux(u64::from(
                s.load(core::sync::atomic::Ordering::Relaxed),
            ))
        })
        .unwrap_or_default()
}

/// DRM's "Broadcast RGB" connector property values.
pub const BROADCAST_RGB_AUTO: u8 = 0;
pub const BROADCAST_RGB_FULL: u8 = 1;
pub const BROADCAST_RGB_LIMITED: u8 = 2;
static BROADCAST_RGB: core::sync::atomic::AtomicU8 =
    core::sync::atomic::AtomicU8::new(BROADCAST_RGB_AUTO);
/// Set "Broadcast RGB" for later modesets (other values are ignored).
pub fn set_broadcast_rgb(value: u8) {
    if value <= BROADCAST_RGB_LIMITED {
        BROADCAST_RGB.store(value, core::sync::atomic::Ordering::Relaxed);
    }
}
pub fn broadcast_rgb() -> u8 {
    BROADCAST_RGB.load(core::sync::atomic::Ordering::Relaxed)
}

/// The surface format each CRTC's next lighting scans out, as an index
/// into `otg::SurfaceFormat::ALL` (0: XRGB8888).
static PLANE_FORMATS: [core::sync::atomic::AtomicU8; 4] =
    [const { core::sync::atomic::AtomicU8::new(0) }; 4];
/// Scan out `format` on CRTC `crtc` from its next lighting on (DRM's
/// framebuffer format on that CRTC). Other CRTCs are ignored.
pub fn set_plane_format(crtc: u8, format: otg::SurfaceFormat) {
    if let (Some(slot), Some(index)) = (
        PLANE_FORMATS.get(usize::from(crtc)),
        otg::SurfaceFormat::ALL.iter().position(|&f| f == format),
    ) {
        slot.store(index as u8, core::sync::atomic::Ordering::Relaxed);
    }
}
static OUTPUT_COLOR: [narf_lib::sync::SharedRegistryLock<(
    u32,
    Option<crate::amdgpu_hdr::HdrOutputMetadata>,
)>; 4] = [const { narf_lib::sync::SharedRegistryLock::new((0, None)) }; 4];
/// Light CRTC `crtc` with DRM's Colorspace `colorspace` and HDR metadata
/// `hdr` (its connector's) from its next lighting on.
pub fn set_output_color(
    crtc: u8,
    colorspace: u32,
    hdr: Option<crate::amdgpu_hdr::HdrOutputMetadata>,
) {
    if let Some(slot) = OUTPUT_COLOR.get(usize::from(crtc)) {
        *slot.lock() = (colorspace, hdr);
    }
}
/// The Colorspace and HDR metadata CRTC `crtc` lights with.
pub fn output_color(crtc: u8) -> (u32, Option<crate::amdgpu_hdr::HdrOutputMetadata>) {
    OUTPUT_COLOR
        .get(usize::from(crtc))
        .map_or((0, None), |slot| *slot.lock())
}
static PLANE_SETUPS: [narf_lib::sync::SharedRegistryLock<PlaneSetup>; 4] =
    [const { narf_lib::sync::SharedRegistryLock::new(PlaneSetup::NONE) }; 4];
/// Light CRTC `crtc` with DRM's planes `setup` from its next lighting on.
pub fn set_plane_setup(crtc: u8, setup: PlaneSetup) {
    if let Some(slot) = PLANE_SETUPS.get(usize::from(crtc)) {
        *slot.lock() = setup;
    }
}
/// The planes CRTC `crtc` lights with.
pub fn plane_setup(crtc: u8) -> PlaneSetup {
    PLANE_SETUPS
        .get(usize::from(crtc))
        .map_or(PlaneSetup::NONE, |slot| *slot.lock())
}
type CrtcColor = narf_lib::sync::SharedRegistryLock<Option<alloc::sync::Arc<otg::ColorProgram>>>;
static CRTC_COLORS: [CrtcColor; 4] = [const { narf_lib::sync::SharedRegistryLock::new(None) }; 4];
/// Light CRTC `crtc` with DRM's CRTC color `program` (its CTM and
/// GAMMA_LUT; None: bypass), on whichever head pipe its stream acquires.
pub fn set_crtc_color(crtc: u8, program: Option<alloc::sync::Arc<otg::ColorProgram>>) {
    if let Some(slot) = CRTC_COLORS.get(usize::from(crtc)) {
        *slot.lock() = program;
    }
}
/// The CRTC color CRTC `crtc` lights with.
pub fn crtc_color(crtc: u8) -> Option<alloc::sync::Arc<otg::ColorProgram>> {
    CRTC_COLORS
        .get(usize::from(crtc))
        .and_then(|slot| slot.lock().clone())
}
/// The surface format CRTC `crtc` lights with.
pub fn plane_format(crtc: u8) -> otg::SurfaceFormat {
    PLANE_FORMATS
        .get(usize::from(crtc))
        .map(|slot| slot.load(core::sync::atomic::Ordering::Relaxed))
        .and_then(|index| otg::SurfaceFormat::ALL.get(usize::from(index)).copied())
        .unwrap_or(otg::SurfaceFormat::Xrgb8888)
}
/// amdgpu_dm_get_output_color_space for RGB: COLOR_SPACE_SRGB_LIMITED only
/// when "Broadcast RGB" is Limited; Automatic outputs full range, as Linux
/// amdgpu does (it does not follow drm_default_rgb_quant_range).
pub fn limited_range(broadcast_rgb: u8) -> bool {
    broadcast_rgb == BROADCAST_RGB_LIMITED
}

/// A successful modeset, retained by both the caller and device owner for teardown.
///
/// A shared handle: the description is 7.5 KiB, and as a `Copy` value it was
/// copied into every frame and future that passed one along — four of them
/// made `Displays` 30 KiB, and the display monitor's future 109 KiB. Cloning
/// shares it; a change goes to a private copy (`DerefMut`, `Arc::make_mut`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Modeset(alloc::sync::Arc<ModesetData>);

impl Modeset {
    pub fn new(data: ModesetData) -> Self {
        Self(alloc::sync::Arc::new(data))
    }
    /// Built in place on the heap: a `ModesetData` built first and then
    /// moved in passes 7.5 KiB through the caller's frame.
    #[inline(never)]
    pub fn new_with(data: impl FnOnce() -> ModesetData) -> Self {
        let mut m = alloc::sync::Arc::<ModesetData>::new_uninit();
        alloc::sync::Arc::get_mut(&mut m)
            .expect("a new Arc is unique")
            .write(data());
        // SAFETY: initialized by the write above.
        Self(unsafe { m.assume_init() })
    }
}

impl core::ops::Deref for Modeset {
    type Target = ModesetData;
    fn deref(&self) -> &ModesetData {
        &self.0
    }
}

impl core::ops::DerefMut for Modeset {
    fn deref_mut(&mut self) -> &mut ModesetData {
        if alloc::sync::Arc::get_mut(&mut self.0).is_none() {
            unshare(&mut self.0);
        }
        alloc::sync::Arc::get_mut(&mut self.0).expect("a Modeset just unshared is unique")
    }
}

/// Give a shared `Modeset` its own copy before a change. Out of line: the
/// copy passes through a 7.5 KiB temporary, which inlined `Arc::make_mut`
/// put in the frame of every function that changes a field.
#[cold]
#[inline(never)]
fn unshare(data: &mut alloc::sync::Arc<ModesetData>) {
    *data = alloc::sync::Arc::new(ModesetData::clone(data));
}

/// What a [`Modeset`] describes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ModesetData {
    pub selection: Selection,
    /// The stream's OTG master: its head pipe (and display slot), acquired
    /// as DC acquires it, not the CRTC's index.
    pub pipe: u8,
    /// The KMS CRTC whose stream this is (amdgpu_dm's acrtc).
    pub crtc: u8,
    /// Its output and the encoders it acquired there, as DC acquires them
    /// (`amdgpu_dcn401_resource::DcState::map_stream_encoders`), not by
    /// pipe.
    pub output: StreamOutput,
    pub encoders: StreamEncoders,
    pub plan: dml::Plan,
    pub scanout: otg::ScanoutRunning,
    /// Every EDID timing this sink can be switched to on this link and
    /// pipe (the running one included), in EDID order: what KMS offers.
    pub modes: [Option<Timing>; MAX_MODES],
}

impl ModesetData {
    /// An MST stream's payload source (`MstPayload::stream`): the stream
    /// encoder it acquired, DIO on 8b/10b and HPO DP on 128b/132b.
    pub fn mst_stream_encoder(&self) -> Option<u8> {
        self.selection.mst?;
        super::mst::mst_source_encoder(self.selection.uhbr(), self.encoders)
    }
}

/// Modes offered per sink.
pub const MAX_MODES: usize = 16;

/// Why `modeset_beside` lit nothing new beside the running displays.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BesideRefusal {
    /// An MST link's DSC fairness search changes a running stream's
    /// configuration (or no longer fits it as it runs): Linux modesets
    /// those streams with the new ones (drm_dp_mst_add_affected_dsc_crtcs),
    /// the platform tears them down and lights again beside the rest.
    DscFairness,
    /// Anything else (nothing running, no free pipe, an MST session busy
    /// or dirty under streams, a root whose link changed, DML or the pipes
    /// refusing the running displays as they are): a full modeset.
    Other,
}

/// What `modeset_displays` lit: each CRTC's stream on its head pipe, and
/// the failure that stopped lighting early, if one did.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Configuration {
    pub displays: Vec<Modeset>,
    pub failed: Option<ModesetError>,
}

/// Keep the actual completed startup witnesses in the device owner until
/// native teardown completes, including while callers are publishing them.
/// On the heap: four whole modesets would dominate the device owner, which
/// recovery moves by value.
#[derive(Debug)]
pub(super) struct RetainedModesets(alloc::boxed::Box<[Option<Modeset>; 4]>);
impl RetainedModesets {
    pub(super) fn new() -> Self {
        // Built in place (a boxed array literal would pass the stack).
        let slots: alloc::boxed::Box<[Option<Modeset>]> = alloc::vec![None; 4].into_boxed_slice();
        Self(slots.try_into().expect("four modeset slots"))
    }
    pub(super) fn retain(&mut self, m: Modeset) {
        let pipe = usize::from(m.pipe);
        self.0[pipe] = Some(m);
    }
    fn stopped(&mut self, pipe: u8) {
        self.0[usize::from(pipe)] = None;
    }
    pub(super) fn check_stopped(&self) -> Result<(), ModesetError> {
        if self.0.iter().any(Option::is_some) {
            return Err(otg::Error::Busy.into());
        }
        Ok(())
    }
    /// Into the caller's records by CRTC (`to[m.crtc]`); the CRTCs
    /// recovered, by bit.
    fn restore(&self, to: &mut [Option<Modeset>; 4]) -> Result<u8, ModesetError> {
        // Validate the whole transfer before changing any caller's records.
        for retained in self.0.iter().flatten() {
            let old = to.get(usize::from(retained.crtc)).ok_or(otg::Error::Busy)?;
            if old.as_ref().is_some_and(|o| o != retained) {
                return Err(otg::Error::Busy.into());
            }
        }
        let mut recovered = 0;
        for retained in self.0.iter().flatten() {
            let old = &mut to[usize::from(retained.crtc)];
            if old.is_none() {
                *old = Some(retained.clone());
                recovered |= 1 << retained.crtc;
            }
        }
        Ok(recovered)
    }
}

impl ColdBoot {
    /// Actual completed startup witnesses, retained through failed/cancelled
    /// configuration publication and teardown. This is not a fresh health check.
    /// On the heap: four modesets by value are a large stack frame.
    pub fn display_modesets(&self) -> Vec<Option<Modeset>> {
        self.modesets.0.to_vec()
    }
    /// Recover missing caller handles without overwriting a different incarnation.
    pub(crate) fn restore_modesets(
        &self,
        to: &mut [Option<Modeset>; 4],
    ) -> Result<u8, ModesetError> {
        self.modesets.restore(to)
    }
}

/// The last configuration DML21's search left pinned: its board inputs,
/// UCLK levels, FAMS2 and modes. The search is a pure function of them.
type PinnedSearch = (
    dml::Soc,
    dml::pstate::UclkLevels,
    bool,
    Vec<dml::Mode>,
    [Option<crate::amdgpu_freesync::Drr>; 4],
    u8,
    bool,
);
static PINNED_SEARCH: narf_lib::sync::SharedRegistryLock<Option<PinnedSearch>> =
    narf_lib::sync::SharedRegistryLock::new(None);

/// A selected sink's whole scanned EDID (extensions included).
fn edid_of(ports: &[display::Port], paths: &[inventory::Path], s: &Selection) -> Vec<u8> {
    ports
        .iter()
        .find(|p| paths.get(s.port) == Some(&p.path))
        .and_then(|p| p.sink.as_ref().ok())
        .map(|sink| sink.edid.clone())
        .unwrap_or_default()
}

/// The sink's modes the DCN timing model accepts, in Linux's
/// drm_edid_connector_add_modes order without duplicates: detailed timings
/// (base block first, which EDID 1.3+ makes the preferred mode, then each
/// CTA-861 extension's), standard timings DMT covers, established timings,
/// then the CTA extensions' short video descriptors. Interlaced and
/// pixel-repeated modes are left out (the pipeline drives neither), as are
/// standard timings needing CVT/GTF synthesis.
pub fn edid_timings(edid: &[u8]) -> Vec<Timing> {
    use narf_edid::modes;
    let base = edid
        .get(..128)
        .and_then(|b| narf_edid::Block::parse(b).ok());
    let ctas: Vec<narf_edid::cta861::CtaExtension> = edid
        .chunks_exact(128)
        .skip(1)
        .filter(|b| b[0] == 0x02)
        .filter_map(|b| narf_edid::cta861::CtaExtension::parse(b).ok())
        .collect();
    let mut detailed: Vec<narf_edid::DetailedTiming> = Vec::new();
    if let Some(base) = &base {
        detailed.extend(base.detailed_timings.iter().copied());
    }
    for cta in &ctas {
        detailed.extend(cta.detailed_timings.iter().copied());
    }
    let mut fixed: Vec<modes::FixedMode> = Vec::new();
    if let Some(base) = &base {
        fixed.extend(
            base.standard_timings
                .iter()
                .filter_map(|&(b0, b1)| modes::standard_mode(b0, b1, base.edid_revision)),
        );
        fixed.extend(modes::established_modes(
            base.established_timings_1,
            base.established_timings_2,
            edid[37],
        ));
    }
    // add_cea_modes: in data-block order, each Video Data Block's SVD
    // modes and each YCbCr 4:2:0 Video Data Block's 4:2:0-only modes.
    for cta in &ctas {
        for block in &cta.data_blocks {
            match block {
                narf_edid::cta861::DataBlock::Video(svds) => {
                    fixed.extend(svds.iter().filter_map(|svd| modes::cea_mode(svd.vic)));
                }
                narf_edid::cta861::DataBlock::Extended {
                    ext_tag: 14,
                    payload,
                } => fixed.extend(payload.iter().filter_map(|&b| modes::cea_mode(svd_vic(b)))),
                _ => {}
            }
        }
    }
    detailed.extend(
        fixed
            .into_iter()
            .filter(|m| !m.pixel_repeated())
            .map(modes::FixedMode::detailed),
    );
    let mut timings: Vec<Timing> = Vec::new();
    for d in detailed {
        if let Ok(t) = crate::amdgpu_dcn_display::timing_from_edid(&d) {
            if !timings.contains(&t) {
                timings.push(t);
            }
        }
    }
    timings
}

/// What a periodic check of a running modeset found.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Health {
    /// Sink present, source/link checks passed, scanout fetching; fresh frame count.
    Running(u32),
    /// Debounced HPD low: tear down with `unplug_modeset`.
    Unplugged,
    /// The D0 sink lost lane lock: `retrain_modeset` (Linux's link loss).
    LinkLost(otg::DpLinkStatus),
    /// FRL sink requests retraining: retire and readmit the configuration.
    FrlRetrain,
}

/// Maximum DPCD link of a DP receiver: MAX_LINK_RATE and MAX_LANE_COUNT.
/// The sink's maximum link, bounded by a repeater chain's (Linux
/// dp_get_max_link_cap takes the minimum with the LTTPR caps).
fn max_link(dpcd: &[u8; 16], lttpr: Option<(u8, u8)>) -> Option<(u8, LinkRate)> {
    let (mut lanes, mut rate) = (dpcd[2] & 0x1f, dpcd[1]);
    if let Some((max_rate, max_lanes)) = lttpr {
        lanes = lanes.min(max_lanes);
        rate = rate.min(max_rate);
    }
    let rate = LinkRate::from_dpcd_byte(rate)?;
    matches!(lanes, 1 | 2 | 4).then_some((lanes, rate))
}

/// The frontend's 8b/10b payload ceiling for 8-bpc RGB, without FEC.
#[cfg(feature = "kernel-test")]
pub fn link_fits(timing: &Timing, lanes: u8, rate: LinkRate) -> bool {
    link_fits_bpc(timing, lanes, rate, 8)
}
/// `link_fits` for RGB at `bpc`.
pub fn link_fits_bpc(timing: &Timing, lanes: u8, rate: LinkRate, bpc: u8) -> bool {
    stream_kbps_bpc(timing, false, bpc) <= legacy_kbps(lanes, rate, false)
}

/// A DP main link's per-lane rate: 8b/10b through the DIO encoders, or
/// 128b/132b (UHBR) through the HPO encoders.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DpRate {
    Legacy(LinkRate),
    Uhbr(otg::UhbrRate),
}

/// A DP sink's usable links, as Linux's dp_get_max_link_cap bounds them:
/// the repeater-bounded lane count and 8b/10b rate, and as a mask over
/// `UhbrRate::ALL` the 128b/132b rates up to the lowest of the board's
/// connector speed, the sink's best 0x2215 rate and a revision 1.4
/// repeater chain's best, UHBR13.5 only where the sink and that chain
/// list it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DpCaps {
    pub lanes: u8,
    pub rate: LinkRate,
    pub uhbr: u8,
    /// 8b/10b trains with FEC (dp_should_enable_fec), costing 3% of the
    /// link.
    pub fec: bool,
    /// The sink's DSC decoder (no dongle, so no branch caps).
    pub dsc: Option<crate::amdgpu_dsc::DscSinkCaps>,
}
impl DpCaps {
    /// No DP link: an HDMI selection's.
    pub const NONE: Self = Self {
        lanes: 0,
        rate: LinkRate::Rbr,
        uhbr: 0,
        fec: false,
        dsc: None,
    };
    /// The usable UHBR rates, ascending.
    pub fn uhbr_rates(self) -> impl Iterator<Item = otg::UhbrRate> {
        otg::UhbrRate::ALL
            .into_iter()
            .enumerate()
            .filter(move |&(i, _)| self.uhbr & 1 << i != 0)
            .map(|(_, r)| r)
    }
}

/// dp_verify_link_cap's walk after a refused selection: the 8b/10b ladder
/// from the sink's caps (Linux's decide_fallback_link_setting order: rate
/// down, then fewer lanes from the top rate), skipping settings already
/// refused while carrying the stream.
pub(super) fn verify_ladder(caps: DpCaps, tried: &[(u8, DpRate)]) -> Vec<(u8, LinkRate)> {
    legacy_candidates(caps.lanes, caps.rate, |l, r| {
        !tried.contains(&(l, DpRate::Legacy(r)))
    })
}

/// The verified link to keep: the first setting that trained, else Linux's
/// fail-safe one lane at RBR. `None` when that is no lower than the caps
/// already are, so selecting again could not change anything.
pub(super) fn verified_link(
    caps: DpCaps,
    trained: Option<(u8, LinkRate)>,
) -> Option<(u8, LinkRate)> {
    let link = trained.unwrap_or((1, LinkRate::Rbr));
    (link != (caps.lanes, caps.rate)).then_some(link)
}

/// A retrain error after which start_link has stopped the link again: the
/// fallback ladder was refused or the link verified lower.
fn retrain_refused(e: &ModesetError) -> bool {
    matches!(
        e,
        ModesetError::Link
            | ModesetError::LinkReduced
            | ModesetError::Display(otg::Error::DpTraining(_))
    )
}

/// A DP SST sink's verified 8b/10b link, kept while that sink (its DPCD
/// caps and base EDID) stays on the port.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VerifiedLink {
    pub path: inventory::Path,
    pub dpcd: [u8; 16],
    pub edid: [u8; 128],
    pub lanes: u8,
    pub rate: LinkRate,
}

/// Bound each scanned sink by its port's verified link. A port whose sink
/// changed, left or stopped answering drops its entry, so a new sink (or a
/// replug) is judged by its own caps again, as Linux re-verifies on
/// detection.
pub fn apply_verified_links(links: &mut Vec<VerifiedLink>, ports: &mut [display::Port]) {
    links.retain(|v| {
        ports.iter_mut().any(|port| {
            let Ok(sink) = &mut port.sink else {
                return false;
            };
            let same = port.path == v.path
                && sink.dpcd == Some(v.dpcd)
                && sink.edid.get(..128) == Some(&v.edid[..]);
            if same {
                sink.verified_link = Some((v.rate as u8, v.lanes));
            }
            same
        })
    });
}

/// The board's 128b/132b ceiling: dcn401_link_encoder_construct's UHBR
/// flags from the connector-speed record, the highest one set.
fn board_uhbr(path: &inventory::Path) -> Option<otg::UhbrRate> {
    use otg::UhbrRate::*;
    match path.max_speed_mhz {
        20_000.. => Some(Uhbr20),
        13_500.. => Some(Uhbr13_5),
        10_000.. => Some(Uhbr10),
        _ => None,
    }
}

/// The best rate in a 0x2215/0xF0007 mask.
fn best_uhbr(bits: u8) -> Option<otg::UhbrRate> {
    otg::UhbrRate::ALL
        .into_iter()
        .rev()
        .find(|r| bits & r.dpcd_bit() != 0)
}

/// A DP sink's usable links on its board path.
pub fn dp_caps(path: &inventory::Path, sink: &display::Sink) -> Option<DpCaps> {
    let (lanes, mut rate) = max_link(sink.dpcd.as_ref()?, sink.lttpr)?;
    let mut lanes = lanes;
    // A verified link bounds the 8b/10b link and excludes 128b/132b, as
    // Linux's verified_link_cap replaces the reported cap.
    if let Some((code, verified_lanes)) = sink.verified_link {
        lanes = lanes.min(verified_lanes);
        rate = LinkRate::from_dpcd_byte(code.min(rate as u8))?;
        if !matches!(lanes, 1 | 2 | 4) {
            return None;
        }
    }
    let mut max = board_uhbr(path)
        .zip(best_uhbr(sink.uhbr))
        .map(|(a, b)| a.min(b));
    if let Some(chain) = sink.lttpr_uhbr {
        max = max.zip(best_uhbr(chain)).map(|(a, b)| a.min(b));
    }
    let uhbr13_5 = sink.uhbr & 4 != 0 && sink.lttpr_uhbr.is_none_or(|c| c & 4 != 0);
    let uhbr = otg::UhbrRate::ALL
        .into_iter()
        .enumerate()
        .filter(|&(_, r)| max.is_some_and(|m| r <= m))
        .filter(|&(_, r)| r != otg::UhbrRate::Uhbr13_5 || uhbr13_5)
        .fold(0, |bits, (i, _)| bits | 1 << i);
    Some(DpCaps {
        lanes,
        rate,
        uhbr: if sink.verified_link.is_some() {
            0
        } else {
            uhbr
        },
        fec: sink.fec,
        dsc: sink
            .dsc
            .and_then(|b| crate::amdgpu_dsc::DscSinkCaps::parse(&b, &[0; 3])),
    })
}

/// dp_link_bandwidth_kbps for 8b/10b: 80% coding efficiency
/// (DATA_EFFICIENCY_8b_10b_x10000), times 97% with FEC.
pub(super) fn legacy_kbps(lanes: u8, rate: LinkRate, fec: bool) -> u64 {
    let efficiency = if fec { 8000 / 100 * 97 } else { 8000 };
    rate as u64 * 27_000 * 10 * u64::from(lanes) / 10_000 * efficiency
}

/// dp_link_bandwidth_kbps for 128b/132b: 96.71% coding efficiency less
/// 0.3% downspread (DATA_EFFICIENCY_128b_132b_x10000, 9641).
pub fn uhbr_kbps(lanes: u8, rate: otg::UhbrRate) -> u64 {
    u64::from(rate.link_rate()) * 10_000 * u64::from(lanes) / 10_000 * 9641
}

/// dc_bandwidth_in_kbps_from_timing for 8-bpc RGB. On a link that can code
/// 128b/132b (Linux's highest encoding format), the pixel-to-symbol padding
/// of apply_128b_132b_stream_overhead: the active line's 24-bit pixels in
/// 128-bit symbols, rounded up. Exact rational arithmetic where Linux uses
/// 31.32 fixed point.
#[cfg(feature = "kernel-test")]
pub fn stream_kbps(timing: &Timing, uhbr: bool) -> u64 {
    stream_kbps_bpc(timing, uhbr, 8)
}
/// `stream_kbps` for RGB at `bpc` (dc_bandwidth_in_kbps_from_timing's
/// display_color_depth).
pub fn stream_kbps_bpc(timing: &Timing, uhbr: bool, bpc: u8) -> u64 {
    let bpp = 3 * u64::from(bpc);
    let kbps = u64::from(timing.pixel_clock_khz) * bpp;
    let bits = u64::from(timing.h_active) * bpp;
    if !uhbr || bits == 0 {
        return kbps;
    }
    (kbps * bits.div_ceil(128) * 128).div_ceil(bits)
}

/// Whether `lanes` at `rate` carries `timing` as RGB at `bpc` on a link
/// with `caps`.
pub fn dp_fits_bpc(timing: &Timing, caps: DpCaps, lanes: u8, rate: DpRate, bpc: u8) -> bool {
    let have = match rate {
        DpRate::Legacy(r) => legacy_kbps(lanes, r, caps.fec),
        DpRate::Uhbr(r) => uhbr_kbps(lanes, r),
    };
    stream_kbps_bpc(timing, caps.uhbr != 0, bpc) <= have
}

/// `dp_link_bpc` at 8 bpc.
#[cfg(feature = "kernel-test")]
pub fn dp_link(timing: &Timing, caps: DpCaps) -> Option<(u8, DpRate)> {
    dp_link_bpc(timing, caps, 8)
}
/// The link a DP mode lights on as RGB at `bpc`: the sink's maximum 8b/10b
/// link when that carries it; otherwise 128b/132b only as Linux's
/// decide_dp_link_settings reaches it, searching upward (lanes first, then
/// rate) past every 8b/10b setting for the first UHBR setting that carries
/// the mode.
pub fn dp_link_bpc(timing: &Timing, caps: DpCaps, bpc: u8) -> Option<(u8, DpRate)> {
    let legacy = DpRate::Legacy(caps.rate);
    if dp_fits_bpc(timing, caps, caps.lanes, legacy, bpc) {
        return Some((caps.lanes, legacy));
    }
    caps.uhbr_rates()
        .flat_map(|r| [1, 2, 4].map(|l| (l, DpRate::Uhbr(r))))
        .find(|&(l, r)| l <= caps.lanes && dp_fits_bpc(timing, caps, l, r, bpc))
}

/// drm_add_display_info's display_info.bpc from an EDID 1.4 digital
/// input's color bit depth (bits 6:4 of byte 20: 6..16 bpc), 0 when
/// undefined or older.
pub fn edid_bpc(edid: &[u8]) -> u8 {
    let (Some(&rev), Some(&input)) = (edid.get(19), edid.get(20)) else {
        return 0;
    };
    if edid.get(18) != Some(&1) || rev < 4 || input & 0x80 == 0 {
        return 0;
    }
    match input >> 4 & 7 {
        1 => 6,
        2 => 8,
        3 => 10,
        4 => 12,
        5 => 14,
        6 => 16,
        _ => 0,
    }
}

/// The depths amdgpu_dm tries for an uncompressed DP SST stream, deepest
/// first: amdgpu_dm_convert_color_depth_from_display_info's
/// min(display_info.bpc (8 when undefined), max_requested_bpc rounded down
/// to even), then create_validate_stream_for_sink's steps of 2 down to 8
/// (the native encoders take 8, 10 and 12 bpc).
pub fn dp_depths(edid: &[u8], max_bpc: u8) -> Vec<otg::ColorDepth> {
    let sink = match edid_bpc(edid) {
        0 => 8,
        b => b,
    };
    let top = sink.min(max_bpc & !1);
    [
        (12, otg::ColorDepth::Bpc12),
        (10, otg::ColorDepth::Bpc10),
        (8, otg::ColorDepth::Bpc8),
    ]
    .into_iter()
    .filter(|&(b, _)| b <= top || b == 8)
    .map(|(_, d)| d)
    .collect()
}

/// amdgpu_dm_convert_color_depth_from_display_info for RGB as
/// dm_encoder_helper_atomic_check calls it with the connector's
/// max_requested_bpc (`max_bpc`): display_info.bpc (8 when undefined),
/// capped by `max_bpc` and rounded down to even. An MST stream's PBN is
/// sized for this depth (`drm_dp_calc_pbn_mode(clock, bpc * 3 << 4)`)
/// however far its stream steps down.
pub fn requested_depth_bpc(edid: &[u8], max_bpc: u8) -> u8 {
    let mut bpc = match edid_bpc(edid) {
        0 => 8,
        b => b,
    };
    if max_bpc > 0 {
        bpc = bpc.min(max_bpc);
        bpc -= bpc & 1;
    }
    // COLOR_DEPTH_888 for 0 (DRM parsed no depth).
    if bpc == 0 {
        8
    } else {
        bpc
    }
}

/// Whether `lanes` at `rate` carries `cfg`'s compressed stream
/// (dc_dsc_stream_bandwidth_in_kbps, slice overhead included): 8b/10b only
/// with FEC, at FEC's efficiency; 128b/132b at its own, its stream
/// unpadded (apply_128b_132b_stream_overhead skips a DSC stream).
fn dsc_fits(
    timing: &Timing,
    cfg: crate::amdgpu_dsc::DscConfig,
    caps: DpCaps,
    lanes: u8,
    rate: DpRate,
) -> bool {
    let have = match rate {
        DpRate::Legacy(_) if !caps.fec => return false,
        DpRate::Legacy(r) => legacy_kbps(lanes, r, true),
        DpRate::Uhbr(r) => uhbr_kbps(lanes, r),
    };
    u64::from(crate::amdgpu_dsc::dsc_kbps(
        &dsc_timing(timing, cfg.bpc),
        cfg.bpp_x16,
        cfg.slices_h,
    )) <= have
}

/// The link a DSC stream lights on, as for an uncompressed one
/// (`dp_link_bpc`) but for its compressed bandwidth, which Linux's
/// link_decide_link_settings takes from the DSC config: the sink's maximum
/// 8b/10b link (with FEC) when that carries it, else the first 128b/132b
/// setting upward, lanes before rate.
pub fn dsc_link(
    timing: &Timing,
    cfg: crate::amdgpu_dsc::DscConfig,
    caps: DpCaps,
) -> Option<(u8, DpRate)> {
    let legacy = DpRate::Legacy(caps.rate);
    if dsc_fits(timing, cfg, caps, caps.lanes, legacy) {
        return Some((caps.lanes, legacy));
    }
    caps.uhbr_rates()
        .flat_map(|r| [1, 2, 4].map(|l| (l, DpRate::Uhbr(r))))
        .find(|&(l, r)| l <= caps.lanes && dsc_fits(timing, cfg, caps, l, r))
}

/// Admission shape for an alternative DP timing. Recompute its DSC with the
/// board's real DISPCLK limit, and after fallback require the configuration
/// that selection would produce to fit the link which actually trained.
/// The depths are amdgpu_dm's for the sink (`dp_depths` up to
/// `connector_max_bpc`),
/// deepest first: at each the mode is carried uncompressed, else
/// compressed, else the next depth is tried (`dp_sst_stream`).
fn dp_offered_modes(timing: Timing, s: &Selection, max_dispclk_khz: u32) -> Vec<dml::Mode> {
    let selected = match s.dsc {
        Some(cfg) => dsc_link(&s.timing, cfg, s.caps),
        None => dp_link_bpc(&s.timing, s.caps, depth_bpc(s.depth)),
    };
    let fell_back = selected != Some((s.lanes, s.rate));
    let mut out = Vec::new();
    for depth in dp_depths(&s.edid, connector_max_bpc(s.port, None)) {
        let bpc = depth_bpc(depth);
        if dp_link_bpc(&timing, s.caps, bpc).is_some() {
            if !fell_back || dp_fits_bpc(&timing, s.caps, s.lanes, s.rate, bpc) {
                out.push(plane_mode(timing, s.format));
            }
            continue;
        }
        let Some(cfg) = dp_dsc(&timing, s.caps, max_dispclk_khz, bpc) else {
            continue;
        };
        if fell_back && !dsc_fits(&timing, cfg, s.caps, s.lanes, s.rate) {
            continue;
        }
        out.push(dml::Mode {
            dsc: Some(dml::Dsc {
                slices: cfg.slices_h,
                bpp_x16: cfg.bpp_x16,
            }),
            ..plane_mode(timing, s.format)
        });
    }
    out
}

#[cfg(feature = "kernel-test")]
fn dp_offered_mode(timing: Timing, s: &Selection, max_dispclk_khz: u32) -> Option<dml::Mode> {
    dp_offered_modes(timing, s, max_dispclk_khz)
        .into_iter()
        .next()
}

fn mst_offered_modes(t: Timing, s: &Selection, soc: &dml::Soc) -> Vec<dml::Mode> {
    let Some(m) = s.mst else { return Vec::new() };
    if m.pcon.is_none_or(|p| p.raw_allowed(&t, depth_bpc(s.depth)))
        && super::mst::mst_slots(&t, m.pbn_bpc, s.lanes, s.rate, s.caps.fec)
            .is_some_and(|(pbn, slots)| pbn <= m.pbn && slots <= m.slots)
    {
        return alloc::vec![plane_mode(t, s.format)];
    }
    let Some(decoder) = m.dsc else {
        return Vec::new();
    };
    let encoding = if s.uhbr() {
        crate::amdgpu_dsc::LinkEncoding::Dp128b132b
    } else {
        crate::amdgpu_dsc::LinkEncoding::Dp8b10b
    };
    let link = super::mst::dsc_link(s.caps, soc.dispclk_max_khz);
    let Some(link) = link else {
        return Vec::new();
    };
    [12, 10, 8]
        .into_iter()
        .filter(|&b| b <= depth_bpc(s.depth))
        .filter_map(|bpc| {
            let dt = dsc_timing(&t, bpc);
            let cfg = super::mst::dsc::config_in_payload(&t, bpc, &decoder, &link, m.pbn)?;
            let need = crate::amdgpu_dsc::dsc_kbps(&dt, cfg.bpp_x16, cfg.slices_h);
            (super::mst::dsc::peak_pbn(need, encoding) <= i32::from(m.pbn)).then(|| dml::Mode {
                dsc: Some(dml::Dsc {
                    slices: cfg.slices_h,
                    bpp_x16: cfg.bpp_x16,
                }),
                ..plane_mode(t, s.format)
            })
        })
        .collect()
}

/// dcn4_soc_bb's DISPCLK maximum: DSC decisions before the board's levels
/// are known use it, and are redone with the board's during configuration admission.
pub(super) const NOMINAL_DISPCLK_KHZ: u32 = 2_000_000;

/// The DSC view of an RGB stream at `bpc` (its display_color_depth).
fn dsc_timing(t: &Timing, bpc: u8) -> crate::amdgpu_dsc::DscTiming {
    crate::amdgpu_dsc::DscTiming {
        pix_clk_100hz: t.pixel_clock_khz * 10,
        h_active: t.h_active,
        h_total: t.h_total,
        v_active: t.v_active,
        v_total: t.v_total,
        bpc,
        encoding: crate::amdgpu_dsc::Encoding::Rgb,
    }
}

/// amdgpu_dm's SST DSC policy (apply_dsc_policy_for_stream) for a sink
/// without a dongle: a stream that no link carries uncompressed is
/// compressed by dc_dsc_compute_config to the highest bpp the sink's
/// maximum link (dc_link_get_link_cap) carries, with the highest link
/// encoding the link can code: 128b/132b at the best UHBR rate when the
/// sink, its repeaters and the board reach one (FEC is inherent there),
/// else 8b/10b with FEC. `dsc_link` then picks the link for the compressed
/// bandwidth. Each DSC takes at most four slices and DSC401's 5184-pixel
/// image, checked against the final admitted Plan.pipes after Vmin
/// optimization; this function only forms a provisional link candidate. The input is RGB at `bpc`
/// (the stream's display_color_depth), which the sink's DSC decoder must
/// take (DP_DSC_DEC_COLOR_DEPTH_CAP).
pub fn dp_dsc(
    timing: &Timing,
    caps: DpCaps,
    max_dispclk_khz: u32,
    bpc: u8,
) -> Option<crate::amdgpu_dsc::DscConfig> {
    use crate::amdgpu_dsc::{compute_config, LinkEncoding};
    let sink = caps.dsc?;
    let (target, encoding) = match caps.uhbr_rates().last() {
        Some(r) => (uhbr_kbps(caps.lanes, r), LinkEncoding::Dp128b132b),
        None if caps.fec => (
            legacy_kbps(caps.lanes, caps.rate, true),
            LinkEncoding::Dp8b10b,
        ),
        None => return None,
    };
    let cfg = compute_config(
        &sink,
        max_dispclk_khz,
        u32::try_from(target).ok()?,
        &dsc_timing(timing, bpc),
        encoding,
        false,
    )?;
    Some(cfg)
}

/// How a DP SST stream leaves: its link, DSC and depth.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DpSstStream {
    pub lanes: u8,
    pub rate: DpRate,
    pub dsc: Option<crate::amdgpu_dsc::DscConfig>,
    pub depth: otg::ColorDepth,
}

/// amdgpu_dm_create_validate_stream_for_sink for a DP SST sink: each of
/// `depths` (`dp_depths`, deepest first) in turn, the stream at that
/// depth carried uncompressed when some link does (`dp_link_bpc`), else
/// compressed at that depth (apply_dsc_policy_for_stream: `dp_dsc`, then
/// `dsc_link`), else
/// the next depth, as dc_validate_stream and dm_validate_stream_and_context
/// reject it. A deeper compressed stream is therefore preferred to a
/// shallower uncompressed one, as in Linux. None when no depth fits the link. Final native shape and
/// memory acceptance run over the complete configuration, with depth fallback.
pub fn dp_sst_stream(
    timing: &Timing,
    caps: DpCaps,
    depths: &[otg::ColorDepth],
    max_dispclk_khz: u32,
) -> Option<DpSstStream> {
    dp_sst_candidates(timing, caps, depths, max_dispclk_khz)
        .into_iter()
        .next()
}

fn dp_sst_candidates(
    timing: &Timing,
    caps: DpCaps,
    depths: &[otg::ColorDepth],
    max_dispclk_khz: u32,
) -> Vec<DpSstStream> {
    depths
        .iter()
        .filter_map(|&depth| {
            let bpc = depth_bpc(depth);
            if let Some((lanes, rate)) = dp_link_bpc(timing, caps, bpc) {
                return Some(DpSstStream {
                    lanes,
                    rate,
                    dsc: None,
                    depth,
                });
            }
            let cfg = dp_dsc(timing, caps, max_dispclk_khz, bpc)?;
            let (lanes, rate) = dsc_link(timing, cfg, caps)?;
            Some(DpSstStream {
                lanes,
                rate,
                dsc: Some(cfg),
                depth,
            })
        })
        .collect()
}
/// Redo every DSC decision with the board's highest DISPCLK, as Linux's
/// clock manager reports it to dc_dsc_compute_config, and the link that
/// carries the new compressed bandwidth. A stream that no longer fits its
/// DSCs or a link is a link failure.
#[cfg(feature = "kernel-test")]
pub fn refine_dsc(soc: &dml::Soc, selections: &mut [Selection]) -> Result<(), ModesetError> {
    let (chosen, _) = admit_selection_candidates(soc, selections, &[]).ok_or(ModesetError::Link)?;
    selections.copy_from_slice(&chosen);
    Ok(())
}

/// Link/decoder candidates, deepest first. Native DSC shape and memory
/// acceptance belong to the complete admitted configuration, below.
fn selection_candidates(soc: &dml::Soc, s: Selection, mst_fairness: bool) -> Vec<Selection> {
    if mst_fairness && s.mst.is_some() {
        // The complete link computes payloads after all stream depths are
        // chosen. A provisional old PBN must not filter a new depth first.
        return [
            otg::ColorDepth::Bpc12,
            otg::ColorDepth::Bpc10,
            otg::ColorDepth::Bpc8,
        ]
        .into_iter()
        .filter(|&depth| depth_bpc(depth) <= depth_bpc(s.depth))
        .map(|depth| Selection { depth, ..s })
        .collect();
    }
    if s.dsc.is_none() {
        return alloc::vec![s];
    }
    let depth = |bpc| match bpc {
        12 => otg::ColorDepth::Bpc12,
        10 => otg::ColorDepth::Bpc10,
        _ => otg::ColorDepth::Bpc8,
    };
    if let Some(mst) = s.mst {
        let Some(decoder) = mst.dsc else {
            return Vec::new();
        };
        let Some(link) = super::mst::dsc_link(s.caps, soc.dispclk_max_khz) else {
            return Vec::new();
        };
        return [12, 10, 8]
            .into_iter()
            .filter(|&b| b <= depth_bpc(s.depth))
            .filter_map(|bpc| {
                let cfg =
                    super::mst::dsc::config_in_payload(&s.timing, bpc, &decoder, &link, mst.pbn)?;
                let vc = super::mst::mst_vc_rate_dsc(&s.timing, &cfg, s.lanes, s.rate, s.caps.fec)?;
                Some(Selection {
                    depth: depth(bpc),
                    dsc: Some(cfg),
                    mst: Some(MstStream { rate: vc, ..mst }),
                    ..s
                })
            })
            .collect();
    }
    if s.frl.is_some() {
        let Some((caps, cap)) = s.frl_caps else {
            return Vec::new();
        };
        return hdmi_candidates(
            caps,
            &s.timing,
            depth_bpc(s.depth),
            Some(cap),
            s.audio,
            soc.dispclk_max_khz,
            s.color_format,
        )
        .into_iter()
        .map(|h| Selection {
            depth: h.depth,
            encoding: h.encoding,
            frl: h.frl,
            dsc: h.dsc,
            ..s
        })
        .collect();
    }
    let depths: Vec<_> = [12, 10, 8]
        .into_iter()
        .filter(|&b| b <= depth_bpc(s.depth))
        .map(depth)
        .collect();
    dp_sst_candidates(&s.timing, s.caps, &depths, soc.dispclk_max_khz)
        .into_iter()
        .map(|d| {
            let mut next = Selection {
                lanes: d.lanes,
                rate: d.rate,
                depth: d.depth,
                dsc: d.dsc,
                ..s
            };
            if next.uhbr() {
                next.audio = None;
            }
            next
        })
        .collect()
}

/// Search complete link/decoder candidate combinations. Fixed running streams
/// retain their exact payload and configuration; every rejection, including
/// memory bandwidth and final DSC shape, advances the depth search.
pub(super) fn admit_selection_candidates(
    soc: &dml::Soc,
    selections: &[Selection],
    fixed: &[bool],
) -> Option<(Vec<Selection>, Vec<dml::Plan>)> {
    admit_selection_candidates_with(soc, selections, fixed, false, &mut |_| true)
}

pub(super) fn admit_selection_candidates_with(
    soc: &dml::Soc,
    selections: &[Selection],
    fixed: &[bool],
    mst_fairness: bool,
    normalize: &mut dyn FnMut(&mut [Selection]) -> bool,
) -> Option<(Vec<Selection>, Vec<dml::Plan>)> {
    if selections.len() > MAX_DISPLAYS {
        return None;
    }
    let candidates: Vec<Vec<Selection>> = selections
        .iter()
        .enumerate()
        .map(|(k, &s)| {
            if fixed.get(k) == Some(&true) {
                alloc::vec![s]
            } else {
                selection_candidates(soc, s, mst_fairness)
            }
        })
        .collect();
    fn search(
        soc: &dml::Soc,
        candidates: &[Vec<Selection>],
        chosen: &mut Vec<Selection>,
        normalize: &mut dyn FnMut(&mut [Selection]) -> bool,
    ) -> Option<Vec<dml::Plan>> {
        if chosen.len() == candidates.len() {
            let mut complete = chosen.clone();
            if !normalize(&mut complete) {
                return None;
            }
            let modes: Vec<_> = complete.iter().map(selection_mode).collect();
            let plans = admit_native_modes(soc, &modes).ok()?;
            *chosen = complete;
            return Some(plans);
        }
        for &s in &candidates[chosen.len()] {
            chosen.push(s);
            if let Some(plans) = search(soc, candidates, chosen, normalize) {
                return Some(plans);
            }
            chosen.pop();
        }
        None
    }
    let mut chosen = Vec::with_capacity(selections.len());
    let plans = search(soc, &candidates, &mut chosen, normalize)?;
    Some((chosen, plans))
}

/// Return exactly the admitted normalized prefix and its matching plans.
/// Never leave a stale rejected suffix for a later DML-only re-admission.
fn admit_prefix_candidates_with(
    soc: &dml::Soc,
    selections: &[Selection],
    mst_fairness: bool,
    normalize: &mut dyn FnMut(&mut [Selection]) -> bool,
) -> Option<(Vec<Selection>, Vec<dml::Plan>)> {
    for count in (0..=selections.len()).rev() {
        if count == 0 && !selections.is_empty() {
            return None;
        }
        if let Some(chosen) =
            admit_selection_candidates_with(soc, &selections[..count], &[], mst_fairness, normalize)
        {
            return Some(chosen);
        }
    }
    None
}

impl ColdBoot {
    /// Once Soc is known, rerun MST link fairness for each depth candidate
    /// before validating the complete configuration. The link search itself
    /// preserves topology order and the fixed running payloads on beside.
    fn refine_configuration(
        &self,
        soc: &dml::Soc,
        selections: &[Selection],
    ) -> Result<(Vec<Selection>, Vec<dml::Plan>), ModesetError> {
        admit_prefix_candidates_with(soc, selections, true, &mut |s| {
            self.refine_mst_payloads(soc, s, &[]).is_ok()
        })
        .ok_or(ModesetError::Link)
    }
}

/// A configuration's streams: the board sinks' on their CRTCs and every MST
/// port's (each selected against its own link), in CRTC order (amdgpu_dm
/// adds the enabled CRTCs' streams in CRTC order), which admission
/// truncates (who stays dark). A CRTC named twice, on one port or across
/// ports, or past the published CRTCs (the pool's `pipe_count`), is
/// refused: the pool's pipes serve every port together.
pub fn route_streams(
    mut routed: Vec<(Selection, u8)>,
    mst: &[&[(Selection, u8)]],
) -> Result<Vec<(Selection, u8)>, ModesetError> {
    for streams in mst {
        routed.extend(streams.iter().copied());
    }
    routed.sort_by_key(|&(_, crtc)| crtc);
    if routed.windows(2).any(|w| w[0].1 == w[1].1)
        || routed
            .iter()
            .any(|&(_, c)| c >= crate::amdgpu_rdna4::pipe_pool().count())
    {
        return Err(ModesetError::Display(otg::Error::Invalid));
    }
    Ok(routed)
}

/// One DP port's MST branch in a configuration: end device k (its
/// `MstLink::outputs` slot) lit as CRTC `crtcs[k]`'s stream at `want(k)`,
/// None dark.
pub struct MstRoute<'a> {
    pub port: usize,
    pub crtcs: &'a [Option<u8>],
    pub want: &'a (dyn Fn(usize) -> Option<Timing> + Sync),
}
impl core::fmt::Debug for MstRoute<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("MstRoute")
            .field("port", &self.port)
            .field("crtcs", &self.crtcs)
            .finish_non_exhaustive()
    }
}

/// Selection rounds after a link verifies below its sink's caps. Each
/// round records a strictly lower link, and the 8b/10b ladder has twelve
/// settings; real links settle within one or two.
const VERIFY_ROUNDS: usize = 4;

/// LINK_TRAINING_ATTEMPTS and LINK_TRAINING_RETRY_DELAY.
const UHBR_TRAINING_ATTEMPTS: u8 = 4;
const UHBR_RETRY_DELAY_MS: u64 = 50;

/// Linux's dp_lt_fallbacks, best bandwidth first, which its maximum
/// bandwidth fallback policy walks once a link can code 128b/132b.
const FALLBACKS: [(u8, DpRate); 21] = {
    use otg::UhbrRate::*;
    use DpRate::{Legacy as L, Uhbr as U};
    use LinkRate::*;
    [
        (4, U(Uhbr20)),
        (4, U(Uhbr13_5)),
        (2, U(Uhbr20)),
        (4, U(Uhbr10)),
        (2, U(Uhbr13_5)),
        (4, L(Hbr3)),
        (1, U(Uhbr20)),
        (2, U(Uhbr10)),
        (4, L(Hbr2)),
        (1, U(Uhbr13_5)),
        (2, L(Hbr3)),
        (1, U(Uhbr10)),
        (2, L(Hbr2)),
        (4, L(Hbr)),
        (1, L(Hbr3)),
        (4, L(Rbr)),
        (1, L(Hbr2)),
        (2, L(Hbr)),
        (2, L(Rbr)),
        (1, L(Hbr)),
        (1, L(Rbr)),
    ]
};

/// HDMI 2.0 SCDC registers (Linux dc_hdmi_types.h).
pub mod scdc {
    pub const SINK_VERSION: u8 = 0x01;
    pub const SOURCE_VERSION: u8 = 0x02;
    pub const TMDS_CONFIG: u8 = 0x20;
}

/// What an HDMI sink's EDID declares, as DRM's HDMI VSDB and HF-VSDB/HF-SCDB
/// parsers read it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct HdmiCaps {
    /// HDMI Licensing VSDB present: an HDMI sink, not DVI. HDMI data islands
    /// (GC and AVI packets) must not reach a DVI sink.
    pub hdmi: bool,
    /// VSDB Max_TMDS_Clock in kHz, zero when not declared.
    pub vsdb_max_khz: u32,
    /// HF Max_TMDS_Character_Rate in kHz, zero when not declared.
    pub forum_max_khz: u32,
    /// HF SCDC_Present.
    pub scdc: bool,
    /// VCDB QS: the sink takes the RGB quantization range the AVI
    /// InfoFrame names.
    pub qs: bool,
    /// A Y420 video or capability-map block declares 4:2:0: with SCDC,
    /// what makes Linux's is_hdmi2_sink.
    pub ycbcr420: bool,
    /// CTA extension YCbCr support bits.
    pub ycbcr444: bool,
    pub ycbcr422: bool,
    /// HDMI Licensing VSDB DC_Y444 gates 4:4:4 deep color.
    pub dc_y444: bool,
    /// VICs the Video Data Blocks list, as a bitmap.
    pub vics: [u64; 4],
    /// VICs the sink takes only as YCbCr 4:2:0 (Y420VDB), and VICs it
    /// takes as 4:2:0 too (the SVDs a Y420CMDB maps), as bitmaps:
    /// drm_mode_is_420_only and drm_mode_is_420_also.
    pub y420_only: [u64; 4],
    pub y420_also: [u64; 4],
    /// VSDB DC_30bit / DC_36bit: RGB 4:4:4 at 10 / 12 bpc.
    pub dc30: bool,
    pub dc36: bool,
    /// HF DC_30bit_420 / DC_36bit_420, independent of RGB deep color.
    pub dc30_420: bool,
    pub dc36_420: bool,
    /// HF Max_FRL_Rate (drm_get_max_frl_rate's code: 1 = 3 x 3G ... 6 =
    /// 4 x 12G), zero for none or an unknown code.
    pub max_frl_rate: u8,
    /// The HF DSC 1.2 decoder (dc_edid_caps' frl_dsc_*), when declared.
    pub dsc: Option<crate::amdgpu_dsc::HdmiDscCaps>,
}
pub fn hdmi_caps(edid: &[u8]) -> HdmiCaps {
    use narf_edid::cta861::{CtaExtension, DataBlock};
    let mut caps = HdmiCaps::default();
    // Every SVD's VIC in order (DRM's display_info vics), which a Y420CMDB
    // indexes; the map, or None for one that covers every SVD.
    let mut svd_vics: Vec<u8> = Vec::new();
    let mut cmdb: Option<Option<u64>> = None;
    let set = |map: &mut [u64; 4], vic: u8| map[usize::from(vic / 64)] |= 1 << (vic % 64);
    for block in edid.chunks_exact(128).skip(1) {
        let Ok(cta) = CtaExtension::parse(block) else {
            continue;
        };
        caps.ycbcr444 |= block[3] & 0x20 != 0;
        caps.ycbcr422 |= block[3] & 0x10 != 0;
        for db in &cta.data_blocks {
            // HF fields from the version byte on: HF-VSDB after its OUI,
            // HF-SCDB (extended tag 0x79) after two reserved bytes.
            let forum = match db {
                // DRM's minimum lengths: VSDB 5, HF-VSDB 7, HF-SCDB 7 with its tag.
                DataBlock::Vendor(v) if v.is_hdmi_licensing() && v.payload.len() >= 5 => {
                    caps.hdmi = true;
                    if let Some(&flags) = v.payload.get(5) {
                        caps.dc30 = flags & 0x10 != 0;
                        caps.dc36 = flags & 0x20 != 0;
                        caps.dc_y444 = flags & 8 != 0;
                    }
                    if let Some(&rate) = v.payload.get(6) {
                        caps.vsdb_max_khz = u32::from(rate) * 5000;
                    }
                    None
                }
                DataBlock::Vendor(v) if v.is_hdmi_forum() && v.payload.len() >= 7 => {
                    v.payload.get(3..)
                }
                DataBlock::Extended {
                    ext_tag: 0x79,
                    payload,
                } if payload.len() >= 6 => payload.get(2..),
                _ => None,
            };
            match db {
                DataBlock::Video(svds) => {
                    for d in svds {
                        set(&mut caps.vics, d.vic);
                        svd_vics.push(d.vic);
                    }
                }
                DataBlock::Extended {
                    ext_tag: 0,
                    payload,
                } => {
                    caps.qs |= payload.first().is_some_and(|b| b & 0x40 != 0);
                }
                // Y420VDB: any known VIC; Y420CMDB: an empty map covers all
                // SVDs, else any set bit.
                DataBlock::Extended {
                    ext_tag: 14,
                    payload,
                } => {
                    for &b in payload.iter() {
                        let vic = svd_vic(b);
                        if narf_edid::modes::cea_mode(vic).is_some() {
                            caps.ycbcr420 = true;
                            set(&mut caps.y420_only, vic);
                        }
                    }
                }
                DataBlock::Extended {
                    ext_tag: 15,
                    payload,
                } => {
                    caps.ycbcr420 |= payload.is_empty() || payload.iter().take(8).any(|&b| b != 0);
                    // parse_cta_y420cmdb: an empty map covers every SVD;
                    // at most 64 SVDs are mapped.
                    let map = payload
                        .iter()
                        .take(8)
                        .enumerate()
                        .fold(0u64, |m, (i, &b)| m | u64::from(b) << (8 * i));
                    let all = cmdb.get_or_insert(Some(0));
                    *all = if payload.is_empty() {
                        None
                    } else {
                        all.map(|m| m | map)
                    };
                }
                _ => {}
            }
            if let Some(&[_version, rate, flags, ..]) = forum {
                caps.forum_max_khz = u32::from(rate) * 5000;
                caps.scdc = flags & 0x80 != 0;
            }
            if let Some(&frl) = forum.and_then(|f| f.get(3)) {
                caps.dc30_420 = frl & 1 != 0;
                caps.dc36_420 = frl & 2 != 0;
                caps.max_frl_rate = Some(frl >> 4).filter(|r| (1..=6).contains(r)).unwrap_or(0);
            }
            // HF-SCDS bytes 11-13 (drm_parse_dsc_info), parsed when byte 11
            // is present and nonzero; a zero byte 12 or 13 reads as absent.
            if let Some(&flags) = forum.and_then(|f| f.get(7)).filter(|&&b| b != 0) {
                let byte = |i: usize| forum.and_then(|f| f.get(i)).copied().filter(|&b| b != 0);
                caps.dsc = crate::amdgpu_dsc::HdmiDscCaps::parse(flags, byte(8), byte(9));
            }
        }
    }
    if let Some(map) = cmdb {
        for (i, &vic) in svd_vics.iter().enumerate().take(64) {
            if map.is_none_or(|m| m & 1 << i != 0) {
                set(&mut caps.y420_also, vic);
            }
        }
    }
    caps
}
/// Linux `svd_to_vic`.
fn svd_vic(svd: u8) -> u8 {
    narf_edid::cta861::ShortVideoDescriptor::parse(svd).vic
}

/// The AVI InfoFrame fields of `t` on this sink, as
/// drm_hdmi_avi_infoframe_from_display_mode and amdgpu's set_avi_info_frame
/// derive them: the CTA VIC (none for an HDMI 1.4b 4K mode on an HDMI sink,
/// whose HDMI VIC goes in the vendor InfoFrame, as drm_mode_hdmi_vic
/// gives it; and none above 64 for an HDMI 1.4 sink that does not list
/// it), the VIC's
/// picture aspect when 4:3 or 16:9, and whether the sink can select the
/// range. The aspect of a mode is taken from its VIC alone: narf modes carry
/// none of their own.
/// `t` as DRM's mode matchers take it.
fn edid_mode(t: &Timing) -> narf_edid::modes::FixedMode {
    let field = |active: u32, front: u32, sync: u32, total: u32| {
        let at = |x: u32| u16::try_from(x).unwrap_or(u16::MAX);
        [
            at(active),
            at(active + front),
            at(active + front + sync),
            at(total),
        ]
    };
    narf_edid::modes::progressive(
        t.pixel_clock_khz,
        field(t.h_active, t.h_front_porch, t.h_sync_width, t.h_total),
        field(t.v_active, t.v_front_porch, t.v_sync_width, t.v_total),
        t.h_sync_positive,
        t.v_sync_positive,
    )
}

/// How an HDMI sink carries `t`, in amdgpu's encoding order with 4:2:2 and
/// 4:4:4 YCbCr left out: a mode the sink takes only as YCbCr 4:2:0
/// (drm_mode_is_420_only) as 4:2:0; otherwise RGB at the deepest depth up
/// to `max_bpc` that fits, and failing that 4:2:0 where the sink takes the
/// mode as 4:2:0 too (drm_mode_is_420_also). 4:2:0 uses its own HF-VSDB
/// deep-color capability bits and halves the pixel clock before applying
/// the TMDS deep-color ratio. The depth and whether it is 4:2:0; None
/// when nothing fits.
pub fn hdmi_format(caps: HdmiCaps, t: &Timing, max_bpc: u8) -> Option<(otg::ColorDepth, bool)> {
    let vic = narf_edid::modes::match_cea_mode(edid_mode(t));
    let listed = move |map: [u64; 4]| vic != 0 && map[usize::from(vic / 64)] & 1 << (vic % 64) != 0;
    let depth_420 = || {
        hdmi_depth(
            HdmiCaps {
                dc30: caps.dc30_420,
                dc36: caps.dc36_420,
                ..caps
            },
            t.pixel_clock_khz / 2,
            max_bpc,
        )
    };
    if listed(caps.y420_only) {
        return depth_420().map(|depth| (depth, true));
    }
    if let Some(depth) = hdmi_depth(caps, t.pixel_clock_khz, max_bpc) {
        return Some((depth, false));
    }
    listed(caps.y420_also)
        .then(depth_420)
        .flatten()
        .map(|depth| (depth, true))
}

/// A requested output must be declared for this mode. A 4:2:0-only
/// mode never becomes RGB/444/422 under an explicit override.
pub(crate) fn hdmi_encodings(
    caps: HdmiCaps,
    t: &Timing,
    requested: crate::amdgpu_hdr::ColorFormat,
) -> impl Iterator<Item = crate::amdgpu_hdr::PixelEncoding> {
    use crate::amdgpu_hdr::PixelEncoding as E;
    let vic = narf_edid::modes::match_cea_mode(edid_mode(t));
    let listed = move |map: [u64; 4]| vic != 0 && map[usize::from(vic / 64)] & 1 << (vic % 64) != 0;
    let only420 = listed(caps.y420_only);
    [E::Rgb, E::Ycbcr444, E::Ycbcr422, E::Ycbcr420]
        .into_iter()
        .filter(move |&e| {
            let policy = requested
                .encoding()
                .map_or(e == E::Rgb || e == E::Ycbcr420, |want| want == e);
            policy
                && match e {
                    E::Rgb => !only420,
                    E::Ycbcr444 => !only420 && caps.ycbcr444,
                    E::Ycbcr422 => !only420 && caps.ycbcr422,
                    E::Ycbcr420 => only420 || listed(caps.y420_also),
                }
        })
}
pub(crate) fn hdmi_depths(
    caps: HdmiCaps,
    e: crate::amdgpu_hdr::PixelEncoding,
    max_bpc: u8,
) -> impl Iterator<Item = (u8, otg::ColorDepth)> {
    use crate::amdgpu_hdr::PixelEncoding as E;
    let (dc30, dc36) = match e {
        E::Ycbcr420 => (caps.dc30_420, caps.dc36_420),
        E::Ycbcr444 => (caps.dc_y444 && caps.dc30, caps.dc_y444 && caps.dc36),
        E::Ycbcr422 => (true, true), // HDMI1.3 §6.5: deep-color bits are irrelevant.
        _ => (caps.dc30, caps.dc36),
    };
    [
        (12, dc36, otg::ColorDepth::Bpc12),
        (10, dc30, otg::ColorDepth::Bpc10),
        (8, true, otg::ColorDepth::Bpc8),
    ]
    .into_iter()
    .filter(move |&(bpc, declared, _)| bpc <= max_bpc && declared)
    .map(|(bpc, _, depth)| (bpc, depth))
}

pub fn hdmi_avi(caps: HdmiCaps, t: &Timing) -> otg::Avi {
    use narf_edid::modes::{cea_aspect, hdmi_aspect, match_cea_mode, match_hdmi_mode};
    let mode = edid_mode(t);
    let hdmi_vic = if caps.hdmi { match_hdmi_mode(mode) } else { 0 };
    let vic = if hdmi_vic != 0 {
        0
    } else {
        match_cea_mode(mode)
    };
    let aspect = match (vic, hdmi_vic) {
        (0, 0) => 0,
        (0, h) => hdmi_aspect(h),
        (v, _) => cea_aspect(v),
    };
    let hdmi2 = caps.scdc || caps.ycbcr420;
    let listed = caps.vics[usize::from(vic / 64)] & 1 << (vic % 64) != 0;
    otg::Avi {
        vic: if !hdmi2 && vic > 64 && !listed {
            0
        } else {
            vic
        },
        aspect: if aspect <= 2 { aspect } else { 0 },
        qs: caps.qs,
        hdmi_vic,
    }
}

/// Whether an HDMI sink can take `khz` as 8-bpc RGB TMDS: within a declared
/// VSDB Max_TMDS_Clock, and above 340 MHz only with SCDC and an HF rate that
/// covers it (DRM's scrambling-support rule).
pub fn hdmi_fits(caps: HdmiCaps, khz: u32) -> bool {
    if khz > otg::TMDS_MAX_KHZ {
        return false;
    }
    if khz <= otg::TMDS_SCRAMBLE_KHZ {
        return caps.vsdb_max_khz == 0 || khz <= caps.vsdb_max_khz;
    }
    caps.scdc && khz <= caps.forum_max_khz
}

/// The base block's preferred mode. Extension blocks follow the base block in
/// the scanned EDID; the base parser takes exactly one 128-byte block.
fn preferred(edid: &[u8]) -> Option<Timing> {
    narf_edid::Block::parse(edid.get(..128)?)
        .ok()
        .and_then(|b| b.preferred_mode())
        .and_then(|d| crate::amdgpu_dcn_display::timing_from_edid(&d).ok())
}

/// The deepest RGB depth up to `max_bpc` the sink declares and whose TMDS
/// character clock it can take, stepping down by 2 bpc like amdgpu_dm's
/// stream validation; None if not even 8 bpc fits.
pub fn hdmi_depth(caps: HdmiCaps, pixel_khz: u32, max_bpc: u8) -> Option<otg::ColorDepth> {
    use crate::amdgpu_dmub_navi48::TmdsDepth;
    [
        (12, caps.dc36, otg::ColorDepth::Bpc12, TmdsDepth::Bpc12),
        (10, caps.dc30, otg::ColorDepth::Bpc10, TmdsDepth::Bpc10),
        (8, true, otg::ColorDepth::Bpc8, TmdsDepth::Bpc8),
    ]
    .into_iter()
    .find(|&(bpc, declared, _, tmds)| {
        bpc <= max_bpc && declared && hdmi_fits(caps, tmds.character_khz(pixel_khz))
    })
    .map(|(_, _, depth, _)| depth)
}

/// The tuple tests compare: depth, 4:2:0 and FRL rate of `hdmi_stream` at
/// DCN401's nominal DISPCLK, without its DSC configuration.
#[cfg(feature = "kernel-test")]
pub fn hdmi_output(
    caps: HdmiCaps,
    t: &Timing,
    max_bpc: u8,
    frl_cap: Option<FrlRate>,
    audio: Option<otg::AudioInfo>,
) -> Option<(otg::ColorDepth, bool, Option<FrlRate>)> {
    hdmi_stream(caps, t, max_bpc, frl_cap, audio, NOMINAL_DISPCLK_KHZ)
        .map(|s| (s.depth, s.encoding.is_420(), s.frl))
}

/// How an HDMI stream leaves: its depth, 4:2:0, FRL link and DSC.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HdmiStream {
    pub depth: otg::ColorDepth,
    pub encoding: crate::amdgpu_hdr::PixelEncoding,
    pub frl: Option<FrlRate>,
    pub dsc: Option<crate::amdgpu_dsc::DscConfig>,
}

/// How an HDMI sink carries `t`: TMDS where `hdmi_format` finds a depth
/// (Linux keeps TMDS whenever it suffices), else FRL at `frl_cap` (none
/// when FRL is off or taken): RGB first unless the mode is 4:2:0-only,
/// then 4:2:0 where declared, each from the deepest declared depth up to
/// `max_bpc` down, as amdgpu_dm_create_validate_stream_for_sink tries them.
/// At each, as apply_dsc_policy_for_stream does for SIGNAL_TYPE_HDMI_FRL,
/// a stream whose raw bandwidth exceeds `frl_cap`'s is compressed from
/// that depth for a sink with an HF DSC decoder (`frl_dsc`, which needs
/// DSC_10bpc or DSC_12bpc for the deeper inputs; the native DSC path takes
/// RGB only, so 4:2:0 compressed streams are passed over), and any other is
/// carried uncompressed at the lowest carrying rate. A depth DSC cannot
/// form fails validation and the next is tried. FRL
/// reserves bandwidth for the sink's supported LPCM modes (layout 0 at SD
/// timings).
pub fn hdmi_stream(
    caps: HdmiCaps,
    t: &Timing,
    max_bpc: u8,
    frl_cap: Option<FrlRate>,
    audio: Option<otg::AudioInfo>,
    max_dispclk_khz: u32,
) -> Option<HdmiStream> {
    hdmi_stream_candidates(caps, t, max_bpc, frl_cap, audio, max_dispclk_khz)
        .into_iter()
        .next()
}

fn hdmi_stream_candidates(
    caps: HdmiCaps,
    t: &Timing,
    max_bpc: u8,
    frl_cap: Option<FrlRate>,
    audio: Option<otg::AudioInfo>,
    max_dispclk_khz: u32,
) -> Vec<HdmiStream> {
    hdmi_candidates(
        caps,
        t,
        max_bpc,
        frl_cap,
        audio,
        max_dispclk_khz,
        crate::amdgpu_hdr::ColorFormat::Auto,
    )
}

/// Complete link candidates for a connector property, retaining that
/// property during depth fallback and joint native admission.
#[allow(clippy::too_many_arguments)]
pub fn hdmi_candidates(
    caps: HdmiCaps,
    t: &Timing,
    max_bpc: u8,
    frl_cap: Option<FrlRate>,
    audio: Option<otg::AudioInfo>,
    max_dispclk_khz: u32,
    requested: crate::amdgpu_hdr::ColorFormat,
) -> Vec<HdmiStream> {
    let max_bpc = if narf_edid::modes::match_cea_mode(edid_mode(t)) == 1 {
        max_bpc.min(8)
    } else {
        max_bpc
    };
    let mut tmds = Vec::new();
    for encoding in hdmi_encodings(caps, t, requested) {
        for (bpc, depth) in hdmi_depths(caps, encoding, max_bpc) {
            let pixel_khz = t.pixel_clock_khz >> u32::from(encoding.is_420());
            let clock = if encoding.is_422() {
                pixel_khz
            } else {
                pixel_khz.saturating_mul(u32::from(bpc)) / 8
            };
            if hdmi_fits(caps, clock) {
                tmds.push(HdmiStream {
                    depth,
                    encoding,
                    frl: None,
                    dsc: None,
                });
            }
        }
    }
    if !tmds.is_empty() {
        return tmds;
    }
    let Some(cap) = frl_cap else {
        return Vec::new();
    };
    let mut out = Vec::new();
    let avi = hdmi_avi(caps, t);
    let stream_vic = crate::amdgpu_dsc::Vic {
        cta: avi.vic,
        hdmi: avi.hdmi_vic,
    };
    // `cap` is the retained verified link limit. Do not re-read the mutable
    // global FRL policy while refining a previously selected stream.
    let dsc_caps = caps.dsc.filter(|d| d.max_frl_rate > 0).map(|d| {
        (
            crate::amdgpu_dsc::DscSinkCaps::from_hdmi(&d),
            d.max_frl_rate,
        )
    });
    let audio = frl_audio(
        audio.and_then(|a| otg::frl_audio_info(a, t.v_active)),
        t.v_active,
    );
    for encoding in hdmi_encodings(caps, t, requested) {
        for (bpc, depth) in hdmi_depths(caps, encoding, max_bpc) {
            // dc_bandwidth_in_kbps_from_timing on the FRL link against
            // dc_link_frl_bandwidth_kbps of the verified cap.
            let raw = u64::from(t.pixel_clock_khz)
                * u64::from(bpc)
                * if encoding.is_422() { 2 } else { 3 }
                / if encoding.is_420() { 2 } else { 1 };
            if raw > cap.kbps() {
                if let Some((sink, max_rate)) = &dsc_caps {
                    if encoding.is_rgb() {
                        let dispclk = max_dispclk_khz;
                        if let Some((rate, cfg)) =
                            frl_dsc(t, sink, *max_rate, cap, audio, dispclk, stream_vic, bpc)
                        {
                            out.push(HdmiStream {
                                depth,
                                encoding,
                                frl: Some(rate),
                                dsc: Some(cfg),
                            });
                        }
                    }
                    // A compressed stream DSC cannot form fails validation.
                    continue;
                }
            }
            if let Some(rate) = frl_link_in(t, bpc, encoding, cap, audio) {
                out.push(HdmiStream {
                    depth,
                    encoding,
                    frl: Some(rate),
                    dsc: None,
                });
            }
        }
    }
    out
}

/// The bits per component of an output depth.
pub(super) fn depth_bpc(depth: otg::ColorDepth) -> u8 {
    match depth {
        otg::ColorDepth::Bpc8 => 8,
        otg::ColorDepth::Bpc10 => 10,
        otg::ColorDepth::Bpc12 => 12,
    }
}

/// First routed DP port whose sink answered with DPCD and an EDID preferred
/// mode the DCN timing model accepts, at the sink's maximum link; failing
/// that, the first HDMI sink whose preferred mode fits TMDS, at the deepest
/// depth up to `max_bpc` that fits.
pub fn select(
    paths: &[inventory::Path],
    ports: &[display::Port],
    max_bpc: u8,
    want: Option<Timing>,
) -> Result<Selection, ModesetError> {
    Ok(select_all(paths, ports, max_bpc, &|_| want)?[0])
}

/// Displays one configuration lights at most: one per pipe.
pub const MAX_DISPLAYS: usize = 4;

/// Every lightable sink, as `select` judges each: the DP ports in board
/// order, then the HDMI ports, at most `MAX_DISPLAYS`. `want(port)` is the
/// timing asked of that port's sink, used where the sink lists and fits it.
/// `max_bpc` (`amdgpu.max_bpc`) bounds every sink's depth, and each port's
/// connector "max bpc" (`requested_bpc`) its own, as amdgpu_dm caps the
/// stream with the connector state's max_requested_bpc.
/// Empty is an error: `Link` when some sink's mode could not be carried.
pub fn select_all(
    paths: &[inventory::Path],
    ports: &[display::Port],
    max_bpc: u8,
    want: &dyn Fn(usize) -> Option<Timing>,
) -> Result<Vec<Selection>, ModesetError> {
    select_all_for_format(paths, ports, max_bpc, want, &requested_color_format)
}
fn select_all_for_format(
    paths: &[inventory::Path],
    ports: &[display::Port],
    max_bpc: u8,
    want: &dyn Fn(usize) -> Option<Timing>,
    requested_format: &dyn Fn(usize) -> crate::amdgpu_hdr::ColorFormat,
) -> Result<Vec<Selection>, ModesetError> {
    // The requested mode where the sink lists it and it fits, else the
    // preferred one.
    let pick = |index: usize, edid: &[u8], fits: &dyn Fn(&Timing) -> bool| {
        want(index)
            .filter(|w| edid_timings(edid).contains(w) && fits(w))
            .or_else(|| preferred(edid))
    };
    let mut link_short = false;
    let mut out = Vec::new();
    for port in ports {
        if port.path.connector != inventory::Connector::DisplayPort {
            continue;
        }
        let Ok(sink) = &port.sink else { continue };
        let Some(caps) = dp_caps(&port.path, sink) else {
            continue;
        };
        let Some(index) = paths.iter().position(|p| *p == port.path) else {
            continue;
        };
        // The depths create_validate_stream_for_sink tries, deepest first:
        // at each, uncompressed whenever a link carries the mode (Linux
        // enables DSC only when needed), otherwise DSC at that depth for the
        // maximum link, on the link its compressed bandwidth needs. The
        // connector's max_requested_bpc caps them.
        let depths = dp_depths(&sink.edid, max_bpc.min(requested_bpc(index, None)));
        let Some(timing) = pick(index, &sink.edid, &|t| {
            dp_sst_stream(t, caps, &depths, NOMINAL_DISPCLK_KHZ).is_some()
        }) else {
            continue;
        };
        let Some(edid) = sink.edid.get(..128).and_then(|b| b.try_into().ok()) else {
            continue;
        };
        let Some(DpSstStream {
            lanes,
            rate,
            dsc,
            depth,
        }) = dp_sst_stream(&timing, caps, &depths, NOMINAL_DISPCLK_KHZ)
        else {
            link_short = true;
            continue;
        };
        out.push(Selection {
            color_format: crate::amdgpu_hdr::ColorFormat::Auto,
            port: index,
            timing,
            lanes,
            rate,
            caps,
            edid,
            hdmi: false,
            scdc: false,
            depth,
            // HPO exposes only LPCM rates fitting its blanking budget; a
            // compressed stream's at its DSC bits per pixel and slices, as
            // build_audio_output hands dsc_cfg to check_audio_bandwidth_dp.
            audio: sink_audio_info(&sink.edid).and_then(|info| match rate {
                DpRate::Uhbr(rate) => otg::uhbr_audio_info_with(
                    info,
                    &timing,
                    u32::from(depth_bpc(depth)),
                    otg::UhbrSettings {
                        lanes,
                        rate,
                        mst: false,
                    },
                    dsc.as_ref(),
                ),
                _ => Some(info),
            }),
            avi: otg::Avi::default(),
            limited: false,
            encoding: crate::amdgpu_hdr::PixelEncoding::from_420(false),
            frl: None,
            frl_caps: None,
            dsc,
            mst: None,
            vrr: sink
                .dpcd
                .as_ref()
                .and_then(|d| crate::amdgpu_freesync::dp_sst_caps(&sink.edid, d)),
            format: otg::SurfaceFormat::Xrgb8888,
            planes: PlaneSetup::NONE,
            colorspace: 0,
            hdr: None,
            vsc_colorimetry: sink.dpcd.as_ref().is_some_and(|d| {
                crate::amdgpu_hdr::use_vsc_sdp_for_colorimetry(d[0], sink.dprx_feature)
            }),
        });
    }
    let mut frl_free = true;
    for port in ports {
        if port.path.connector != inventory::Connector::HdmiTypeA {
            continue;
        }
        let Ok(sink) = &port.sink else { continue };
        let caps = hdmi_caps(&sink.edid);
        if !caps.hdmi {
            continue;
        }
        let Some(index) = paths.iter().position(|p| *p == port.path) else {
            continue;
        };
        // DCN401 has one HPO FRL encoder: one FRL display at most.
        let frl_cap = frl_cap(caps).filter(|_| frl_free);
        let max_bpc = max_bpc.min(requested_bpc(index, None));
        let audio = sink_audio_info(&sink.edid);
        let color_format = requested_format(index);
        let Some(timing) = pick(index, &sink.edid, &|t| {
            !hdmi_candidates(
                caps,
                t,
                max_bpc,
                frl_cap,
                audio,
                NOMINAL_DISPCLK_KHZ,
                color_format,
            )
            .is_empty()
        }) else {
            continue;
        };
        let Some(edid) = sink.edid.get(..128).and_then(|b| b.try_into().ok()) else {
            continue;
        };
        let Some(HdmiStream {
            depth,
            encoding,
            frl,
            dsc,
        }) = hdmi_candidates(
            caps,
            &timing,
            max_bpc,
            frl_cap,
            audio,
            NOMINAL_DISPCLK_KHZ,
            color_format,
        )
        .into_iter()
        .next()
        else {
            link_short = true;
            continue;
        };
        frl_free &= frl.is_none();
        out.push(Selection {
            port: index,
            timing,
            lanes: 0,
            rate: DpRate::Legacy(LinkRate::Rbr),
            // A compressed FRL stream keeps the sink's HF DSC decoder for
            // final configuration admission.
            caps: DpCaps {
                dsc: dsc.and(frl_dsc_caps(caps)).map(|(sink, _)| sink),
                ..DpCaps::NONE
            },
            edid,
            hdmi: true,
            color_format,
            scdc: caps.scdc,
            depth,
            audio: if frl.is_some() {
                audio.and_then(|a| otg::frl_audio_info(a, timing.v_active))
            } else {
                audio
            },
            avi: hdmi_avi(caps, &timing),
            limited: false,
            encoding,
            frl,
            frl_caps: frl.and(frl_cap).map(|cap| (caps, cap)),
            dsc,
            mst: None,
            // HDMI capability comes from the retained firmware EDID parser.
            vrr: sink.hdmi_vrr_range(),
            format: otg::SurfaceFormat::Xrgb8888,
            planes: PlaneSetup::NONE,
            colorspace: 0,
            hdr: None,
            vsc_colorimetry: false,
        });
    }
    out.truncate(MAX_DISPLAYS);
    if out.is_empty() {
        return Err(if link_short {
            ModesetError::Link
        } else {
            ModesetError::NoSink
        });
    }
    Ok(out)
}

/// DML's generic model allows 5760 pixels per DSC. Native DSC401 hardware
/// exposes 5184; validate each final ODM split after Vmin/plane allocation.
/// This must never be inferred from timing or from theoretical Vmin support.
pub(crate) fn admit_native_modes(
    soc: &dml::Soc,
    modes: &[dml::Mode],
) -> Result<Vec<dml::Plan>, dml::Error> {
    let plans = dml::admit_native(soc, modes)?;
    if plans.iter().any(|p| {
        p.mode.dsc.is_some_and(|d| {
            let pipes = u32::from(p.pipes);
            !(1..=4).contains(&pipes)
                || d.slices % pipes != 0
                || d.slices > 4 * pipes
                || pipes == 3 && d.slices != 12
                || p.mode.timing.h_active > dml::DSC401_MAX_IMAGE_WIDTH * pipes
        })
    }) {
        return Err(dml::Error::Unsupported);
    }
    Ok(plans)
}

/// The largest leading run of `selections` the display pipeline can scan
/// out together, with its plans: Linux refuses a commit DML rejects, but
/// lighting a configuration as a whole, the displays that do not fit stay
/// dark instead (the last ones, so the first display stays the one `select`
/// picks). The error is the first display's alone.
#[cfg(feature = "kernel-test")]
pub fn admit_displays(
    soc: &dml::Soc,
    selections: &[Selection],
) -> Result<Vec<dml::Plan>, dml::Error> {
    let modes: Vec<dml::Mode> = selections.iter().map(selection_mode).collect();
    let mut n = modes.len().min(MAX_DISPLAYS);
    loop {
        match admit_native_modes(soc, &modes[..n]) {
            Ok(plans) => return Ok(plans),
            Err(e) if n <= 1 => return Err(e),
            Err(_) => n -= 1,
        }
    }
}

/// Link settings to try for `timing` from (`lanes`, `rate`), best first. A
/// 128b/132b link walks Linux's bandwidth-ordered fallback table from that
/// setting, as decide_fallback_link_setting's maximum bandwidth policy
/// does, but only through its 128b/132b settings: the timing (and its HPO
/// output mux) is staged for the encoding before the link trains, so a
/// mode that needs 8b/10b instead is a new selection. An 8b/10b link keeps
/// narf's ladder (`link_candidates`). Settings beyond `caps` or that cannot
/// carry the mode are never tried.
#[cfg(feature = "kernel-test")]
pub fn dp_candidates(timing: &Timing, caps: DpCaps, lanes: u8, rate: DpRate) -> Vec<(u8, DpRate)> {
    dp_candidates_bpc(timing, caps, lanes, rate, 8)
}
/// `dp_candidates` for RGB at `bpc`.
pub fn dp_candidates_bpc(
    timing: &Timing,
    caps: DpCaps,
    lanes: u8,
    rate: DpRate,
    bpc: u8,
) -> Vec<(u8, DpRate)> {
    if let DpRate::Legacy(r) = rate {
        return legacy_candidates(lanes, r, |l, r| link_fits_bpc(timing, l, r, bpc))
            .into_iter()
            .map(|(l, r)| (l, DpRate::Legacy(r)))
            .filter(|&(l, r)| dp_fits_bpc(timing, caps, l, r, bpc))
            .collect();
    }
    let usable = |(l, r): (u8, DpRate)| {
        l <= caps.lanes
            && match r {
                DpRate::Legacy(_) => false,
                DpRate::Uhbr(r) => caps.uhbr_rates().any(|u| u == r),
            }
            && dp_fits_bpc(timing, caps, l, r, bpc)
    };
    FALLBACKS
        .into_iter()
        .skip_while(|&setting| setting != (lanes, rate))
        .filter(|&setting| usable(setting))
        .collect()
}

/// Link settings to try, best first: drop the rate; below RBR halve the lanes
/// and restart from this attempt's starting rate (narf's DP fallback
/// ladder, as in `dp_link_training`). Settings that cannot carry the mode are
/// never tried.
#[cfg(feature = "kernel-test")]
pub fn link_candidates(timing: &Timing, lanes: u8, rate: LinkRate) -> Vec<(u8, LinkRate)> {
    legacy_candidates(lanes, rate, |l, r| link_fits(timing, l, r))
}

fn legacy_candidates(
    lanes: u8,
    rate: LinkRate,
    mut fits: impl FnMut(u8, LinkRate) -> bool,
) -> Vec<(u8, LinkRate)> {
    let mut out = Vec::new();
    let mut l = lanes;
    while l >= 1 {
        let mut r = Some(rate);
        while let Some(current) = r {
            if fits(l, current) {
                out.push((l, current));
            }
            r = current.next_lower();
        }
        l /= 2;
    }
    out
}

/// Preserve the staged DSC/PPS and DML plan while trying lower link settings
/// that still carry the compressed stream, as Linux's fallback keeps the
/// stream's DSC config: narf's 8b/10b ladder for an 8b/10b link, Linux's
/// bandwidth-ordered table through its 128b/132b settings for a 128b/132b
/// one. A configuration needing a different compressed bpp requires
/// re-admission.
fn selected_dp_candidates(s: &Selection) -> Vec<(u8, DpRate)> {
    let Some(cfg) = s.dsc else {
        return dp_candidates_bpc(&s.timing, s.caps, s.lanes, s.rate, depth_bpc(s.depth));
    };
    if !matches!(s.lanes, 1 | 2 | 4) {
        return Vec::new();
    }
    let usable = |l: u8, r: DpRate| l <= s.caps.lanes && dsc_fits(&s.timing, cfg, s.caps, l, r);
    match s.rate {
        DpRate::Legacy(rate) => legacy_candidates(s.lanes, rate, |l, r| {
            r as u8 <= s.caps.rate as u8 && usable(l, DpRate::Legacy(r))
        })
        .into_iter()
        .map(|(l, r)| (l, DpRate::Legacy(r)))
        .collect(),
        DpRate::Uhbr(_) => FALLBACKS
            .into_iter()
            .skip_while(|&setting| setting != (s.lanes, s.rate))
            .filter(|&(l, r)| match r {
                DpRate::Legacy(_) => false,
                DpRate::Uhbr(u) => s.caps.uhbr_rates().any(|c| c == u) && usable(l, r),
            })
            .collect(),
    }
}

fn admitted_modes(
    soc: &dml::Soc,
    lit: &[Modeset],
    k: usize,
    timings: impl IntoIterator<Item = Timing>,
    candidate: impl Fn(Timing) -> Vec<dml::Mode>,
) -> [Option<Timing>; MAX_MODES] {
    let mut joint: Vec<_> = lit.iter().map(|m| selection_mode(&m.selection)).collect();
    offered_timings(lit[k].selection.timing, timings, |t| {
        candidate(t).into_iter().any(|mode| {
            let s = &lit[k].selection;
            joint[k] = with_planes(mode, s.format, &s.planes);
            admit_native_modes(soc, &joint).is_ok()
        })
    })
}

fn offered_timings(
    current: Timing,
    timings: impl IntoIterator<Item = Timing>,
    mut admitted: impl FnMut(Timing) -> bool,
) -> [Option<Timing>; MAX_MODES] {
    let mut modes = [None; MAX_MODES];
    let mut n = 0;
    for t in timings {
        if n == MAX_MODES {
            break;
        }
        if t != current && !admitted(t) {
            continue;
        }
        modes[n] = Some(t);
        n += 1;
    }
    if !modes.contains(&Some(current)) {
        modes[n.min(MAX_MODES - 1)] = Some(current);
    }
    modes
}

/// Linear XRGB8888 pitch in pixels: 64-pixel (256-byte) aligned.
pub fn mode(timing: Timing) -> dml::Mode {
    plane_mode(timing, otg::SurfaceFormat::Xrgb8888)
}

/// A `format` plane on `timing`: its bytes per pixel and its pitch in
/// pixels, the line rounded up to whole 256-byte requests.
pub fn plane_mode(timing: Timing, format: otg::SurfaceFormat) -> dml::Mode {
    let mut mode = dml::Mode {
        hdmi: false,
        timing,
        pitch: format.pitch_bytes(timing.h_active) / format.bytes_per_pixel(),
        bytes_per_pixel: format.bytes_per_pixel(),
        encoding: crate::amdgpu_hdr::PixelEncoding::from_420(false),
        dsc: None,
        planes: [None; dml::MAX_PLANES],
    };
    // A 4:2:0 primary is never the packed full-frame plane: DML takes it
    // as the explicit plane SPL scales its chroma for.
    if format.is_video() {
        let setup = PlaneSetup {
            primary: Some(PlaneGeometry {
                src_x: 0,
                src_y: 0,
                width: timing.h_active,
                height: timing.v_active,
                dst: crate::amdgpu_dcn401_spl::Rect::new(
                    0,
                    0,
                    timing.h_active as i32,
                    timing.v_active as i32,
                ),
                rotation: crate::amdgpu_dcn401_spl::Rotation::R0,
                blend: otg::Blend::default_for(format),
                surface: otg::PlaneSurface::LINEAR,
                fb_size: (timing.h_active, timing.v_active),
                client: false,
            }),
            ..PlaneSetup::NONE
        };
        mode = with_planes(mode, format, &setup);
    }
    mode
}

impl Selection {
    /// amdgpu_dm_get_output_color_space for this stream: its Colorspace,
    /// pixel encoding (RGB, or YCbCr for 4:2:0), pixel rate and "Broadcast
    /// RGB" (`limited`).
    pub fn color_space(&self) -> crate::amdgpu_hdr::DcColorSpace {
        crate::amdgpu_hdr::output_color_space(
            self.colorspace,
            self.encoding.is_rgb(),
            false,
            self.timing.pixel_clock_khz.saturating_mul(10),
            self.limited,
        )
    }
    /// The output-format part of the blank request: depth, the color space
    /// and the range and encoding it implies.
    pub fn blank_request(&self, pipe: u8) -> otg::BlankRequest {
        use crate::amdgpu_hdr::DcColorSpace as C;
        let colorspace = self.color_space();
        otg::BlankRequest {
            pipe,
            depth: self.depth,
            limited: matches!(colorspace, C::SrgbLimited | C::Rgb2020Limited),
            encoding: self.encoding,
            colorspace,
        }
    }
    /// The HDR packet amdgpu_dm_fill_hdr_info_packet builds for this
    /// stream's connector type, while HDR_OUTPUT_METADATA is set.
    pub fn hdr_packet(&self) -> Option<crate::amdgpu_hdr::InfoPacket> {
        let connector = if self.hdmi {
            crate::amdgpu_hdr::HdrConnector::Hdmi
        } else {
            crate::amdgpu_hdr::HdrConnector::DisplayPort
        };
        self.hdr
            .as_ref()
            .map(|m| crate::amdgpu_hdr::hdr_info_packet(Some(m), connector))
    }
    /// The VSC/HDR SDPs a 128b/132b stream sends (resource_build_info_frame
    /// for a DP signal).
    pub fn uhbr_sdp(&self) -> otg::UhbrSdp {
        otg::UhbrSdp {
            vsc_colorimetry: self.vsc_colorimetry,
            hdr: self.hdr_packet(),
        }
    }
    /// A 128b/132b (UHBR) DP link.
    pub fn uhbr(&self) -> bool {
        matches!(self.rate, DpRate::Uhbr(_))
    }
    /// amdgpu_dm's vrr_supported: a VRR-capable sink whose range holds this
    /// mode's refresh. The stream then sets IGNORE_MSA_TIMING_PARAM.
    pub fn vrr_supported(&self) -> bool {
        self.mst.is_none() && self.vrr.is_some_and(|r| r.supports(&self.timing))
    }
    /// The DRR totals VRR_ENABLED runs this mode at, if any.
    pub fn drr(&self) -> Option<crate::amdgpu_freesync::Drr> {
        self.vrr
            .filter(|_| self.vrr_supported())
            .and_then(|r| crate::amdgpu_freesync::drr(&self.timing, r))
    }
}

/// The admission mode of a selected sink: its timing, as 4:2:0 output
/// when it leaves so, with its planes as DC hands them to DML21 (each
/// plane's SPL viewport, ratios and taps on the stream).
pub fn selection_mode(s: &Selection) -> dml::Mode {
    let mode = dml::Mode {
        hdmi: s.hdmi,
        encoding: s.encoding,
        dsc: s.dsc.map(|c| dml::Dsc {
            slices: c.slices_h,
            bpp_x16: c.bpp_x16,
        }),
        ..plane_mode(s.timing, s.format)
    };
    with_planes(mode, s.format, &s.planes)
}

/// `mode` (one stream's admission mode) with the planes `setup`, primary
/// in `format`: each plane as DC hands it to DML21 after SPL on the stream.
pub fn with_planes(
    mut mode: dml::Mode,
    format: otg::SurfaceFormat,
    setup: &PlaneSetup,
) -> dml::Mode {
    let (primary, overlays) = stream_planes(
        &mode.timing,
        mode.encoding.is_420(),
        format,
        setup,
        (0, otg::SplitPipes::NONE, otg::SplitPipes::NONE),
        &[None; otg::MAX_OVERLAYS],
    );
    mode.pitch = format.pitch_bytes(mode.timing.h_active) / format.bytes_per_pixel();
    mode.bytes_per_pixel = format.bytes_per_pixel();
    mode.planes = [None; dml::MAX_PLANES];
    if primary.plane.is_some() {
        mode.planes[0] = Some(primary.dml_plane());
    }
    for (slot, o) in mode.planes[1..].iter_mut().zip(overlays.iter().flatten()) {
        *slot = Some(o.dml_plane());
    }
    mode
}

/// Global clocks at least as fast as the plan's DISPCLK and DPPREFCLK.
pub fn clock_request(plan: &dml::Plan) -> clocks::Request {
    clocks::Request {
        displays: 1,
        display_khz: plan.clocks.dispclk_khz,
        dpp_khz: plan.clocks.dpprefclk_khz,
        dtb_khz: 1, // legacy DIO: lowest DTB level
        deep_sleep_dcfclk_khz: plan.clocks.deep_sleep_dcfclk_khz,
    }
}

/// DP's DPREF DTO, or for RGB TMDS the divide-by-four pixel rate (Linux's
/// dcn401_calculate_dccg_tmds_div_value) from the PHY PLL.
pub fn pipe_clock_request(pipe: u8, plan: &dml::Plan, selection: &Selection) -> dccg::Request {
    let pixel_hz = u64::from(plan.mode.timing.pixel_clock_khz) * 1000;
    dccg::Request {
        pipe,
        dpp_khz: plan.clocks.dppclk_khz,
        // dcn401_calculate_dccg_tmds_div_value: 4:2:0 divides by two. FRL
        // runs the full pixel clock from DTBCLK through the DP DTO.
        pixel: if selection.frl.is_some() {
            dccg::PixelClock::HdmiFrl { pixel_hz }
        } else if selection.hdmi {
            dccg::PixelClock::Tmds {
                divider: if plan.mode.encoding.is_420() {
                    dccg::TmdsDivider::By2
                } else {
                    dccg::TmdsDivider::By4
                },
            }
        } else {
            dccg::PixelClock::DisplayPort {
                pixel_hz: u64::from(plan.mode.timing.pixel_clock_khz) * 1000,
            }
        },
    }
}

/// The timing a selection's link needs: TMDS, DP through the DIO
/// encoders, or (for a 128b/132b link) DP through the HPO encoders.
pub fn timing_request(pipe: u8, plan: &dml::Plan, selection: &Selection) -> otg::Request {
    otg::Request {
        pipe,
        timing: plan.mode.timing,
        sync: plan.sync,
        signal: if selection.frl.is_some() {
            otg::Signal::HdmiFrl
        } else if selection.hdmi {
            otg::Signal::Tmds
        } else if selection.uhbr() {
            otg::Signal::HpoDisplayPort
        } else {
            otg::Signal::DisplayPort
        },
        encoding: plan.mode.encoding,
        dsc: selection.dsc,
        odm: otg::SplitPipes::NONE,
    }
}

/// What retiring the inherited (GOP) display found and stopped.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InheritedRetired {
    /// DIO streams whose video was active on entry.
    pub active_streams: u8,
    /// Timing generators found running after the streams were disabled.
    pub running_timing: u8,
    /// DIO frontends found routed to a DP SST backend, by bit.
    pub routed_frontends: u8,
    /// `display_paths()` indices whose transmitter firmware disable was sent.
    pub disabled_ports: u8,
}

impl ColdBoot {
    /// Retire whatever legacy DP SST output the firmware left running, in
    /// native dependency order: blank every DIO stream (a no-op when already
    /// blank), disable each board-routed DP backend that has a frontend
    /// routed to it, retire those encoders, then the planes and all timing.
    /// A port with no routed frontend is refused during planning, before any
    /// write, and skipped; any other failure stops here and quarantines.
    /// # Safety
    /// Stop every CPU writer of the inherited framebuffer's scanout role (its
    /// memory stays excluded from the pool), and exclude firmware/FAMS and
    /// concurrent display/audio/link/clock/power writers. HDMI, HPO and MST
    /// output are not retired here; their live state makes this fail.
    pub async unsafe fn retire_inherited_display(
        &mut self,
    ) -> Result<InheritedRetired, ModesetError> {
        // dcn401_prepare_bandwidth: pinned before any configuration change.
        self.pin_display_uclk().await?;
        let mut found = InheritedRetired {
            active_streams: 0,
            running_timing: 0,
            routed_frontends: 0,
            disabled_ports: 0,
        };
        // SAFETY: as documented; every step validates its own preconditions.
        unsafe {
            for i in 0..4 {
                if self
                    .blank_display_dp_stream(otg::DpStream::Dio(i))
                    .await?
                    .was_active
                {
                    found.active_streams |= 1 << i;
                }
            }
            let ports = self
                .display_paths()
                .map_err(|_| ModesetError::NoSink)?
                .len();
            for port in 0..ports.min(8) {
                let path = self.display_paths().map_err(|_| ModesetError::NoSink)?[port];
                if path.connector != inventory::Connector::DisplayPort {
                    continue;
                }
                match self.disable_display_dp_sst(port).await {
                    Ok(d) => {
                        found.routed_frontends |= 1 << d.frontend;
                        if d.command_sent {
                            found.disabled_ports |= 1 << port;
                        }
                    }
                    // Planning refusals (no single routed frontend) write
                    // nothing and leave the owner reusable.
                    Err(otg::Error::Unsupported)
                        if self
                            .display_timing_status()
                            .is_ok_and(|s| s.state.reusable()) => {}
                    Err(e) => return Err(e.into()),
                }
            }
            // An active stream must have been found behind some backend.
            if found.active_streams & !found.routed_frontends != 0 {
                return Err(ModesetError::Display(otg::Error::Busy));
            }
            for i in 0..4 {
                if found.routed_frontends & 1 << i != 0 {
                    self.retire_display_dp_encoder(otg::DpStream::Dio(i))
                        .await?;
                }
            }
            self.retire_display_planes().await?;
            // Only running generators: an idle (or soft-reset) OTG needs none.
            let running = self.display_running_timing()?;
            found.running_timing = running;
            for pipe in crate::amdgpu_rdna4::pipe_pool().pipes() {
                if running & 1 << pipe != 0 {
                    self.retire_display_timing(pipe).await?;
                }
            }
        }
        Ok(found)
    }
    /// Light the first answering DP SST sink at its preferred mode as CRTC
    /// `crtc`'s stream, on the head pipe it acquires with no display lit,
    /// with `fill(y, row)` supplying each visible row before fetch starts.
    /// # Safety
    /// Inherited display consumers must be retired and every display of
    /// this owner stopped. Withdraw and drain all CPU views of retained
    /// surfaces; leave each activation unpublished until success.
    /// Exclude firmware/FAMS and concurrent
    /// display/hub/VM/IRQ/clock/reset/power/link writers; retain every owner
    /// and any allocations this API has not reclaimed, including on cancellation.
    /// A returned failure
    /// attempts to unwind checkpointed startup and retire the unpublished pipe
    /// using native proofs. Failed/in-flight owners and uncertain allocations
    /// stay held.
    pub async unsafe fn modeset_display(
        &mut self,
        crtc: u8,
        fill: impl FnMut(u32, &mut [u32]) + Send,
    ) -> Result<Modeset, ModesetError> {
        // SAFETY: the caller's obligations.
        unsafe { self.modeset_display_mode(crtc, fill, None) }.await
    }
    /// `modeset_display` in `want` when the selected sink lists that timing
    /// and it fits (one of a previous `Modeset::modes`), else the preferred
    /// mode. One display only, CRTC `crtc`'s.
    /// # Safety
    /// As for `modeset_display`.
    pub async unsafe fn modeset_display_mode(
        &mut self,
        crtc: u8,
        mut fill: impl FnMut(u32, &mut [u32]) + Send,
        want: Option<Timing>,
    ) -> Result<Modeset, ModesetError> {
        // dcn401_prepare_bandwidth: pinned before any configuration change.
        self.pin_display_uclk().await?;
        // A link verified below the sink's caps selects and admits again
        // (new DSC geometry included); each round lowers that link.
        for _ in 0..VERIFY_ROUNDS {
            // SAFETY: the caller's obligations.
            match unsafe { self.modeset_display_once(crtc, &mut fill, want) }.await {
                Err(ModesetError::LinkReduced) => continue,
                result => return result,
            }
        }
        Err(ModesetError::Link)
    }
    /// One selection/admission/lighting round of `modeset_display_mode`.
    /// # Safety
    /// As for `modeset_display`.
    async unsafe fn modeset_display_once(
        &mut self,
        crtc: u8,
        mut fill: impl FnMut(u32, &mut [u32]) + Send,
        want: Option<Timing>,
    ) -> Result<Modeset, ModesetError> {
        self.teardowns.check_idle()?;
        self.modesets.check_stopped()?;
        let count = crate::amdgpu_rdna4::pipe_pool().count();
        if crtc >= count {
            return Err(ModesetError::Display(otg::Error::Invalid));
        }
        // Every display stopped: no current state to prefer.
        let current = crate::amdgpu_dcn401_resource::DcState::new(count);
        let ports = self.scan_display().await.map_err(ModesetError::Boot)?;
        let paths = self
            .display_paths()
            .map_err(|_| ModesetError::NoSink)?
            .to_vec();
        let mut selection = select(&paths, &ports, max_bpc(), want)?;
        selection.limited = limited_range(broadcast_rgb()) && selection.encoding.is_rgb();
        selection.format = plane_format(crtc);
        selection.planes = plane_setup(crtc);
        (selection.colorspace, selection.hdr) = output_color(crtc);
        let head = *head_pipes(&current, &[crtc])
            .first()
            .ok_or(otg::Error::Invalid)?;
        self.select_display(head)?;
        let soc = self.prepare_configuration(&[selection]).await?;
        let (chosen, plans) = self.refine_configuration(&soc, &[selection])?;
        selection = chosen[0];
        let output = self.stream_output(&selection)?;
        let acquired = light_pipes(
            &current,
            &[StreamPipes::of(crtc, &selection, &plans[0]).on(output)],
        )?;
        let (pipe, extra) = acquired[0];
        self.prepare_pipes(&[selection], &plans, &[pipe], &[extra])
            .await?;
        // SAFETY: the caller's obligations.
        let mut lit = unsafe {
            self.light(
                pipe,
                crtc,
                extra,
                &selection,
                &plans[0],
                &mut |_, y, row| fill(y, row),
            )
        }
        .await?;
        lit.modes = self.offered_modes(
            &soc,
            core::slice::from_ref(&lit),
            0,
            &edid_of(&ports, &paths, &selection),
        );
        self.modesets.retain(lit.clone());
        Ok(lit)
    }
    /// Light every lightable sink (`select_all`) as one configuration, each
    /// the stream of the CRTC `crtc_of` gives its port, on the head pipe
    /// that stream acquires (its display slot too): sinks on ports without
    /// a CRTC stay dark. The largest leading set the pipeline
    /// admits together (`refine_configuration`) is lit, its clocks programmed once
    /// for all of them, then each display through the same steps as one
    /// display alone, next to the ones already lit. `want(port)` is the
    /// timing asked of that port's sink; `fill(pipe, y, row)` supplies each
    /// visible row before that display's fetch starts. If a display fails to
    /// light, the ones before it stay lit and are returned with the failure.
    /// Completed displays remain in display_modesets even when this future is
    /// cancelled before returning their configuration.
    /// # Safety
    /// As for `modeset_display`: every display of this owner stopped.
    pub async unsafe fn modeset_displays(
        &mut self,
        fill: impl FnMut(u8, u32, &mut [u32]) + Send,
        want: impl Fn(usize) -> Option<Timing>,
        crtc_of: impl Fn(usize) -> Option<u8>,
    ) -> Result<Configuration, ModesetError> {
        // dcn401_prepare_bandwidth: pinned before any configuration change.
        self.pin_display_uclk().await?;
        let current =
            crate::amdgpu_dcn401_resource::DcState::new(crate::amdgpu_rdna4::pipe_pool().count());
        // SAFETY: the caller's obligations.
        unsafe { self.modeset_routed(fill, want, crtc_of, &[], &current) }.await
    }
    /// `modeset_displays` with the MST branches of the DP ports `mst` names
    /// (each its own topology manager and payload table, as amdgpu_dm keeps
    /// one per DP connector) beside the board's SST/HDMI sinks, all one
    /// configuration: each branch started and probed, board sinks (those
    /// roots excluded) and every branch's end devices selected (each link's
    /// time slots and PBN its own), then clocks and joint DML admission for
    /// every stream on every port, and each display lit on its head pipe.
    /// Board port p is CRTC `crtc_of(p)`'s stream at `want(p)`; end device
    /// k behind route r CRTC `r.crtcs[k]`'s at `r.want(k)`. Ports and CRTCs
    /// must be distinct. Admission truncates in CRTC order. Dark board sinks
    /// and end devices are admitted beside every running stream. Pipes are
    /// acquired as DC does over `current`, the configuration this one
    /// replaces as one commit (`dc_state` of the displays the caller
    /// stopped for it; empty for a first lighting).
    /// # Safety
    /// As for `modeset_displays`.
    pub async unsafe fn modeset_routed(
        &mut self,
        mut fill: impl FnMut(u8, u32, &mut [u32]) + Send,
        want: impl Fn(usize) -> Option<Timing>,
        crtc_of: impl Fn(usize) -> Option<u8>,
        mst: &[MstRoute<'_>],
        current: &crate::amdgpu_dcn401_resource::DcState,
    ) -> Result<Configuration, ModesetError> {
        // dcn401_prepare_bandwidth: pinned before any configuration change.
        self.pin_display_uclk().await?;
        // As `modeset_display_mode`: when the first display's link verifies
        // lower, nothing is lit yet and the configuration is chosen again.
        // A later display's reduction is returned in `failed`.
        for _ in 0..VERIFY_ROUNDS {
            // SAFETY: the caller's obligations.
            match unsafe { self.modeset_displays_once(&mut fill, &want, &crtc_of, mst, current) }
                .await
            {
                Err(ModesetError::LinkReduced) => continue,
                result => return result,
            }
        }
        Err(ModesetError::Link)
    }
    /// One selection/admission/lighting round of `modeset_displays`.
    /// # Safety
    /// As for `modeset_displays`.
    async unsafe fn modeset_displays_once(
        &mut self,
        mut fill: impl FnMut(u8, u32, &mut [u32]) + Send,
        want: impl Fn(usize) -> Option<Timing>,
        crtc_of: impl Fn(usize) -> Option<u8>,
        mst: &[MstRoute<'_>],
        current: &crate::amdgpu_dcn401_resource::DcState,
    ) -> Result<Configuration, ModesetError> {
        self.teardowns.check_idle()?;
        self.modesets.check_stopped()?;
        if mst
            .iter()
            .enumerate()
            .any(|(i, r)| mst[..i].iter().any(|q| q.port == r.port))
        {
            return Err(ModesetError::Display(otg::Error::Invalid));
        }
        self.sst_outputs.clear();
        let mut started = Vec::with_capacity(mst.len());
        for route in mst {
            started.push(crate::out_of_line::boxed!(self.start_mst_route(route)).await?);
        }
        let ports = crate::out_of_line::boxed!(self.scan_display())
            .await
            .map_err(ModesetError::Boot)?;
        let paths = self
            .display_paths()
            .map_err(|_| ModesetError::NoSink)?
            .to_vec();
        let mut mst_plans = Vec::with_capacity(mst.len());
        for (route, &started) in mst.iter().zip(&started) {
            // A branch that did not start lights nothing; its root is still
            // no board SST sink.
            let plan = if started {
                self.plan_mst_route(route, &ports, &[])?.ok()
            } else {
                None
            };
            mst_plans.push(plan.unwrap_or(super::mst::MstPlan {
                port: route.port,
                caps: None,
                devices: Vec::new(),
                selections: Vec::new(),
            }));
        }
        // An MST root is its branch's, never a board SST sink.
        let roots: Vec<_> = mst
            .iter()
            .filter_map(|r| paths.get(r.port).copied())
            .collect();
        let board: Vec<display::Port> = ports
            .iter()
            .filter(|p| !roots.contains(&p.path))
            .cloned()
            .collect();
        self.update_sst_outputs(None, &paths, &board, &[]);
        let routed: Vec<(Selection, u8)> = match select_all(&paths, &board, max_bpc(), &want) {
            Ok(selections) => selections,
            // A connected sink without a carrying preferred mode can still
            // offer other modes; an all-off configuration has no stream work.
            Err(ModesetError::NoSink | ModesetError::Link) => Vec::new(),
            Err(e) => return Err(e),
        }
        .into_iter()
        .filter_map(|s| {
            let count = crate::amdgpu_rdna4::pipe_pool().count();
            Some((s, crtc_of(s.port).filter(|&c| c < count)?))
        })
        .collect();
        let mst_streams: Vec<_> = mst_plans.iter().map(|p| p.selections.as_slice()).collect();
        let routed = route_streams(routed, &mst_streams)?;
        let (mut selections, crtcs): (Vec<Selection>, Vec<u8>) = routed.into_iter().unzip();
        // "Broadcast RGB" is RGB's: YCbCr is limited range by itself.
        let limited = limited_range(broadcast_rgb());
        for (s, &crtc) in selections.iter_mut().zip(&crtcs) {
            s.limited = limited && s.encoding.is_rgb();
            s.format = plane_format(crtc);
            s.planes = plane_setup(crtc);
            (s.colorspace, s.hdr) = output_color(crtc);
        }
        // Scan from the first stream's OTG master (any pool pipe when none).
        let first = head_pipes(current, &crtcs).first().copied().unwrap_or(0);
        self.select_display(first)?;
        let soc = crate::out_of_line::boxed!(self.prepare_configuration(&selections)).await?;
        self.update_sst_outputs(Some(&soc), &paths, &board, &[]);
        if selections.is_empty() {
            for plan in &mst_plans {
                self.finish_mst_plan(plan, &soc, &[]);
            }
            return Ok(Configuration {
                displays: Vec::new(),
                failed: None,
            });
        }
        let (selections, plans) = self.refine_configuration(&soc, &selections)?;
        // amdgpu_dm's atomic check: the admitted streams added in CRTC order
        // with their OTG masters, their planes, DML's pipe counts mapped.
        let streams: Vec<StreamPipes> = selections
            .iter()
            .zip(&plans)
            .zip(&crtcs)
            .map(|((s, plan), &crtc)| Ok(StreamPipes::of(crtc, s, plan).on(self.stream_output(s)?)))
            .collect::<Result<_, ModesetError>>()?;
        let (pipes, extra): (Vec<u8>, Vec<DisplayPipes>) =
            light_pipes(current, &streams)?.into_iter().unzip();
        crate::out_of_line::boxed!(self.prepare_pipes(&selections, &plans, &pipes, &extra)).await?;
        let mut lit = Vec::with_capacity(selections.len());
        let mut failed = None;
        for ((((selection, plan), &pipe), &crtc), &extra) in selections
            .iter()
            .zip(&plans)
            .zip(&pipes)
            .zip(&crtcs)
            .zip(&extra)
        {
            // SAFETY: the caller's obligations; every earlier display is lit
            // in its own slot and left to it by each step. Boxed: lighting's
            // state is tens of KiB, inline it sat in this frame.
            match crate::out_of_line::boxed!(unsafe {
                self.light(pipe, crtc, extra, selection, plan, &mut fill)
            })
            .await
            {
                Ok(m) => lit.push(m),
                Err(e) if lit.is_empty() => return Err(e),
                Err(e) => {
                    failed = Some(e);
                    break;
                }
            }
        }
        for k in 0..lit.len() {
            let s = lit[k].selection;
            let edid = match (mst_plans.iter().find(|p| p.port == s.port), s.mst) {
                (Some(plan), Some(_)) => Self::mst_plan_edid(plan, &s).unwrap_or_default(),
                _ => edid_of(&ports, &paths, &s),
            };
            lit[k].modes = self.offered_modes(&soc, &lit, k, &edid);
            self.modesets.retain(lit[k].clone());
        }
        self.update_sst_outputs(Some(&soc), &paths, &board, &lit);
        if failed.is_none() {
            let running: Vec<_> = lit.iter().map(|m| m.selection).collect();
            for plan in &mst_plans {
                self.finish_mst_plan(plan, &soc, &running);
            }
        }
        Ok(Configuration {
            displays: lit,
            failed,
        })
    }
    /// Query the DPM levels admission needs, install clock floors for a
    /// nonempty configuration, and return the board's admission inputs.
    pub(super) async fn prepare_configuration(
        &mut self,
        selections: &[Selection],
    ) -> Result<dml::Soc, ModesetError> {
        // An all-off MST branch still needs real board limits to enumerate
        // modes. Query them without claiming a display or setting clock floors.
        if selections.is_empty() {
            self.start_display_clocks()
                .await
                .map_err(ModesetError::Clocks)?;
            return Ok(self.display_soc()?);
        }
        // Requests are clamped up to each clock's minimum.
        let floor = clocks::Request {
            displays: selections.len().clamp(1, MAX_DISPLAYS) as u8,
            display_khz: 1,
            dpp_khz: 1,
            dtb_khz: 1,
            deep_sleep_dcfclk_khz: 0,
        };
        self.prepare_display_clocks(floor)
            .await
            .map_err(ModesetError::Clocks)?;
        Ok(self.display_soc()?)
    }
    /// The configuration's global clocks (one DISPCLK/DPPREFCLK for every
    /// plan), then each display's pipe clocks on its head pipe `pipes` (and
    /// a DPP-only clock on each further ODM, MPC and overlay pipe of
    /// `extra`, at its plane's DPPCLK), all while every display is stopped.
    pub(super) async fn prepare_pipes(
        &mut self,
        selections: &[Selection],
        plans: &[dml::Plan],
        pipes: &[u8],
        extra: &[DisplayPipes],
    ) -> Result<(), ModesetError> {
        let mut request = clock_request(&plans[0]);
        request.displays = plans.len() as u8;
        // dcn401_update_clocks: an FRL stream holds DTBCLK at its highest
        // DPM level.
        if selections.iter().any(|s| s.frl.is_some()) {
            request.dtb_khz = self.top_dtb_khz()?;
        }
        self.prepare_display_clocks(request)
            .await
            .map_err(ModesetError::Clocks)?;
        for ((s, plan), &pipe) in selections.iter().zip(plans).zip(pipes) {
            self.prepare_display_pipe_clocks(pipe_clock_request(pipe, plan, s))
                .await
                .map_err(ModesetError::PipeClocks)?;
            if s.dsc.is_some() {
                self.start_display_dscclk(pipe)?;
            }
        }
        for ((s, plan), d) in selections.iter().zip(plans).zip(extra) {
            for q in d.odm {
                self.prepare_display_pipe_clocks(dccg::Request {
                    pipe: q,
                    dpp_khz: plan.clocks.dppclk_khz,
                    pixel: dccg::PixelClock::OdmSegment,
                })
                .await
                .map_err(ModesetError::PipeClocks)?;
                if s.dsc.is_some() {
                    self.start_display_dscclk(q)?;
                }
            }
            // The primary's further MPC slices: DPP-only clocks at its DPPCLK.
            for q in d.mpc {
                self.prepare_display_pipe_clocks(dccg::Request {
                    pipe: q,
                    dpp_khz: plan.clocks.dppclk_khz,
                    pixel: dccg::PixelClock::OdmSegment,
                })
                .await
                .map_err(ModesetError::PipeClocks)?;
            }
        }
        for (plan, d) in plans.iter().zip(extra) {
            for (k, o) in d.overlays.iter().enumerate() {
                let Some(o) = *o else { continue };
                let plane = plan
                    .plane(k + 1)
                    .ok_or(ModesetError::Display(otg::Error::Invalid))?;
                for pipe in o.all() {
                    self.prepare_display_pipe_clocks(dccg::Request {
                        pipe,
                        dpp_khz: plane.dppclk_khz,
                        pixel: dccg::PixelClock::OdmSegment,
                    })
                    .await
                    .map_err(ModesetError::PipeClocks)?;
                }
            }
        }
        Ok(())
    }
    /// Light CRTC `crtc`'s admitted stream on head pipe `pipe` (its display
    /// slot too), with its clocks prepared: surface, timing, OPP, DPP, MPC,
    /// requestor and deadlines, then its link, video and scanout.
    /// # Safety
    /// As for `modeset_display`, except that other displays of this owner
    /// may be lit in their own slots.
    pub(super) async unsafe fn light(
        &mut self,
        pipe: u8,
        crtc: u8,
        pipes: DisplayPipes,
        selection: &Selection,
        plan: &dml::Plan,
        fill: &mut (impl FnMut(u8, u32, &mut [u32]) + Send),
    ) -> Result<Modeset, ModesetError> {
        self.select_display(pipe)?;
        self.teardowns
            .begin_activation(pipe, pipes.odm, selection, pipes.encoders)?;
        // SAFETY: the caller owns this unpublished activation and every writer.
        match crate::out_of_line::boxed!(unsafe {
            self.light_inner(pipe, crtc, pipes, selection, plan, fill)
        })
        .await
        {
            Ok(m) => {
                // No await between native completion and retained ownership.
                // A later pipe or platform adoption can suspend or be dropped.
                self.modesets.retain(m.clone());
                self.teardowns.finish_activation(pipe, true);
                Ok(m)
            }
            Err(e) => {
                self.teardowns.finish_activation(pipe, false);
                // SAFETY: no Modeset was returned or CPU scanout published.
                // Native guards validate each checkpoint; cleanup failure
                // retains the journal and memory. Preserve the original error.
                let _ = crate::out_of_line::boxed!(unsafe { self.abort_modeset_activation(pipe) })
                    .await;
                Err(e)
            }
        }
    }
    /// The activation body, covered by light's retained in-flight marker.
    /// The selection (1.5 KiB) and plan (2.6 KiB) are borrowed: by value,
    /// each level of the lighting copied them through its frame.
    /// # Safety
    /// As for light.
    async unsafe fn light_inner(
        &mut self,
        pipe: u8,
        crtc: u8,
        pipes: DisplayPipes,
        selection: &Selection,
        plan: &dml::Plan,
        fill: &mut (impl FnMut(u8, u32, &mut [u32]) + Send),
    ) -> Result<Modeset, ModesetError> {
        let odm = pipes.odm;
        let (primary, overlays) = plane_requests(selection, pipe, &pipes);
        let (width, height) = (primary.width, primary.height);
        // Each overlay's pipe(s), bottom first.
        let stack: Vec<otg::SurfaceRequest> = overlays.iter().flatten().copied().collect();
        let overlay_pipes: Vec<u8> = stack.iter().map(|o| o.pipe).collect();
        // SAFETY: the caller's exclusion and retention obligations cover each
        // retained owner below; every step validates its own preconditions.
        unsafe {
            // The CRTC's color, for its head pipe's scanout start.
            crate::out_of_line::boxed!(self.set_display_color(pipe, crtc_color(crtc))).await?;
            crate::out_of_line::boxed!(self.retire_display_planes()).await?;
            crate::out_of_line::boxed!(self.set_display_hubp_power(pipe, true)).await?;
            for q in odm.into_iter().chain(pipes.mpc) {
                crate::out_of_line::boxed!(self.set_display_hubp_power(q, true)).await?;
            }
            for o in &stack {
                for p in core::iter::once(o.pipe).chain(o.odm).chain(o.mpc) {
                    crate::out_of_line::boxed!(self.set_display_hubp_power(p, true)).await?;
                }
            }
            crate::out_of_line::boxed!(self.prepare_display_surface(primary)).await?;
            // `fill` draws XRGB8888 rows; any other format keeps the cleared
            // surface, which is black in each of them.
            if selection.format == otg::SurfaceFormat::Xrgb8888 {
                let mut row = alloc::vec![0u32; width as usize];
                for y in 0..height {
                    fill(pipe, y, &mut row);
                    self.upload_display_surface(pipe, 0, y, &row)?;
                }
            }
            // Each overlay's surface starts cleared: transparent in its
            // alpha formats, black in the others, until DRM presents.
            for &o in &stack {
                crate::out_of_line::boxed!(self.prepare_display_surface(o)).await?;
            }
            // Every plane's apertures before any plane's DPP: a memory
            // restage keeps only the planes staged on the same context.
            crate::out_of_line::boxed!(self.prepare_display_memory(pipe)).await?;
            for &o in &overlay_pipes {
                crate::out_of_line::boxed!(self.prepare_display_memory(o)).await?;
            }
            crate::out_of_line::boxed!(self.prepare_display_timing(otg::Request {
                odm,
                ..timing_request(pipe, plan, selection)
            }))
            .await?;
            crate::out_of_line::boxed!(self.prepare_display_blank(selection.blank_request(pipe)))
                .await?;
            crate::out_of_line::boxed!(self.prepare_display_dpp(pipe)).await?;
            for &o in &overlay_pipes {
                crate::out_of_line::boxed!(self.prepare_display_dpp(o)).await?;
            }
            self.prepare_display_mpc(pipe)?;
            for &o in &overlay_pipes {
                self.prepare_display_mpc(o)?;
            }
            crate::out_of_line::boxed!(self.prepare_display_requestor_planes(
                pipe,
                &overlay_pipes,
                plan,
            ))
            .await?;
            crate::out_of_line::boxed!(self.prepare_display_deadlines(pipe, plan)).await?;
            match self.enable_display_hpd(selection.port) {
                // A board without an HPD selector still lights; monitoring
                // then reports Unsupported.
                Ok(()) | Err(otg::Error::Unsupported) => {}
                Err(e) => return Err(e.into()),
            }
            // The output the encoders were acquired on (its link settings were
            // decided before acquisition, as dp_decide_link_settings).
            let output = self.stream_output(selection)?;
            // The linked selection and scanout (4 KiB) come back boxed:
            // returned by value they sat in this frame twice, as the poll's
            // output and as the moved result.
            let linked = crate::out_of_line::boxed!(async move {
                self.start_link(*selection, pipe, pipes.encoders)
                    .await
                    .map(alloc::boxed::Box::new)
            })
            .await?;
            Ok(Modeset::new_with(|| ModesetData {
                selection: linked.0,
                pipe,
                crtc,
                output,
                encoders: pipes.encoders,
                plan: *plan,
                scanout: *linked.1,
                modes: [None; MAX_MODES],
            }))
        }
    }
    /// The timings of display `k`'s sink a later configuration could switch
    /// it to: they fit the link it trained (DP) or a TMDS depth (HDMI) and
    /// DML admits them together with the other lit displays' running modes.
    /// The running timing is always included.
    pub(super) fn offered_modes(
        &mut self,
        soc: &dml::Soc,
        lit: &[Modeset],
        k: usize,
        edid: &[u8],
    ) -> [Option<Timing>; MAX_MODES] {
        let s = lit[k].selection;
        if s.mst.is_some()
            && self.mst.get(&s.port).is_some_and(|link| {
                link.outputs.iter().flatten().any(|o| {
                    o.dsc.is_some()
                        && lit.iter().any(|m| {
                            m.selection.port == s.port
                                && m.selection.mst.is_some_and(|mst| Some(mst.sink) == o.sink)
                        })
                })
            })
        {
            return offered_timings(s.timing, edid_timings(edid), |t| {
                self.admits_mst_offered(soc, lit, k, t)
            });
        }
        let caps = hdmi_caps(edid);
        admitted_modes(soc, lit, k, edid_timings(edid), |t| {
            // How the link would carry it: HDMI may need 4:2:0.
            if s.hdmi {
                // FRL only for the display holding the HPO FRL encoder.
                let frl = s.frl.and_then(|_| frl_cap(caps));
                let audio = sink_audio_info(edid);
                let max_bpc = connector_max_bpc(s.port, None);
                [
                    crate::amdgpu_hdr::ColorFormat::Auto,
                    crate::amdgpu_hdr::ColorFormat::Ycbcr444,
                    crate::amdgpu_hdr::ColorFormat::Ycbcr422,
                ]
                .into_iter()
                .flat_map(|requested| {
                    hdmi_candidates(
                        caps,
                        &t,
                        max_bpc,
                        frl,
                        audio,
                        soc.dispclk_max_khz,
                        requested,
                    )
                })
                .map(|h| dml::Mode {
                    hdmi: true,
                    encoding: h.encoding,
                    dsc: h.dsc.map(|c| dml::Dsc {
                        slices: c.slices_h,
                        bpp_x16: c.bpp_x16,
                    }),
                    ..plane_mode(t, s.format)
                })
                .collect()
            } else if s.mst.is_some() {
                mst_offered_modes(t, &s, soc)
            } else {
                dp_offered_modes(t, &s, soc.dispclk_max_khz)
            }
        })
    }
    /// Train the selected sink down the fallback ladder from its selection,
    /// then start the frontend, video and scanout of the staged `pipe`.
    /// # Safety
    /// As for `modeset_display`, with the pipe's timing, surface and
    /// deadlines prepared and the port's PHY disabled.
    async unsafe fn start_link(
        &mut self,
        selection: Selection,
        pipe: u8,
        encoders: StreamEncoders,
    ) -> Result<(Selection, alloc::boxed::Box<otg::ScanoutRunning>), ModesetError> {
        // SAFETY: the caller's obligations; each step checks its predecessor.
        unsafe {
            let port = selection.port;
            if let Some(stream) = selection.mst {
                let mut selection = selection;
                let scanout = crate::out_of_line::boxed!(self.start_mst_stream(
                    port,
                    stream,
                    &mut selection,
                    pipe,
                    encoders
                ))
                .await?;
                return Ok((selection, scanout));
            }
            if let Some(rate) = selection.frl {
                return crate::out_of_line::boxed!(
                    self.start_frl_link(selection, rate, pipe, encoders)
                )
                .await;
            }
            if selection.hdmi {
                if selection.scdc {
                    // The sink may accept a write whose acknowledgement fails.
                    // Record its cleanup before any SCDC transaction, without
                    // inventing a native link which has not been prepared yet.
                    self.teardowns
                        .checkpoint_activation(pipe, super::TeardownStep::PreLinkScdc);
                }
                crate::out_of_line::boxed!(self.configure_scdc(&selection)).await?;
                let request = otg::HdmiLinkRequest {
                    stream: encoders.stream_enc,
                    pipe,
                    avi: selection.avi,
                    hdr: selection.hdr_packet(),
                };
                crate::out_of_line::boxed!(self.prepare_display_hdmi_link(port, request)).await?;
                self.teardowns
                    .checkpoint_activation(pipe, super::TeardownStep::Scdc);
                crate::out_of_line::boxed!(self.start_display_hdmi_video(port)).await?;
                self.teardowns
                    .checkpoint_activation(pipe, super::TeardownStep::Video);
                let scanout = crate::out_of_line::boxed!(self.start_display_scanout(pipe)).await?;
                self.teardowns
                    .checkpoint_activation(pipe, super::TeardownStep::Scanout);
                // As Linux's post-enable: audio after the stream runs.
                let mut selection = selection;
                crate::out_of_line::boxed!(self.start_stream_audio(&mut selection, true, encoders))
                    .await?;
                return Ok((selection, scanout));
            }
            if selection.uhbr() {
                return crate::out_of_line::boxed!(self.start_uhbr_link(selection, pipe, encoders))
                    .await;
            }
            let mut selection = selection;
            let mut trained = false;
            let mut refused = ModesetError::Link;
            let transmitter =
                self.display_paths().map_err(|_| ModesetError::NoSink)?[port].transmitter;
            let candidates = selected_dp_candidates(&selection);
            for &(lanes, link) in &candidates {
                let DpRate::Legacy(rate) = link else {
                    continue;
                };
                crate::out_of_line::boxed!(self.enable_display_dp_phy(
                    port,
                    otg::DpPhySettings {
                        lanes,
                        rate,
                        mst: false,
                    },
                ))
                .await?;
                match crate::out_of_line::boxed!(self.train_display_dp_link(port, false)).await {
                    Ok(_) => {
                        (selection.lanes, selection.rate) = (lanes, link);
                        trained = true;
                        break;
                    }
                    // The sink refused this link and training proved its idle
                    // exit: stop the link (sink D3, PHY off) and try the next
                    // setting, as Linux's training retries do.
                    Err(e @ otg::Error::DpTraining(_))
                        if self
                            .display_timing_status()
                            .is_ok_and(|s| s.state == otg::State::DpLinkRefused(transmitter)) =>
                    {
                        refused = e.into();
                        crate::out_of_line::boxed!(self.stop_display_dp_link(port)).await?;
                    }
                    Err(e) => return Err(e.into()),
                }
            }
            if !trained {
                if matches!(refused, ModesetError::Display(otg::Error::DpTraining(_))) {
                    crate::out_of_line::boxed!(self.verify_dp_link(&selection, &candidates))
                        .await?;
                }
                return Err(refused);
            }
            self.teardowns
                .checkpoint_activation(pipe, super::TeardownStep::Link);
            crate::out_of_line::boxed!(self.prepare_display_dp_frontend(
                port,
                otg::DpFrontendRequest {
                    vsc_colorimetry: selection.vsc_colorimetry,
                    hdr: selection.hdr_packet(),
                    ..otg::DpFrontendRequest::new(encoders.stream_enc, pipe)
                },
            ))
            .await?;
            self.teardowns
                .checkpoint_activation(pipe, super::TeardownStep::Frontend);
            crate::out_of_line::boxed!(self.start_display_dp_video(port)).await?;
            self.teardowns
                .checkpoint_activation(pipe, super::TeardownStep::Video);
            // link_set_dpms_on's enable_stream_features once the stream
            // runs; Linux ignores the AUX result.
            let _ = crate::out_of_line::boxed!(
                self.set_display_dp_ignore_msa(port, selection.vrr_supported())
            )
            .await;
            let scanout = crate::out_of_line::boxed!(self.start_display_scanout(pipe)).await?;
            self.teardowns
                .checkpoint_activation(pipe, super::TeardownStep::Scanout);
            crate::out_of_line::boxed!(self.start_stream_audio(&mut selection, false, encoders))
                .await?;
            Ok((selection, scanout))
        }
    }
    /// Audio on a stream once it runs (Linux's post-enable), on the Azalia
    /// endpoint it acquired (`encoders.audio`, find_first_free_audio of its
    /// DIO stream encoder). A stream that acquired none, or whose sink's
    /// modes leave nothing the endpoint can carry (refused before any
    /// write), lights without audio, as Linux lights a stream without
    /// stream_res.audio; `selection.audio` then records none, so teardown
    /// stops no audio.
    /// # Safety
    /// As for `start_display_audio`.
    pub(super) async unsafe fn start_stream_audio(
        &mut self,
        selection: &mut Selection,
        hdmi: bool,
        encoders: StreamEncoders,
    ) -> Result<(), ModesetError> {
        let Some(info) = selection.audio else {
            return Ok(());
        };
        let Some(endpoint) = encoders.audio else {
            selection.audio = None;
            return Ok(());
        };
        // SAFETY: the caller's obligations.
        match unsafe {
            self.start_display_audio(selection.port, hdmi, info, endpoint)
                .await
        } {
            Ok(_) => Ok(()),
            Err(otg::Error::Unsupported) => {
                selection.audio = None;
                Ok(())
            }
            Err(e) => Err(e.into()),
        }
    }
    /// dp_verify_link_cap after every carrying setting was refused: train
    /// the rest of the 8b/10b ladder from the sink's caps (no stream) and
    /// keep the first setting that trains, else Linux's fail-safe one lane
    /// at RBR, as the port's verified link; stop the link again. Returns
    /// `LinkReduced` once a lower link is recorded. Sinks with 128b/132b
    /// caps keep Linux's UHBR fallback table instead.
    async unsafe fn verify_dp_link(
        &mut self,
        selection: &Selection,
        tried: &[(u8, DpRate)],
    ) -> Result<(), ModesetError> {
        let caps = selection.caps;
        if caps.uhbr != 0 || selection.mst.is_some() || selection.hdmi {
            return Ok(());
        }
        let port = selection.port;
        let path = self.display_paths().map_err(|_| ModesetError::NoSink)?[port];
        let transmitter = path.transmitter;
        let mut trained = None;
        for (lanes, rate) in verify_ladder(caps, tried) {
            // SAFETY: the caller's obligations; the port's PHY is stopped.
            unsafe {
                self.enable_display_dp_phy(
                    port,
                    otg::DpPhySettings {
                        lanes,
                        rate,
                        mst: false,
                    },
                )
                .await?;
                match self.train_display_dp_link(port, false).await {
                    Ok(_) => {
                        self.stop_display_dp_link(port).await?;
                        trained = Some((lanes, rate));
                        break;
                    }
                    Err(otg::Error::DpTraining(_))
                        if self
                            .display_timing_status()
                            .is_ok_and(|s| s.state == otg::State::DpLinkRefused(transmitter)) =>
                    {
                        self.stop_display_dp_link(port).await?;
                    }
                    Err(e) => return Err(e.into()),
                }
            }
        }
        let Some(verified) = verified_link(caps, trained) else {
            return Ok(()); // nothing below the caps to select from
        };
        let (dpcd, edid) = self.verified_identity(port)?;
        self.record_verified_link(VerifiedLink {
            path,
            dpcd,
            edid,
            lanes: verified.0,
            rate: verified.1,
        });
        Err(ModesetError::LinkReduced)
    }
    /// The scanned DPCD and base EDID of the sink on `port`.
    fn verified_identity(&self, port: usize) -> Result<([u8; 16], [u8; 128]), ModesetError> {
        let path = self.display_paths().map_err(|_| ModesetError::NoSink)?[port];
        self.scanned_sinks
            .iter()
            .find(|(p, _, _)| *p == path)
            .map(|&(_, dpcd, edid)| (dpcd, edid))
            .ok_or(ModesetError::NoSink)
    }
    /// Replace the port's verified link.
    fn record_verified_link(&mut self, link: VerifiedLink) {
        self.verified_links.retain(|v| v.path != link.path);
        self.verified_links.push(link);
    }
    /// What encoder acquisition reads of `s`'s output: its board port as the
    /// link, its transmitter's DIG as the preferred engine, whether it is a
    /// 128b/132b DP stream, and whether it carries audio (every DP and HDMI
    /// signal is audio capable; the sink declared audio modes).
    pub(super) fn stream_output(&self, s: &Selection) -> Result<StreamOutput, ModesetError> {
        let path = self
            .display_paths()
            .map_err(|_| ModesetError::NoSink)?
            .get(s.port)
            .copied()
            .ok_or(ModesetError::NoSink)?;
        Ok(StreamOutput {
            link: u8::try_from(s.port).map_err(|_| ModesetError::NoSink)?,
            preferred_engine: path.transmitter,
            hpo_dp: !s.hdmi && s.uhbr(),
            audio: s.audio.is_some(),
        })
    }
    /// The 128b/132b half of `start_link`: train down Linux's fallback
    /// table on the HPO DP link encoder the stream's link acquired
    /// (`encoders`), then 128b/132b video on its HPO DP stream encoder and
    /// scanout. Each setting gets
    /// perform_link_training_with_retries' four attempts, the link stopped
    /// after each refusal and 50 ms more waited before each retry. LPCM
    /// capabilities are filtered again at the trained link before audio starts.
    /// # Safety
    /// As for `start_link`.
    async unsafe fn start_uhbr_link(
        &mut self,
        selection: Selection,
        pipe: u8,
        encoders: StreamEncoders,
    ) -> Result<(Selection, alloc::boxed::Box<otg::ScanoutRunning>), ModesetError> {
        let port = selection.port;
        let (Some(hpo_stream), Some(hpo_link)) =
            (encoders.hpo_dp_stream_enc, encoders.hpo_dp_link_enc)
        else {
            return Err(ModesetError::Display(otg::Error::Invalid));
        };
        let mut selection = selection;
        let mut refused = ModesetError::Link;
        let transmitter = self.display_paths().map_err(|_| ModesetError::NoSink)?[port].transmitter;
        let candidates = selected_dp_candidates(&selection);
        let mut trained = false;
        // SAFETY: the caller's obligations; each step checks its predecessor.
        unsafe {
            'settings: for (lanes, link) in candidates {
                let DpRate::Uhbr(rate) = link else {
                    continue;
                };
                let settings = otg::UhbrSettings {
                    lanes,
                    rate,
                    mst: false,
                };
                for attempt in 0..UHBR_TRAINING_ATTEMPTS {
                    if attempt != 0 {
                        let ms = UHBR_RETRY_DELAY_MS * u64::from(attempt);
                        narf_time::SleepUntil::new(narf_time::Deadline::after_ms(ms).as_instant())
                            .await;
                    }
                    match crate::out_of_line::boxed!(
                        self.train_display_uhbr_link(port, settings, hpo_link)
                    )
                    .await
                    {
                        Ok(_) => {
                            (selection.lanes, selection.rate) = (lanes, link);
                            trained = true;
                            break 'settings;
                        }
                        // The sink refused this setting and training
                        // exited: stop the link before the next attempt.
                        Err(e @ otg::Error::DpTraining(_))
                            if self.display_timing_status().is_ok_and(|s| {
                                s.state == otg::State::UhbrLinkRefused(transmitter)
                            }) =>
                        {
                            refused = e.into();
                            crate::out_of_line::boxed!(self.stop_display_uhbr_link(port, false))
                                .await?;
                        }
                        Err(e) => return Err(e.into()),
                    }
                }
            }
            if !trained {
                return Err(refused);
            }
            self.teardowns
                .checkpoint_activation(pipe, super::TeardownStep::Link);
            let video = crate::out_of_line::boxed!(self.start_display_uhbr_video(
                port,
                hpo_stream,
                pipe,
                selection.uhbr_sdp()
            ))
            .await?;
            self.teardowns
                .checkpoint_activation(pipe, super::TeardownStep::Video);
            // As for 8b/10b SST: enable_stream_features after the stream runs.
            let _ = self
                .set_display_dp_ignore_msa(port, selection.vrr_supported())
                .await;
            let scanout = crate::out_of_line::boxed!(self.start_display_scanout(pipe)).await?;
            self.teardowns
                .checkpoint_activation(pipe, super::TeardownStep::Scanout);
            selection.audio = selection.audio.and_then(|info| {
                otg::uhbr_audio_info_with(
                    info,
                    &selection.timing,
                    u32::from(depth_bpc(selection.depth)),
                    video.link.settings,
                    selection.dsc.as_ref(),
                )
            });
            crate::out_of_line::boxed!(self.start_stream_audio(&mut selection, false, encoders))
                .await?;
            Ok((selection, scanout))
        }
    }
    /// The FRL half of `start_link`: train (stepping down on the sink's
    /// request), then FRL video with the borrow parameters Linux's capacity
    /// check gives at the trained rate, then scanout and reserved LPCM audio.
    /// # Safety
    /// As for `start_link`.
    async unsafe fn start_frl_link(
        &mut self,
        selection: Selection,
        rate: FrlRate,
        pipe: u8,
        encoders: StreamEncoders,
    ) -> Result<(Selection, alloc::boxed::Box<otg::ScanoutRunning>), ModesetError> {
        let port = selection.port;
        let bpc = depth_bpc(selection.depth);
        let encoding = selection.encoding;
        let audio = frl_audio(selection.audio, selection.timing.v_active);
        let dsc = FrlDscStream::of(&selection);
        // SAFETY: the caller's obligations; each step checks its predecessor.
        unsafe {
            let trained = self
                .start_frl(port, &selection.timing, bpc, encoding, dsc, rate, audio)
                .await?;
            self.teardowns
                .checkpoint_activation(pipe, super::TeardownStep::Scdc);
            // The trained link's capacity-check parameters (for DSC the
            // compressed check's tribyte targets and padding borrow mode).
            let (audio_packets_line, borrow, hc_active, hc_blank) =
                frl_video_params_in(&selection.timing, bpc, encoding, dsc, trained, audio)
                    .ok_or(ModesetError::Link)?;
            let request = otg::FrlVideoRequest {
                pipe,
                audio_packets_line,
                borrow,
                hc_active,
                hc_blank,
                avi: selection.avi,
                hdr: selection.hdr_packet(),
            };
            self.start_display_frl_video(port, request).await?;
            self.teardowns
                .checkpoint_activation(pipe, super::TeardownStep::Video);
            let scanout = self.start_display_scanout(pipe).await?;
            self.teardowns
                .checkpoint_activation(pipe, super::TeardownStep::Scanout);
            let mut selection = Selection {
                frl: Some(trained),
                ..selection
            };
            self.start_stream_audio(&mut selection, true, encoders)
                .await?;
            Ok((selection, scanout))
        }
    }
    /// Return an FRL sink to legacy TMDS after video stopped: rate/update
    /// cleared, Source_Version and TMDS_Config 0, all best effort as before.
    pub(super) async fn stop_frl_sink(&mut self, port: usize) {
        use crate::amdgpu_frl_training::{CONFIG_1, SINK_VERSION, SOURCE_VERSION, UPDATE_0};
        if self
            .display_scdc_read(port, CONFIG_1)
            .await
            .is_ok_and(|v| v & 0xf != 0)
        {
            let _ = self.display_scdc_write(port, CONFIG_1, 0).await;
        }
        if self
            .display_scdc_read(port, UPDATE_0)
            .await
            .is_ok_and(|v| v & 0x20 != 0)
        {
            let _ = self.display_scdc_write(port, UPDATE_0, 0x20).await;
        }
        if self.display_scdc_read(port, SINK_VERSION).await == Ok(1) {
            let _ = self.display_scdc_write(port, SOURCE_VERSION, 1).await;
        }
        let _ = self.display_scdc_write(port, scdc::TMDS_CONFIG, 0).await;
    }
    /// Stop a running 128b/132b display's video and link (scanout stopped).
    /// # Safety
    /// As for `stop_modeset`.
    async unsafe fn stop_uhbr(&mut self, port: usize, unplugged: bool) -> Result<(), ModesetError> {
        // SAFETY: the caller's obligations; each step checks its predecessor.
        unsafe {
            self.stop_display_uhbr_video(port).await?;
            self.stop_display_uhbr_link(port, unplugged).await?;
        }
        Ok(())
    }
    /// Enable and train an FRL link for `timing` at `bpc`, preserving its
    /// RGB/4:2:0 encoding, on HDMI port
    /// `port`, from `rate` down: hdmi_frl_perform_link_training_with_retries
    /// at each rate, stepping one rate code down when the sink asks for a
    /// lower rate (as Linux's verification walk does), never below one that
    /// still carries the mode (a DSC stream `dsc`, compressed). A timeout or
    /// Sink_Version 0 ends it. On success the link sends FRL output and
    /// FRL_Start was awaited.
    /// # Safety
    /// As for `start_link`; the port's sink declared FRL and SCDC.
    #[allow(clippy::too_many_arguments)]
    pub async unsafe fn start_frl(
        &mut self,
        port: usize,
        timing: &Timing,
        bpc: u8,
        encoding: crate::amdgpu_hdr::PixelEncoding,
        dsc: Option<FrlDscStream>,
        rate: FrlRate,
        audio: crate::amdgpu_frl_cap::FrlAudio,
    ) -> Result<FrlRate, ModesetError> {
        // dcn401_prepare_bandwidth: pinned before any configuration change.
        self.pin_display_uclk().await?;
        use crate::amdgpu_frl_training::{poll_start, train_with_retries, FrlTraining};
        let mut code = rate.code();
        // SAFETY: the caller's obligations; each step checks its predecessor.
        unsafe {
            loop {
                let r = FrlRate::new(code).ok_or(ModesetError::Link)?;
                if frl_video_params_in(timing, bpc, encoding, dsc, r, audio).is_none() {
                    return Err(ModesetError::Link);
                }
                self.start_display_frl_link(port, r.lanes(), r.character_khz())
                    .await?;
                let outcome =
                    train_with_retries(&mut FrlPort { boot: self, port }, code, r.lanes()).await?;
                match outcome {
                    FrlTraining::Success => {
                        self.display_frl_output(port)?;
                        poll_start(&mut FrlPort { boot: self, port }).await?;
                        return Ok(r);
                    }
                    FrlTraining::LowerRate => {
                        self.stop_display_frl_link(port).await?;
                        code -= 1;
                    }
                    FrlTraining::Timeout | FrlTraining::Fallback => {
                        self.stop_display_frl_link(port).await?;
                        return Err(ModesetError::Link);
                    }
                }
            }
        }
    }
    /// Check a running modeset: hot-plug first (no AUX to an absent sink),
    /// then DP lane lock or FRL status/source-test requests, then scanout.
    /// # Safety
    /// As for `modeset_display`; exclude other AUX users of the port.
    pub async unsafe fn check_modeset(&mut self, m: &Modeset) -> Result<Health, ModesetError> {
        // The display's records are its head pipe's.
        self.select_display(m.pipe)?;
        let port = m.selection.port;
        if !self.display_hpd(port)? {
            return Ok(Health::Unplugged);
        }
        // SAFETY: as documented above.
        unsafe {
            // TMDS has no sink-side lock status to read.
            if m.selection.frl.is_some() {
                if crate::amdgpu_frl_training::poll_status(&mut FrlPort { boot: self, port })
                    .await?
                {
                    return Ok(Health::FrlRetrain);
                }
            } else if !m.selection.hdmi {
                let link = self.display_dp_link_status(port).await?;
                if link.lost() {
                    return Ok(Health::LinkLost(link));
                }
            }
            Ok(Health::Running(self.check_display_scanout(m.pipe).await?))
        }
    }
    /// Linux's dp_handle_link_loss: stop the stream and link, then train
    /// again from the current setting (falling back as needed) and restart
    /// video and scanout of the retained surface.
    /// # Safety
    /// As for `modeset_display`; stop every CPU writer of the surface first.
    pub async unsafe fn retrain_modeset(&mut self, m: &mut Modeset) -> Result<(), ModesetError> {
        // dcn401_prepare_bandwidth: pinned before any configuration change.
        // Each step is out of line: inline, they gave the display monitor's
        // retrain an 18 KiB frame.
        crate::out_of_line::boxed!(self.pin_display_uclk()).await?;
        self.teardowns.check_idle()?;
        // The display's records are its head pipe's.
        self.select_display(m.pipe)?;
        let port = m.selection.port;
        if m.selection.hdmi || m.selection.mst.is_some() {
            return Err(ModesetError::Display(otg::Error::Unsupported));
        }
        // Capture real board limits before changing the live link. Refilter
        // the old offered timings after training, beside every retained sibling.
        let soc = self.display_soc()?;
        // In flight from the first stop: a dropped or uncertain retrain is
        // never replayed or taken for a running display.
        self.teardowns.begin_retrain(m)?;
        // SAFETY: as documented above; each step checks its predecessor state.
        let stopped = unsafe {
            if m.selection.audio.is_some() {
                crate::out_of_line::boxed!(self.stop_display_audio(port, false)).await?;
            }
            crate::out_of_line::boxed!(self.stop_display_scanout(m.pipe)).await?;
            if m.selection.uhbr() {
                crate::out_of_line::boxed!(self.stop_uhbr(port, false)).await?;
            } else {
                crate::out_of_line::boxed!(self.stop_display_dp_video(port)).await?;
                crate::out_of_line::boxed!(self.stop_display_dp_frontend(port)).await?;
                crate::out_of_line::boxed!(self.stop_display_dp_link(port)).await?;
            }
            self.display_timing_status()?.state
        };
        // SAFETY: as above.
        // The result comes back boxed (as in light_inner).
        let (this, selection, pipe, encoders) = (&mut *self, m.selection, m.pipe, m.encoders);
        match crate::out_of_line::boxed!(async move {
            // SAFETY: as above; `this` is the caller's `&mut self`.
            unsafe { this.start_link(selection, pipe, encoders) }
                .await
                .map(alloc::boxed::Box::new)
        })
        .await
        {
            Ok(linked) => {
                m.selection = linked.0;
                m.scanout = *linked.1;
                self.teardowns.finish_retrain(m.pipe, None);
                self.retain_retrained_modeset(m, &soc);
                Ok(())
            }
            Err(e) => {
                // Every setting was refused (or the link verified lower) and
                // start_link stopped it again: the same native state as
                // before training. Ordinary teardown continues from timing;
                // the next configuration selects against the verified link.
                if retrain_refused(&e)
                    && self
                        .display_timing_status()
                        .is_ok_and(|s| s.state == stopped)
                {
                    self.teardowns
                        .finish_retrain(m.pipe, Some(super::TeardownStep::Timing));
                }
                Err(e)
            }
        }
    }
    /// Out of line: the offered-mode table it builds is kilobytes.
    #[inline(never)]
    fn retain_retrained_modeset(&mut self, m: &mut Modeset, soc: &dml::Soc) {
        // Preserve the actual completion before doing any further work.
        self.modesets.retain(m.clone());
        let lit: Vec<_> = self.display_modesets().into_iter().flatten().collect();
        let k = lit.iter().position(|old| old.pipe == m.pipe).unwrap();
        m.modes = admitted_modes(soc, &lit, k, m.modes.into_iter().flatten(), |t| {
            dp_offered_modes(t, &m.selection, soc.dispclk_max_khz)
        });
        self.modesets.retain(m.clone());
    }
    /// Tear down a modeset whose sink left: as `stop_modeset`, but a DP link
    /// stops without addressing the sink, and only while HPD stays low. An
    /// SCDC sink still gets the legacy TMDS_Config write, unchecked, as
    /// Linux's link_set_dpms_off sends it whether or not a sink answers (a
    /// sink back on the port before teardown is returned to legacy TMDS).
    /// # Safety
    /// As for `stop_modeset`.
    pub async unsafe fn unplug_modeset(&mut self, m: &Modeset) -> Result<(), ModesetError> {
        // dcn401_prepare_bandwidth: pinned first, best-effort for a teardown.
        self.pin_display_uclk_for_teardown().await;
        // SAFETY: caller has withdrawn CPU writers and retains exclusive owners.
        unsafe { self.teardown_modeset(m, true) }.await?;
        self.modesets.stopped(m.pipe);
        Ok(())
    }
    /// Reverse a successful modeset down to a disabled PHY with timing and
    /// planes retired. The surface allocation is retained by its pipe.
    /// Retained per-pipe progress lets the same Modeset resume from its first
    /// unfinished step; native failed/in-flight guards remain authoritative.
    /// # Safety
    /// As for `modeset_display`; stop every CPU writer of the surface first.
    pub async unsafe fn stop_modeset(&mut self, m: &Modeset) -> Result<(), ModesetError> {
        // dcn401_prepare_bandwidth: pinned first, best-effort for a teardown.
        self.pin_display_uclk_for_teardown().await;
        // SAFETY: caller has withdrawn CPU writers and retains exclusive owners.
        unsafe { self.teardown_modeset(m, false) }.await?;
        self.modesets.stopped(m.pipe);
        Ok(())
    }
    /// Linux's write_scdc_data before the TMDS link starts: with SCDC, read
    /// the sink version, answer version 1 with source version 1, then set
    /// TMDS_Config to scrambling plus the 1/40 clock ratio above 340 MHz, or
    /// to legacy HDMI. A scrambled mode the sink was not told about cannot
    /// display, so its SCDC failures fail the modeset; Linux ignores the
    /// legacy write's result, and so does this.
    async fn configure_scdc(&mut self, s: &Selection) -> Result<(), ModesetError> {
        use scdc::*;
        if !s.scdc {
            return Ok(());
        }
        let tmds = match s.depth {
            _ if s.encoding.is_422() => crate::amdgpu_dmub_navi48::TmdsDepth::Bpc8,
            otg::ColorDepth::Bpc8 => crate::amdgpu_dmub_navi48::TmdsDepth::Bpc8,
            otg::ColorDepth::Bpc10 => crate::amdgpu_dmub_navi48::TmdsDepth::Bpc10,
            otg::ColorDepth::Bpc12 => crate::amdgpu_dmub_navi48::TmdsDepth::Bpc12,
        };
        // Linux decides on phy_pix_clk, the deep-colour character clock of
        // the TMDS pixel clock (halved for 4:2:0).
        let pixel_khz = s.timing.pixel_clock_khz >> u32::from(s.encoding.is_420());
        let scrambled = tmds.character_khz(pixel_khz) > otg::TMDS_SCRAMBLE_KHZ;
        let result = async {
            if self.display_scdc_read(s.port, SINK_VERSION).await? == 1 {
                self.display_scdc_write(s.port, SOURCE_VERSION, 1).await?;
            }
            let config = if scrambled { 3 } else { 0 };
            self.display_scdc_write(s.port, TMDS_CONFIG, config).await
        }
        .await;
        match result {
            Err(e) if scrambled => Err(ModesetError::Scdc(e)),
            _ => Ok(()),
        }
    }
}

#[cfg(feature = "kernel-test")]
#[path = "amdgpu_navi48_modeset_tests.rs"]
mod tests;

/// The DPP DTO of every pipe display `m` runs on beside its own, as plan
/// `plan` (its stream admitted anew) clocks them: the timing pipe and its
/// ODM segments and primary MPC slices at the primary's DPPCLK, each
/// overlay's pipes at its plane's. What a live clock update's DTO steps
/// cover (dcn401_update_clocks_update_dpp_dto over the context's pipes).
pub fn running_dpp_targets(m: &Modeset, plan: &dml::Plan) -> Vec<(u8, u32)> {
    let s = &m.scanout;
    let primary = plan.clocks.dppclk_khz;
    let mut out: Vec<(u8, u32)> = core::iter::once(m.pipe)
        .chain(s.odm)
        .chain(s.mpc)
        .map(|p| (p, primary))
        .collect();
    for (k, o) in s.overlays.iter().enumerate() {
        let Some(o) = o else { continue };
        let dpp = plan.plane(k + 1).map_or(primary, |p| p.dppclk_khz);
        out.extend(
            core::iter::once(o.pipe)
                .chain(o.odm)
                .chain(o.mpc)
                .map(|p| (p, dpp)),
        );
    }
    out
}

/// Whether running display `m` can move to `plan` without relighting: the
/// same stream and planes, split the same way (its pipes cannot change
/// while it scans out).
pub fn keeps_pipes(m: &Modeset, plan: &dml::Plan) -> bool {
    plan.mode == m.plan.mode
        && plan.pipes == m.plan.pipes
        && (0..dml::MAX_PLANES)
            .all(|k| plan.plane(k).map(|p| p.dpps) == m.plan.plane(k).map(|p| p.dpps))
}

/// Release each stream's net DET budget before another stream grows.
/// With old and final configurations both fitting the pool, processing
/// negative deltas first keeps every intermediate configuration within it.
/// One stream's own per-HUBP reductions/growth latch together under its
/// OTG lock (including removed planes).
fn det_update_order(old: &[dml::Plan], new: &[dml::Plan]) -> Vec<usize> {
    let total = |p: &dml::Plan| -> i64 {
        p.planes
            .iter()
            .flatten()
            .map(|p| i64::from(p.det_bytes) * i64::from(p.dpps))
            .sum()
    };
    let mut order: Vec<usize> = (0..old.len()).collect();
    order.sort_by_key(|&i| total(&new[i]) - total(&old[i]));
    order
}

/// The global floors a configuration's plans need: the fastest DISPCLK
/// and DPPREFCLK (every plan of one admission shares them), DTBCLK at its
/// top level with an FRL stream (dcn401_update_clocks).
fn configuration_clocks(plans: &[dml::Plan], frl_dtb_khz: Option<u32>) -> clocks::Request {
    let mut request = clock_request(&plans[0]);
    request.displays = plans.len() as u8;
    if let Some(dtb) = frl_dtb_khz {
        request.dtb_khz = dtb;
    }
    request
}

impl ColdBoot {
    /// dc_commit_state_no_check for a configuration change that keeps every
    /// running display lit: prepare_bandwidth (the shared clocks only
    /// raised, the running pipes' DPP DTOs raised where they need more,
    /// each running display moved to its new plan with raise-only
    /// watermarks), then `between` (lighting the new displays), then
    /// optimize_bandwidth (each running display's exact watermarks, the
    /// clocks lowered to what the configuration needs, every pipe's DTO
    /// set). `running` are the displays kept, `plans` their plans in the
    /// new configuration (same order); `all_plans` every plan of it and
    /// `all_targets` every pipe's DPPCLK once `between` has lit the rest.
    /// Updated records go back into `running` and the retained modesets.
    /// # Safety
    /// As for `modeset_displays`, except that `running` stay lit.
    async unsafe fn transition_running(
        &mut self,
        running: &mut [Modeset],
        plans: &[dml::Plan],
        request: clocks::Request,
    ) -> Result<(), ModesetError> {
        if running.len() != plans.len() {
            return Err(otg::Error::Invalid.into());
        }
        if running.iter().zip(plans).any(|(m, p)| !keeps_pipes(m, p)) {
            return Err(otg::Error::Admission(dml::Error::Pipes).into());
        }
        // prepare_bandwidth: raise only.
        let targets: Vec<(u8, u32)> = running
            .iter()
            .zip(plans)
            .flat_map(|(m, p)| running_dpp_targets(m, p))
            .collect();
        self.update_live_display_clocks(request, &targets, false)
            .await?;
        let old: Vec<_> = running.iter().map(|m| m.plan).collect();
        let order = det_update_order(&old, plans);
        for k in order {
            let (m, plan) = (&mut running[k], &plans[k]);
            // SAFETY: the caller's obligations; the scanout stays live.
            let d = unsafe { self.update_live_display_plan(m.pipe, plan, true) }.await?;
            m.plan = d.plan;
            m.scanout.plan = d.plan;
            self.modesets.retain(m.clone());
        }
        Ok(())
    }
    /// optimize_bandwidth after `transition_running` (and any new displays):
    /// every running display's exact watermarks under its plan, then the
    /// clocks lowered to `request` with every pipe's DTO (`targets`) set.
    /// # Safety
    /// As for `transition_running`.
    async unsafe fn optimize_running(
        &mut self,
        running: &mut [Modeset],
        request: clocks::Request,
        targets: &[(u8, u32)],
    ) -> Result<(), ModesetError> {
        for m in running.iter_mut() {
            let plan = m.plan;
            // SAFETY: the caller's obligations; the scanout stays live.
            unsafe { self.update_live_display_plan(m.pipe, &plan, false) }.await?;
        }
        self.update_live_display_clocks(request, targets, true)
            .await?;
        Ok(())
    }
    /// Whether frame extension is covered by the current native P-state
    /// plan. Check the live owner as well as the retained modeset: a failed
    /// or cancelled transaction never authorizes a timing write.
    pub(super) fn native_refresh_pstate(&self, pipe: u8) -> bool {
        if self.fams2_active || self.fams2_pending || self.teardowns.check_idle().is_err() {
            return false;
        }
        let mut running = self.modesets.0.iter().flatten();
        let Some(m) = running.next() else {
            return false;
        };
        m.pipe == pipe
            && running.next().is_none()
            && self.display_status(pipe).is_ok_and(|s| {
                s.is_some_and(|s| {
                    s.state == otg::State::ScanoutRunning(pipe)
                        && s.scanout.is_some_and(|a| a.plan == m.plan)
                        && s.drr.is_some_and(|a| m.plan.native_refresh_pstate(a.drr))
                })
            })
    }
    pub(super) fn refresh_pstate(&self, pipe: u8) -> bool {
        if !self.fams2_active {
            return self.native_refresh_pstate(pipe);
        }
        if self.fams2_pending || self.teardowns.check_idle().is_err() {
            return false;
        }
        let Some(m) = self
            .modesets
            .0
            .get(usize::from(pipe))
            .and_then(Option::as_ref)
        else {
            return false;
        };
        self.display_status(pipe).is_ok_and(|s| {
            s.is_some_and(|s| {
                s.state == otg::State::ScanoutRunning(pipe)
                    && s.scanout.is_some_and(|a| a.plan == m.plan)
                    && s.drr.is_some_and(|a| {
                        a.firmware_owned() && m.plan.firmware_refresh_pstate(a.drr)
                    })
            })
        })
    }
    /// DML21's UCLK P-state answer for the running configuration, when it
    /// is one this port switches UCLK under: every display scanning out,
    /// with live DRR limits, their plans one admitted configuration on the
    /// current board inputs. LFC/MID can use a single native DRR stream;
    /// a firmware or multi-stream timing schedule stays pinned.
    fn running_pstate(
        &mut self,
        running: &[Modeset],
        drr: bool,
    ) -> Result<Option<dml::pstate::Supported>, ModesetError> {
        let Some(first) = running.first() else {
            return Ok(None);
        };
        let mut live_drr = [None; 4];
        let mut local_refresh = 0u8;
        for m in running {
            match self.display_status(m.pipe) {
                Ok(Some(st)) if st.state == otg::State::ScanoutRunning(m.pipe) => {
                    if st
                        .drr
                        .is_some_and(|a| a.mid.is_some() && !a.firmware_owned())
                        && running.len() > 1
                    {
                        return Ok(None);
                    }
                    live_drr[usize::from(m.plan.stream)] = st.drr.map(|a| a.drr);
                    if st.drr.is_some_and(|a| a.lfc_enabled() || a.mid.is_some()) {
                        local_refresh |= 1 << m.plan.stream;
                    }
                }
                _ => return Ok(None),
            }
        }
        let modes = first.plan.joint_modes();
        let streams = running.iter().fold(0u8, |acc, m| acc | 1 << m.plan.stream);
        if drr != live_drr.iter().any(Option::is_some)
            || running.len() != modes.len()
            || streams.count_ones() as usize != modes.len()
            || running
                .iter()
                .any(|m| m.plan.soc != first.plan.soc || m.plan.joint_modes() != modes)
            || self.display_soc()? != first.plan.soc
        {
            return Ok(None);
        }
        let levels = self
            .clocks
            .as_ref()
            .map_err(|e| ModesetError::Clocks(*e))?
            .status()
            .levels
            .ok_or(otg::Error::Busy)?;
        let khz: Vec<u32> = levels
            .range(clocks::Clock::Memory)
            .mhz()
            .iter()
            .map(|&m| u32::from(m) * 1000)
            .collect();
        let Ok(uclk) = dml::pstate::UclkLevels::new(&khz) else {
            return Ok(None);
        };
        let native_mid = running.iter().any(|m| {
            self.display_status(m.pipe).is_ok_and(|s| {
                s.is_some_and(|s| {
                    s.drr
                        .is_some_and(|a| a.mid.is_some() && !a.firmware_owned())
                })
            })
        });
        let fams2 = self.display_fams2() && !native_mid;
        // Every monitor pass asks again: answer a configuration already
        // running its P-state plans, or already found pinned, from memory.
        let subvp = fams2
            && !drr
            && running.len() == 1
            && self
                .display_status(first.pipe)?
                .is_some_and(|s| s.cursor.is_none_or(|c| !c.visible));
        let key = (
            first.plan.soc,
            uclk,
            fams2,
            modes,
            live_drr,
            local_refresh,
            subvp,
        );
        if PINNED_SEARCH.lock().as_ref() == Some(&key) {
            return Ok(None);
        }
        let (soc, uclk, fams2, modes, live_drr, local_refresh, subvp) = &key;
        let mut result = dml::pstate::admit_with_drr(soc, uclk, modes, *fams2, *live_drr);
        if *subvp
            && matches!(
                result,
                Ok(dml::pstate::Pstate::Pinned(dml::pstate::Pinned::Firmware(
                    dml::pstate::Method::FwSvp
                )))
            )
        {
            let capacity = crate::amdgpu_rdna4::Rdna4Chip::of(&self.sequence.backend.gpu)
                .map_or(0, |chip| {
                    crate::amdgpu_rdna4::mall_bytes(chip, soc.umc_channels) as u32
                });
            if let Ok(Some(s)) = dml::pstate::admit_subvp(soc, uclk, &modes[0], capacity) {
                result = Ok(dml::pstate::Pstate::Supported(s));
            }
        }
        match result {
            Ok(dml::pstate::Pstate::Supported(s))
                if s.plans.iter().all(|p| {
                    local_refresh & (1 << p.stream) == 0
                        || live_drr[usize::from(p.stream)].is_some_and(|d| {
                            if s.fams2_required {
                                p.firmware_refresh_pstate(d)
                            } else {
                                p.native_refresh_pstate(d)
                            }
                        })
                }) && running
                    .iter()
                    .all(|m| keeps_pipes(m, &s.plans[usize::from(m.plan.stream)])) =>
            {
                Ok(Some(s))
            }
            _ => {
                *PINNED_SEARCH.lock() = Some(key);
                Ok(None)
            }
        }
    }
    /// dcn401_prepare/optimize_bandwidth for the running configuration's
    /// UCLK P-state support, with no stream or plane changing. Supported
    /// (DML21's search on the running modes and the board's UCLK levels):
    /// clocks raised only with switching still disallowed, every display
    /// moved to its P-state plan with raise-only watermarks, FAMS2
    /// disabled; then exact watermarks and any required acknowledged FAMS2
    /// configuration, before allowing switching and lowering UCLK/FCLK.
    /// Unadmitted or not-yet-applied DRR configurations stay pinned.
    /// No display left (and no teardown in flight): the no-stream optimize
    /// (`release_display_bandwidth`), once.
    /// Returns the displays whose plans moved, in pipe order.
    /// # Safety
    /// As for `transition_running`.
    pub async unsafe fn converge_uclk_pstate(
        &mut self,
        drr: bool,
    ) -> Result<Vec<Modeset>, ModesetError> {
        let mut running: Vec<Modeset> = self.display_modesets().into_iter().flatten().collect();
        if self.teardowns.check_idle().is_err() {
            return Ok(Vec::new());
        }
        // optimize_bandwidth's compbuf grow a slow DET deferred (best
        // effort: a hub mid-transaction is tried on the next pass).
        // SAFETY: the caller's obligations.
        match unsafe { self.retry_display_compbuf() }.await {
            Ok(_) | Err(otg::Error::Busy) => {}
            Err(e) => return Err(e.into()),
        }
        if running.is_empty() {
            // The last display left: dc_commit_streams with no stream,
            // whose optimize_bandwidth tells PMFW no display is left and
            // lowers UCLK and FCLK with switching allowed.
            crate::out_of_line::boxed!(self.release_display_bandwidth()).await?;
            return Ok(Vec::new());
        }
        // Already switching under this configuration's P-state plans.
        if self.uclk_switching()
            && self.fams2_active()
                == running
                    .iter()
                    .any(|m| m.plan.pstate.is_some_and(|p| p.method.firmware()))
            && running.iter().all(|m| {
                m.plan.pstate.is_some()
                    && self.display_status(m.pipe).is_ok_and(|s| {
                        s.is_some_and(|s| {
                            s.state == otg::State::ScanoutRunning(m.pipe)
                                && m.plan.pstate.is_some_and(|p| {
                                    p.drr[usize::from(m.plan.stream)] == s.drr.map(|a| a.drr)
                                })
                        })
                    })
            })
        {
            return Ok(Vec::new());
        }
        let Some(s) = self.running_pstate(&running, drr)? else {
            crate::out_of_line::boxed!(self.pin_display_uclk()).await?;
            return Ok(Vec::new());
        };
        let mut configs = [None; 4];
        if s.fams2_required {
            let pool = crate::amdgpu_rdna4::pipe_pool();
            for m in &running {
                let index = usize::from(m.plan.stream);
                let status = self.display_status(m.pipe)?.ok_or(otg::Error::Busy)?;
                let requestor = status.requestor.ok_or(otg::Error::Busy)?;
                let mut masks = [0; 6];
                masks[0] = pool.hw_mask(requestor.surface.request.pipe_mask());
                let mut count = 1;
                for overlay in requestor.overlays.into_iter().flatten() {
                    masks[count] = pool.hw_mask(overlay.request.pipe_mask());
                    count += 1;
                }
                configs[index] = Some(crate::amdgpu_dmub_navi48::Fams2StreamConfig {
                    phantom: None,
                    base: s.fams2_streams[index],
                    drr: status.drr.map(|a| a.drr),
                    otg_inst: pool.hw(m.pipe),
                    pipe_mask: masks.iter().fold(0, |all, mask| all | mask),
                    num_planes: count as u8,
                    plane_pipe_masks: masks,
                });
            }
        }
        let plans: Vec<dml::Plan> = running
            .iter()
            .map(|m| s.plans[usize::from(m.plan.stream)])
            .collect();
        let bandwidth = clocks::Bandwidth {
            uclk_pstate: true,
            fclk_pstate: s.fclk_pstate,
            dramclk_khz: s.active.uclk_khz,
            idle_dramclk_khz: s.idle.uclk_khz,
            fclk_khz: s.active.fclk_khz,
            idle_fclk_khz: s.idle.fclk_khz,
            deep_sleep_dcfclk_khz: plans
                .iter()
                .map(|p| p.clocks.deep_sleep_dcfclk_khz)
                .max()
                .unwrap_or(0),
        };
        let current = self.display_clock_status().map_err(ModesetError::Clocks)?;
        if current.bandwidth == bandwidth
            && self.fams2_active() == s.fams2_required
            && running.iter().zip(&plans).all(|(m, p)| m.plan == *p)
        {
            return Ok(Vec::new());
        }
        // dcn401_prepare_bandwidth: p_state_change_support forced false, so
        // update_clocks only raises with switching still disallowed, then
        // the watermarks the larger of both plans', then FAMS2 off.
        let prepare = clocks::Bandwidth {
            uclk_pstate: false,
            ..bandwidth
        };
        crate::out_of_line::boxed!(self.pin_display_uclk()).await?;
        self.update_live_display_bandwidth(prepare, false).await?;
        let old: Vec<_> = running.iter().map(|m| m.plan).collect();
        for k in det_update_order(&old, &plans) {
            // SAFETY: the caller's obligations; the scanout stays live.
            crate::out_of_line::boxed!(unsafe {
                self.update_live_display_plan(running[k].pipe, &plans[k], true)
            })
            .await?;
        }
        crate::out_of_line::boxed!(self.disable_display_fams2()).await?;
        // Exact watermarks precede the acknowledged firmware configuration
        // and clock relaxation. Hardware-only methods leave FAMS2 disabled.
        for (m, plan) in running.iter_mut().zip(&plans) {
            crate::out_of_line::boxed!(async {
                // SAFETY: the caller owns the display and its scanout stays live.
                let d = unsafe { self.update_live_display_plan(m.pipe, plan, false) }.await?;
                m.plan = d.plan;
                m.scanout.plan = d.plan;
                Ok::<(), otg::Error>(())
            })
            .await?;
            self.modesets.retain(m.clone());
        }
        if let Some(phantom) = &s.phantom {
            let hw = crate::out_of_line::boxed!(self.stage_display_subvp(running[0].pipe, phantom))
                .await?;
            configs[0].as_mut().ok_or(otg::Error::Invalid)?.phantom = Some(hw);
        }
        if s.fams2_required {
            let configs: Vec<_> = configs.into_iter().flatten().collect();
            self.enable_display_fams2(&configs).await?;
        }
        self.update_live_display_bandwidth(bandwidth, true).await?;
        Ok(running)
    }
    /// Light every new lightable board sink and every new end device of
    /// the MST branches `mst` names beside the running displays, which stay
    /// lit, as dc_commit_streams adds streams without touching the others:
    /// DML admits the running displays' modes with the new ones (as many of
    /// the new ones as fit, in CRTC order; every running display must keep
    /// its pipes), and the change follows dcn401's prepare/optimize ordering
    /// (`transition_running`) around lighting the new displays on their
    /// pipes, whose pipe clocks are programmed beside the running ones. A
    /// new end device behind a port whose link already runs attaches to it
    /// and adds only its own payload (link_set_dpms_on for that stream:
    /// payload table row, SAT with ACT, ACT handled, ALLOCATE_PAYLOAD, VC
    /// rate), taking what the running payloads leave of the link
    /// (`plan_mst_route` beside them); one on a port with no stream trains
    /// that port's link. Route CRTCs already lit are ignored. A
    /// `BesideRefusal` when it is refused before any change:
    /// `DscFairness` when an MST link's DSC fairness search would change a
    /// running stream (the caller modesets just those), `Other` for the
    /// rest (none running, no free display slot, an MST session that is not
    /// clean and idle, a root whose link changed, the running displays no
    /// longer admitted together or not on their pipes), so the caller
    /// relights instead, as Linux takes a full modeset for those.
    /// Returns every display lit, in CRTC order.
    /// # Safety
    /// As for `modeset_displays`, except that the running displays stay
    /// lit and must stay published as they are.
    pub async unsafe fn modeset_beside(
        &mut self,
        mut fill: impl FnMut(u8, u32, &mut [u32]) + Send,
        want: impl Fn(usize) -> Option<Timing>,
        crtc_of: impl Fn(usize) -> Option<u8>,
        mst: &[MstRoute<'_>],
    ) -> Result<Result<Configuration, BesideRefusal>, ModesetError> {
        // dcn401_prepare_bandwidth: pinned before any configuration change.
        crate::out_of_line::boxed!(self.pin_display_uclk()).await?;
        self.teardowns.check_idle()?;
        let mut running: Vec<Modeset> = self.display_modesets().into_iter().flatten().collect();
        if running.is_empty() {
            return Ok(Err(BesideRefusal::Other));
        }
        let used = running.iter().fold(0u8, |acc, m| acc | 1 << m.pipe);
        // The CRTCs whose streams run.
        let lit_crtcs = running.iter().fold(0u8, |acc, m| acc | 1 << m.crtc);
        let ports_used: Vec<usize> = running.iter().map(|m| m.selection.port).collect();
        let pool = crate::amdgpu_rdna4::pipe_pool();
        // Scan from an idle display slot (a pool pipe).
        let Some(idle) = pool.pipes().find(|p| used & 1 << p == 0) else {
            return Ok(Err(BesideRefusal::Other));
        };
        if mst
            .iter()
            .enumerate()
            .any(|(i, r)| mst[..i].iter().any(|q| q.port == r.port))
        {
            return Err(ModesetError::Display(otg::Error::Invalid));
        }
        // Every branch's session clean and idle; a port without streams may
        // start or reprobe here, one with streams only adds beside them. A
        // branch that does not start lights nothing (`start_mst_route_beside`).
        let mut started = Vec::with_capacity(mst.len());
        for route in mst {
            let busy = self.mst.get(&route.port).is_some_and(|l| {
                l.payload_change().is_some()
                    || l.resource_query_pending()
                    || (l.dirty() && (l.owner.is_some() || !l.payloads.is_empty()))
            });
            if busy {
                return Ok(Err(BesideRefusal::Other));
            }
            let unlit: Vec<Option<u8>> = route
                .crtcs
                .iter()
                .map(|c| c.filter(|&c| c < pool.count() && lit_crtcs & 1 << c == 0))
                .collect();
            let unlit_route = MstRoute {
                crtcs: &unlit,
                ..*route
            };
            if crate::out_of_line::boxed!(self.start_mst_route_beside(&unlit_route)).await? {
                started.push(MstRoute { ..*route });
            }
        }
        let mst = &started[..];
        self.select_display(idle)?;
        let ports = crate::out_of_line::boxed!(self.scan_display())
            .await
            .map_err(ModesetError::Boot)?;
        let paths = self
            .display_paths()
            .map_err(|_| ModesetError::NoSink)?
            .to_vec();
        // An MST root is its branch's, never a board SST sink.
        let roots: Vec<_> = self
            .mst
            .keys()
            .filter_map(|&port| paths.get(port).copied())
            .collect();
        let board: Vec<display::Port> = ports
            .iter()
            .filter(|p| !roots.contains(&p.path))
            .cloned()
            .collect();
        let sst: Vec<(Selection, u8)> = match select_all(&paths, &board, max_bpc(), &want) {
            Ok(selections) => selections,
            Err(ModesetError::NoSink | ModesetError::Link) => Vec::new(),
            Err(e) => return Err(e),
        }
        .into_iter()
        .filter(|s| !ports_used.contains(&s.port))
        .filter_map(|s| {
            Some((
                s,
                crtc_of(s.port).filter(|&c| c < pool.count() && lit_crtcs & 1 << c == 0)?,
            ))
        })
        .collect();
        let mut mst_plans = Vec::with_capacity(mst.len());
        for route in mst {
            let unlit: Vec<Option<u8>> = route
                .crtcs
                .iter()
                .map(|c| c.filter(|&c| c < pool.count() && lit_crtcs & 1 << c == 0))
                .collect();
            let route = MstRoute {
                crtcs: &unlit,
                ..*route
            };
            let lit: Vec<Selection> = running
                .iter()
                .map(|m| m.selection)
                .filter(|s| s.port == route.port && s.mst.is_some())
                .collect();
            match self.plan_mst_route(&route, &ports, &lit)? {
                Ok(plan) => mst_plans.push(plan),
                Err(refusal) => return Ok(Err(refusal)),
            }
        }
        let mst_streams: Vec<_> = mst_plans.iter().map(|p| p.selections.as_slice()).collect();
        let mut new = route_streams(sst, &mst_streams)?;
        let limited = limited_range(broadcast_rgb());
        for (s, crtc) in new.iter_mut() {
            s.limited = limited && s.encoding.is_rgb();
            s.format = plane_format(*crtc);
            s.planes = plane_setup(*crtc);
            (s.colorspace, s.hdr) = output_color(*crtc);
        }
        let soc = self.display_soc()?;
        // The running displays with as many new ones as fit, in CRTC order.
        let mut n = new.len();
        let (plans, order) = loop {
            let mut joint: Vec<(Selection, Option<usize>, u8)> = running
                .iter()
                .map(|m| (m.selection, None, m.crtc))
                .chain(
                    new[..n]
                        .iter()
                        .enumerate()
                        .map(|(i, &(s, c))| (s, Some(i), c)),
                )
                .collect();
            joint.sort_by_key(|&(_, _, c)| c);
            let selections: Vec<_> = joint.iter().map(|&(s, _, _)| s).collect();
            let fixed: Vec<_> = joint.iter().map(|&(_, k, _)| k.is_none()).collect();
            let mut fairness_failed = false;
            match admit_selection_candidates_with(&soc, &selections, &fixed, true, &mut |s| {
                match self.refine_mst_payloads(&soc, s, &fixed) {
                    Ok(()) => true,
                    Err(BesideRefusal::DscFairness) => {
                        fairness_failed = true;
                        false
                    }
                    Err(_) => false,
                }
            }) {
                Some((chosen, plans)) => {
                    for ((s, k, _), choice) in joint.iter_mut().zip(chosen) {
                        *s = choice;
                        if let Some(k) = k {
                            new[*k].0 = choice;
                        }
                    }
                    let order: Vec<_> = joint
                        .into_iter()
                        .map(|(s, k, c)| (selection_mode(&s), k, c))
                        .collect();
                    break (plans, order);
                }
                None if fairness_failed => return Ok(Err(BesideRefusal::DscFairness)),
                None if n == 0 => return Ok(Err(BesideRefusal::Other)),
                None => n -= 1,
            }
        };
        new.truncate(n);
        if new.is_empty() {
            running.sort_by_key(|m| m.crtc);
            self.update_sst_outputs(Some(&soc), &paths, &board, &running);
            let selections: Vec<_> = running.iter().map(|m| m.selection).collect();
            for plan in &mst_plans {
                self.finish_mst_plan(plan, &soc, &selections);
            }
            return Ok(Ok(Configuration {
                displays: running,
                failed: None,
            }));
        }
        // Each running display's plan, in `running` order; the new ones'.
        let plan_of = |crtc: u8| {
            order
                .iter()
                .position(|&(_, _, c)| c == crtc)
                .map(|i| plans[i])
        };
        let running_plans: Vec<dml::Plan> = running
            .iter()
            .map(|m| plan_of(m.crtc))
            .collect::<Option<_>>()
            .ok_or(otg::Error::Invalid)?;
        let new_plans: Vec<dml::Plan> = new
            .iter()
            .map(|&(_, c)| plan_of(c))
            .collect::<Option<_>>()
            .ok_or(otg::Error::Invalid)?;
        let frl = running.iter().any(|m| m.selection.frl.is_some())
            || new.iter().any(|(s, _)| s.frl.is_some());
        let frl_dtb = if frl { Some(self.top_dtb_khz()?) } else { None };
        let request = configuration_clocks(&plans, frl_dtb);
        if running
            .iter()
            .zip(&running_plans)
            .any(|(m, p)| !keeps_pipes(m, p))
        {
            return Ok(Err(BesideRefusal::Other));
        }
        // The new streams added to the running state (dc_commit_streams'
        // context, the running streams and planes kept): their OTG masters,
        // planes and DML's pipe counts, preferring what the running state
        // leaves unused. Moving a running stream's pipes is a modeset.
        let streams: Vec<StreamPipes> = new
            .iter()
            .zip(&new_plans)
            .map(|((s, crtc), plan)| Ok(StreamPipes::of(*crtc, s, plan).on(self.stream_output(s)?)))
            .collect::<Result<_, ModesetError>>()?;
        let Some(acquired) = beside_pipes(&dc_state(&running), &streams, &running) else {
            return Ok(Err(BesideRefusal::Other));
        };
        let (new_pipes, extra): (Vec<u8>, Vec<DisplayPipes>) = acquired.into_iter().unzip();
        // SAFETY: the caller's obligations; the running displays stay lit.
        crate::out_of_line::boxed!(unsafe {
            self.transition_running(&mut running, &running_plans, request)
        })
        .await?;
        let mut lit = Vec::with_capacity(new.len());
        let mut failed = None;
        for (((&(selection, crtc), &pipe), plan), d) in
            new.iter().zip(&new_pipes).zip(&new_plans).zip(&extra)
        {
            self.select_display(pipe)?;
            let this = &mut *self;
            let clocks = crate::out_of_line::boxed!(async move {
                this.prepare_display_pipe_clocks_beside(pipe_clock_request(pipe, plan, &selection))
                    .await
                    .map_err(ModesetError::PipeClocks)?;
                if selection.dsc.is_some() {
                    this.start_display_dscclk(pipe)?;
                }
                for q in d.odm {
                    this.prepare_display_pipe_clocks_beside(dccg::Request {
                        pipe: q,
                        dpp_khz: plan.clocks.dppclk_khz,
                        pixel: dccg::PixelClock::OdmSegment,
                    })
                    .await
                    .map_err(ModesetError::PipeClocks)?;
                    if selection.dsc.is_some() {
                        this.start_display_dscclk(q)?;
                    }
                }
                for q in d.mpc {
                    this.prepare_display_pipe_clocks_beside(dccg::Request {
                        pipe: q,
                        dpp_khz: plan.clocks.dppclk_khz,
                        pixel: dccg::PixelClock::OdmSegment,
                    })
                    .await
                    .map_err(ModesetError::PipeClocks)?;
                }
                for (k, o) in d.overlays.iter().enumerate() {
                    let Some(o) = o else { continue };
                    let dpp = plan
                        .plane(k + 1)
                        .ok_or(ModesetError::Display(otg::Error::Invalid))?
                        .dppclk_khz;
                    for q in o.all() {
                        this.prepare_display_pipe_clocks_beside(dccg::Request {
                            pipe: q,
                            dpp_khz: dpp,
                            pixel: dccg::PixelClock::OdmSegment,
                        })
                        .await
                        .map_err(ModesetError::PipeClocks)?;
                    }
                }
                Ok::<(), ModesetError>(())
            })
            .await;
            let result = match clocks {
                // SAFETY: the caller's obligations; earlier displays stay lit.
                // Boxed: lighting's state is tens of KiB.
                Ok(()) => {
                    crate::out_of_line::boxed!(
                        // SAFETY: the caller's obligations; earlier displays
                        // stay lit.
                        unsafe { self.light(pipe, crtc, *d, &selection, plan, &mut fill) }
                    )
                    .await
                }
                Err(e) => Err(e),
            };
            match result {
                Ok(m) => lit.push(m),
                Err(e) => {
                    failed = Some(e);
                    break;
                }
            }
        }
        // optimize_bandwidth over what is lit now (a display that failed to
        // light is retired by its own unwind; its pipes are not targets).
        let mut targets: Vec<(u8, u32)> = running
            .iter()
            .flat_map(|m| running_dpp_targets(m, &m.plan))
            .collect();
        for m in &lit {
            targets.extend(running_dpp_targets(m, &m.plan));
        }
        // SAFETY: as above.
        crate::out_of_line::boxed!(unsafe {
            self.optimize_running(&mut running, request, &targets)
        })
        .await?;
        let mut displays = running;
        displays.extend(lit);
        displays.sort_by_key(|m| m.crtc);
        // Every display's offered modes beside the others, as lighting
        // computes them.
        let all = displays.clone();
        for (k, display) in displays.iter_mut().enumerate() {
            let s = &display.selection;
            let edid = match s.mst {
                Some(m) => self.mst_edid(s.port, m.sink),
                None => edid_of(&ports, &paths, s),
            };
            display.modes = self.offered_modes(&soc, &all, k, &edid);
            self.modesets.retain(display.clone());
        }
        self.update_sst_outputs(Some(&soc), &paths, &board, &displays);
        if failed.is_none() {
            let selections: Vec<_> = displays.iter().map(|m| m.selection).collect();
            for plan in &mst_plans {
                self.finish_mst_plan(plan, &soc, &selections);
            }
        }
        Ok(Ok(Configuration { displays, failed }))
    }
    /// After a display left: DML admits the running displays' modes again
    /// and, if each keeps its pipes, the configuration moves to the new
    /// plans in dcn401's prepare/optimize order (the clocks the departed
    /// display needed lowered last). Returns the updated displays. MST
    /// streams move like any other: their payloads and links are not
    /// touched (the departed stream's payload left with its teardown).
    /// # Safety
    /// As for `modeset_displays`, except that the running displays stay lit.
    pub async unsafe fn replan_displays(&mut self) -> Result<Vec<Modeset>, ModesetError> {
        // dcn401_prepare_bandwidth: pinned before any configuration change.
        self.pin_display_uclk().await?;
        self.teardowns.check_idle()?;
        let mut running: Vec<Modeset> = self.display_modesets().into_iter().flatten().collect();
        if running.is_empty() {
            return Ok(running);
        }
        running.sort_by_key(|m| m.crtc);
        let soc = self.display_soc()?;
        let modes: Vec<dml::Mode> = running.iter().map(|m| m.plan.mode).collect();
        let plans = admit_native_modes(&soc, &modes).map_err(otg::Error::Admission)?;
        if running.iter().zip(&plans).all(|(m, p)| *p == m.plan) {
            return Ok(running);
        }
        let frl = running.iter().any(|m| m.selection.frl.is_some());
        let frl_dtb = if frl { Some(self.top_dtb_khz()?) } else { None };
        let request = configuration_clocks(&plans, frl_dtb);
        // SAFETY: the caller's obligations.
        unsafe { self.transition_running(&mut running, &plans, request) }.await?;
        let targets: Vec<(u8, u32)> = running
            .iter()
            .flat_map(|m| running_dpp_targets(m, &m.plan))
            .collect();
        // SAFETY: as above.
        unsafe { self.optimize_running(&mut running, request, &targets) }.await?;
        Ok(running)
    }
}
