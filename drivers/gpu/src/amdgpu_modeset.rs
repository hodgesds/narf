// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! AMD KMS (Kernel Mode Setting) surface — connector / encoder /
//! CRTC topology.
//!
//! Ties together the lower-level codecs that already exist
//! ([`crate::amdgpu_dcn`], [`crate::amdgpu_atom_displayobj`],
//! [`crate::dp_link_training`], [`crate::dp_aux`]) into a single
//! KMS-style state object: per-CRTC scanout state, per-encoder
//! transport config, and per-connector hotplug status. Mirrors
//! the Linux `drm_crtc` / `drm_encoder` / `drm_connector` triad
//! the AMD DC backend feeds into.
//!
//! ## Reference
//!
//! - Linux `drivers/gpu/drm/amd/display/amdgpu_dm.c::amdgpu_dm_init`
//!   walks the ATOM display-object table, mints a `drm_connector`
//!   per path, attaches an encoder per object-chain, and binds the
//!   pair to a DC `pipe_ctx` (the CRTC analogue).
//! - Linux `drivers/gpu/drm/drm_crtc.c` / `drm_encoder.c` — DRM-
//!   core surface the AMD backend implements.
//! - Linux `display/dc/core/dc_link.c` — connector ↔ encoder
//!   pairing logic shared with DP link bring-up.
//!
//! The Linux code is GPL-2.0-or-later (matches NARF), so the
//! structural patterns are adapted directly. Per-IP register
//! programming stays in [`crate::amdgpu_dcn`].
//!
//! ## State machine
//!
//! ```text
//!   Connector::Disconnected  ─ hotplug+EDID → Connected
//!   Connector::Connected     ─ disappear  → Disconnected
//!
//!   Crtc::Inactive  ─ set_mode  → Programmed
//!   Crtc::Programmed ─ enable   → Active
//!   Crtc::Active    ─ disable   → Programmed
//!   Crtc::Programmed ─ unset_mode → Inactive
//! ```
//!
//! ## Scope
//!
//! - **Pure topology** — no MMIO here. The driver core feeds the
//!   ATOM table in (via [`crate::amdgpu_atom_displayobj`]) and
//!   pulls a `KmsState` out. To actually program a mode, callers
//!   pull a `ModesetPlan` and dispatch it through
//!   `crate::amdgpu_dcn::execute_modeset_chained` (video writes,
//!   then the plan's audio writes — audio starts only once
//!   scanout is live).
//! - **One CRTC per connector** in this stage — multi-monitor
//!   needs `pipe_ctx` arbitration that DC handles via the
//!   resource pool; we punt to "first available CRTC".
//! - **No cursor / overlay planes** — primary plane only. Cursor
//!   support lives in [`crate::amdgpu_pageflip`] once that lands.

extern crate alloc;

use alloc::vec::Vec;

use crate::amdgpu::Family;
use crate::amdgpu_atom_displayobj::{ConnectorKind, DisplayPath};
use crate::amdgpu_dcn::{
    dcn20_modeset_sequence, dcn32_modeset_sequence, dcn35_modeset_sequence, timing_for_mode,
    DcnWrite, ModeTiming,
};

// ── Connector ────────────────────────────────────────────────────

/// Hotplug-detection state for a single connector. Mirrors
/// `drm_connector_status` in Linux DRM.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum ConnectorStatus {
    /// HPD high + EDID readable.
    Connected,
    /// HPD low / no sink response.
    Disconnected,
    /// HPD asserted but EDID readback failed — sink is present
    /// but unreadable (early-boot wake, transient AUX failure).
    Unknown,
}

/// Sink audio capabilities for one connector, fed from the
/// sink's EDID CEA block (see
/// [`crate::amdgpu_hdmi_audio::parse_cea_audio_blocks`]).
#[derive(Clone, Debug)]
pub struct SinkAudioCaps {
    /// The sink's SAD list, in CEA block order.
    pub sads: Vec<crate::amdgpu_hdmi_audio::ShortAudioDescriptor>,
    /// CEA speaker-allocation mask (0x01 = FL/FR).
    pub speakers: u8,
}

/// A sink's EDID preferred mode (#1787): the first timing
/// `edid_timings` yields for the blob, which EDID 1.3+ makes the
/// preferred mode (base block's first detailed timing). The DRM/fb
/// caller (`AmdGpu::modeset_connected`) modesets a newly connected
/// connector with exactly this — width, height and refresh only,
/// because `plan_modeset` re-derives the full DCN timing from
/// those three via `timing_for_mode`. `None` means no EDID has
/// been fed for the connector yet, or the fed blob carried no
/// usable timing: the connector stays unmodeset rather than
/// falling back to an invented mode.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct PreferredMode {
    pub width: u32,
    pub height: u32,
    pub refresh_hz: u32,
}

impl PreferredMode {
    /// Derive the preferred mode from one `edid_timings` entry.
    /// Refresh is the pixel clock over the frame (`pixel_clock_khz
    /// * 1000 / (h_total * v_total)`); a zero total is a malformed
    ///   timing, not a 0 Hz mode.
    pub fn from_dml_timing(timing: &crate::amdgpu_dml::Timing) -> Option<Self> {
        if timing.h_total == 0 || timing.v_total == 0 {
            return None;
        }
        let frame = u64::from(timing.h_total) * u64::from(timing.v_total);
        let refresh = u64::from(timing.pixel_clock_khz) * 1000 / frame;
        Some(Self {
            width: timing.h_active,
            height: timing.v_active,
            refresh_hz: u32::try_from(refresh).unwrap_or(u32::MAX),
        })
    }
}

/// One KMS connector. Index into [`KmsState::connectors`] doubles
/// as the connector's stable ID for the duration of a probe.
#[derive(Clone, Debug)]
pub struct Connector {
    /// Physical connector type per ATOM object id.
    pub kind: ConnectorKind,
    /// Per-instance index from the ATOM path (e.g. DP-0, DP-1).
    pub instance: u8,
    /// Last-seen hotplug state.
    pub status: ConnectorStatus,
    /// CRTC currently driving this connector, if any.
    pub bound_crtc: Option<u8>,
    /// Encoder linked to this connector via the ATOM object chain.
    pub bound_encoder: Option<u8>,
    /// ATOM `usDeviceTag` — the firmware's notion of this output.
    pub device_tag: u16,
    /// Sink audio capabilities fed from EDID, if the sink's
    /// audio side has been read. `None` means unknown — the plan
    /// layer falls back to the baseline LPCM stereo 48 kHz stream
    /// every HDMI sink must accept.
    pub audio_caps: Option<SinkAudioCaps>,
    /// The sink's EDID preferred mode, retained when an EDID blob
    /// is fed for this connector. `None` until a feed — the
    /// DRM/fb caller leaves the connector unmodeset rather than
    /// inventing a mode.
    pub preferred_mode: Option<PreferredMode>,
}

impl Connector {
    /// `true` if a modeset is possible against this connector.
    /// `Disconnected` connectors are skipped by `pick_crtc`.
    pub fn is_modesettable(&self) -> bool {
        matches!(self.status, ConnectorStatus::Connected)
    }

    /// `true` if the connector signal type requires DP link
    /// training before scanout. eDP + DP both train.
    pub fn requires_link_training(&self) -> bool {
        matches!(self.kind, ConnectorKind::Dp | ConnectorKind::Edp)
    }

    /// `true` if the connector is an internal panel (no HPD pin,
    /// no detach). eDP / LVDS / DSI.
    pub fn is_internal_panel(&self) -> bool {
        matches!(self.kind, ConnectorKind::Edp | ConnectorKind::Lvds)
    }
}

// ── Encoder ──────────────────────────────────────────────────────

/// Encoder transport type. Linux's `drm_encoder.encoder_type`
/// uses a richer enum (TMDS, LVDS, DAC, DSI, …); we collapse to
/// the categories the modeset path actually branches on.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum EncoderKind {
    /// DP / eDP — full DP link training path required.
    DigitalPort,
    /// HDMI — TMDS, no link training; pixel-clock select only.
    Hdmi,
    /// DVI — TMDS like HDMI but no audio stream.
    Dvi,
    /// Analog VGA — DAC, deprecated; only present on legacy boards.
    Dac,
    /// LVDS / DSI panel — direct panel link, no negotiation.
    Panel,
}

/// One KMS encoder.
#[derive(Clone, Debug)]
pub struct Encoder {
    pub kind: EncoderKind,
    /// The DIG / transmitter index this encoder drives — derived
    /// from the ATOM encoder object via Linux's
    /// `translate_encoder_to_transmitter` (UNIPHY pair + enum id),
    /// NOT the raw `ENCODER_OBJECT_ID_*` (0x1e/0x20/0x21/0x25):
    /// the display-audio request uses this value directly as the
    /// DIG whose AFMT block the enable sequence programs.
    pub instance: u8,
    /// Connectors this encoder can drive. One-to-many on boards
    /// with shared transmitters; one-to-one on most laptops.
    pub possible_connectors: u32,
}

impl Encoder {
    pub fn supports_connector(&self, idx: u8) -> bool {
        idx < 32 && (self.possible_connectors & (1u32 << idx)) != 0
    }
}

// ── CRTC ─────────────────────────────────────────────────────────

/// CRTC (display pipe / OTG) state.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum CrtcState {
    /// No mode set. OTG_MASTER_EN = 0.
    Inactive,
    /// `set_mode` written but `enable` hasn't fired. HUBP / OPP /
    /// OTG registers are loaded; the master enable is still low.
    Programmed,
    /// OTG running, scanning the framebuffer. `enable` has run.
    Active,
}

/// One KMS CRTC. Maps 1:1 to a DCN pipe; AMD chips ship 4 pipes
/// on consumer parts (Renoir / Phoenix) and on Navi31 (DCN 3.2:
/// `num_timing_generator = 4` in `dcn32_resource.c`).
#[derive(Clone, Debug)]
pub struct Crtc {
    /// Hardware pipe index (0..n_pipes).
    pub pipe: u8,
    pub state: CrtcState,
    /// Mode currently programmed (or `None` if `Inactive`).
    pub mode: Option<CrtcMode>,
}

/// Mode programmed into a CRTC. Carries the full DCN timing so
/// the modeset codec can replay without re-deriving it.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct CrtcMode {
    pub width: u32,
    pub height: u32,
    pub refresh_hz: u32,
    pub stride_pixels: u32,
    /// Phys base of the primary plane's framebuffer (VRAM addr).
    pub surface_phys: u64,
}

// ── KMS state ────────────────────────────────────────────────────

/// Top-level KMS state. One per AMD GPU. Built once at probe by
/// walking the ATOM display-object table, then mutated by hotplug
/// + modeset events.
#[derive(Clone, Debug, Default)]
pub struct KmsState {
    pub connectors: Vec<Connector>,
    pub encoders: Vec<Encoder>,
    pub crtcs: Vec<Crtc>,
}

impl KmsState {
    /// Mint the CRTC pool with `n_pipes` inactive CRTCs. Callers pass
    /// 4: AMD APUs ship 4 pipes (HUBP/DPP/OPP/OTG quads), and Navi31
    /// (DCN 3.2) has 4 too (`num_timing_generator = 4` in
    /// `dcn32_resource.c`).
    pub fn new(n_pipes: u8) -> Self {
        let crtcs = (0..n_pipes)
            .map(|pipe| Crtc {
                pipe,
                state: CrtcState::Inactive,
                mode: None,
            })
            .collect();
        Self {
            connectors: Vec::new(),
            encoders: Vec::new(),
            crtcs,
        }
    }

    /// Walk an ATOM display-object table and mint a [`Connector`]
    /// per path. Encoder pool is populated separately via
    /// [`Self::push_encoder`] — paths only carry the `gpu_object_id`
    /// of the first object in the chain.
    pub fn ingest_atom_paths<I>(&mut self, paths: I)
    where
        I: IntoIterator<Item = DisplayPath>,
    {
        for path in paths {
            self.connectors.push(Connector {
                kind: path.connector_kind,
                instance: path.connector_index,
                // Internal panels start `Connected` (no HPD to
                // poll); external connectors start `Disconnected`
                // and flip to `Connected` on the first HPD IRQ.
                status: match path.connector_kind {
                    ConnectorKind::Edp | ConnectorKind::Lvds => ConnectorStatus::Connected,
                    _ => ConnectorStatus::Disconnected,
                },
                bound_crtc: None,
                bound_encoder: None,
                device_tag: path.device_tag,
                audio_caps: None,
                preferred_mode: None,
            });
        }
    }

    /// Append an encoder discovered in the ATOM object chain.
    pub fn push_encoder(&mut self, kind: EncoderKind, instance: u8, possible_connectors: u32) {
        self.encoders.push(Encoder {
            kind,
            instance,
            possible_connectors,
        });
    }

    /// Bind an encoder to a connector by index. Both must already
    /// exist in their respective pools.
    pub fn bind_encoder(&mut self, connector_idx: u8, encoder_idx: u8) -> Result<(), KmsError> {
        let conn = self
            .connectors
            .get_mut(connector_idx as usize)
            .ok_or(KmsError::NoSuchConnector)?;
        let enc = self
            .encoders
            .get(encoder_idx as usize)
            .ok_or(KmsError::NoSuchEncoder)?;
        if !enc.supports_connector(connector_idx) {
            return Err(KmsError::EncoderMismatch);
        }
        conn.bound_encoder = Some(encoder_idx);
        Ok(())
    }

    /// Update connector hotplug status. Called from the HPD IRQ
    /// handler once EDID readback has either succeeded
    /// ([`ConnectorStatus::Connected`]) or failed
    /// ([`ConnectorStatus::Unknown`]).
    pub fn set_status(&mut self, connector_idx: u8, status: ConnectorStatus) {
        if let Some(c) = self.connectors.get_mut(connector_idx as usize) {
            let was = c.status;
            c.status = status;
            // A connector that just disconnected drops its CRTC
            // binding — the pipe goes back to the free pool.
            if was == ConnectorStatus::Connected && status != ConnectorStatus::Connected {
                if let Some(crtc_idx) = c.bound_crtc.take() {
                    if let Some(crtc) = self.crtcs.get_mut(crtc_idx as usize) {
                        crtc.state = CrtcState::Inactive;
                        crtc.mode = None;
                    }
                }
            }
        }
    }

    /// Pick a free CRTC for `connector_idx` and bind them. Returns
    /// the CRTC index (`pipe` field). Linux's `pipe_ctx`
    /// arbitration is more complex (priority by output kind, MPC
    /// tree topology) — we use first-fit.
    pub fn pick_crtc(&mut self, connector_idx: u8) -> Result<u8, KmsError> {
        // Sanity-check the connector exists + is modesettable.
        let conn = self
            .connectors
            .get(connector_idx as usize)
            .ok_or(KmsError::NoSuchConnector)?;
        if !conn.is_modesettable() {
            return Err(KmsError::ConnectorDisconnected);
        }
        if let Some(existing) = conn.bound_crtc {
            return Ok(existing);
        }
        for crtc in &mut self.crtcs {
            if crtc.state == CrtcState::Inactive {
                let pipe = crtc.pipe;
                // Mark the pipe as claimed so subsequent pick_crtc
                // calls see it as unavailable until set_status resets
                // it to Inactive on disconnect.
                crtc.state = CrtcState::Programmed;
                // Re-borrow the connector mutably (split borrow
                // since `crtc` was holding self.crtcs).
                if let Some(c) = self.connectors.get_mut(connector_idx as usize) {
                    c.bound_crtc = Some(pipe);
                }
                return Ok(pipe);
            }
        }
        Err(KmsError::NoFreeCrtc)
    }

    /// Lookup connector by ATOM `usDeviceTag`. Used by the
    /// hotplug ISR to translate the IH packet's device tag back
    /// into a connector index.
    pub fn connector_by_device_tag(&self, tag: u16) -> Option<u8> {
        self.connectors
            .iter()
            .position(|c| c.device_tag == tag)
            .map(|i| i as u8)
    }
}

// ── Modeset plan ─────────────────────────────────────────────────

/// One full modeset plan — what the codec produced for a CRTC, in
/// the order the driver should write to BAR5.
#[derive(Clone, Debug)]
pub struct ModesetPlan {
    pub crtc_idx: u8,
    pub connector_idx: u8,
    pub timing: ModeTiming,
    pub writes: Vec<DcnWrite>,
    /// Display-audio enable writes for an external HDMI/DP
    /// connector (`amdgpu_dcn20_audio`), empty when the connector
    /// carries no audio endpoint on this path or the caller did not
    /// resolve the BASE_IDX 2 segment. Execute AFTER `writes`: the
    /// video sequence ends with OTG_MASTER_EN, and audio starts only
    /// once scanout is live.
    pub audio_writes: Vec<DcnWrite>,
}

/// Build a modeset plan against the given KMS state + family.
/// The plan is pure — execution happens through
/// [`amdgpu_dcn::execute_modeset`].
///
/// `dcn_base` is the discovery-resolved DCN block base
/// (`amdgpu::ip_block_base(HW_ID_DCN, 0)`). `dcn_base2` is the
/// BASE_IDX 2 segment (`ip_block_base_idx(HW_ID_DCN, 0, 2)`), where
/// the DIG/AFMT and Azalia blocks live; pass 0 when unresolved, and
/// the plan carries no display audio.
#[allow(clippy::too_many_arguments)] // wide hardware/ABI signature: each arg maps to a distinct DCN register group
pub fn plan_modeset(
    kms: &KmsState,
    family: Family,
    connector_idx: u8,
    width: u32,
    height: u32,
    refresh_hz: u32,
    stride_pixels: u32,
    surface_phys: u64,
    dcn_base: u32,
    dcn_base2: u32,
) -> Result<ModesetPlan, KmsError> {
    let conn = kms
        .connectors
        .get(connector_idx as usize)
        .ok_or(KmsError::NoSuchConnector)?;
    if !conn.is_modesettable() {
        return Err(KmsError::ConnectorDisconnected);
    }
    let crtc_idx = conn.bound_crtc.ok_or(KmsError::NoCrtc)?;
    let timing = timing_for_mode(width, height, refresh_hz).ok_or(KmsError::UnsupportedMode)?;
    let writes = match family {
        // Navi4 has no legacy modeset path: its display goes through
        // the native Navi48 platform path only.
        Family::Navi4 => return Err(KmsError::UnsupportedMode),
        // Navi3 (Navi31/32 DCN 3.2.0, Navi33 DCN 3.2.1) runs the DCN 3.2
        // sequence on the bound CRTC's pipe. A pipe at or above 4 —
        // reachable only while the KMS pool still mints the old
        // six-pipe assumption (lane 0 owns that fix) — fails closed
        // here instead of programming another pipe's registers.
        Family::Navi3 => {
            let pipe = kms
                .crtcs
                .get(crtc_idx as usize)
                .map_or(crtc_idx, |c| c.pipe);
            dcn32_modeset_sequence(&timing, surface_phys, stride_pixels, dcn_base, pipe)
                .ok_or(KmsError::UnsupportedMode)?
        }
        // Phoenix is DCN **3.1.4**, not 3.5 — and the two differ exactly
        // where it matters: `regOTG0_OTG_V_BLANK_START_END` is 0x1b36 on
        // 3.1.4 and 0x1b38 on 3.5, `V_SYNC_A` 0x1b37 against 0x1b39, and
        // `OTG_CONTROL` 0x1b41 against 0x1b43. DCN 3.1.4 agrees with DCN 2.0
        // on every OTG register the 2.0 sequence touches, so the 2.0 sequence
        // is the correct one for it. Selecting the 3.5 sequence here put every
        // vertical timing register and the master enable two dwords past where
        // they live.
        //
        // Verified against Linux 7.4-rc2 (`dcn_2_0_0_offset.h` vs
        // `dcn_3_1_4_offset.h`): H_TOTAL 0x1b2a, H_BLANK_START_END 0x1b2b,
        // H_SYNC_A 0x1b2c, V_TOTAL 0x1b2f, V_BLANK_START_END 0x1b36,
        // V_SYNC_A 0x1b37, V_SYNC_A_CNTL 0x1b38, OTG_CONTROL 0x1b41 and
        // OTG_INTERRUPT_CONTROL 0x1b59 are identical on both. The DCN 2.0
        // caps split (Navi10 `res_cap_nv10` 6/6/6, Navi14 mobile
        // `res_cap_nv14` 5/5/5, `dcn20_resource.c:683/721`) is a pipe-count
        // difference only — the register layout is one shared header.
        // Renoir and Green Sardine are not DCN 2.0 consumers at all: Linux
        // maps them to DCN 2.1 (`dc_resource.c`, `dcn21_resource.c`
        // `res_cap_rn` 4/5/5), whose OTG ids match 2.0's in
        // `dcn_2_1_0_offset.h`.
        //
        // Raphael (DCN 3.1.5) takes the same 2.0 sequence through the `_`
        // arm below, and that routing is correct: 3.1.5 has no hwseq of its
        // own — `dcn315_resource.c:2325` calls `dcn31_hw_sequencer_construct`,
        // and that table (`dcn31_init.c` `dcn31_funcs`) assigns the modeset
        // path (front-end program, plane-address update, stream
        // enable/unblank, TG lock, bandwidth) to `dcn20_*` functions — and
        // every register the sequence touches is at the same id in
        // `dcn_3_1_5_offset.h`, except one: `OTG_INTERRUPT_CONTROL` (0x1b59)
        // has no 3.1.5 register (the id is unassigned; the OTG block jumps
        // from 0x1b58 to 0x1b62). The sequence only ever writes 0 there
        // (interrupts off), so the write cannot set anything — it stays,
        // documented, rather than splitting the sequence for a zero-valued
        // write. Linux's own DCN 2.0 hwseq never touches that register
        // either (`dcn20_hwseq.c`: vupdate interrupts go through
        // `setup_vertical_interrupt2`, 0x1b67, which 3.1.5 does have).
        //
        // `dcn35_modeset_sequence` is kept for Strix, which really is 3.5.
        Family::Phoenix => dcn20_modeset_sequence(&timing, surface_phys, stride_pixels, dcn_base),
        // Strix runs the DCN 3.5 sequence on the bound CRTC's pipe
        // (pipe-0-only like the 2.0 sequence: the single-display path
        // has no KMS CRTC to take a pipe from).
        Family::Strix => dcn35_modeset_sequence(&timing, surface_phys, stride_pixels, dcn_base),
        _ => dcn20_modeset_sequence(&timing, surface_phys, stride_pixels, dcn_base),
    };
    // Display audio rides the same plan for the families the 2.0
    // sequence serves (DCN 2.0 and 3.1.4 share the audio register
    // map). The request is negotiated from the connector's fed
    // caps when present, else the baseline LPCM stereo 48 kHz
    // stream; the fed SADs program the Azalia descriptor words.
    let audio_writes = if dcn_base2 != 0 {
        display_audio_request(kms, conn, crtc_idx, &timing)
            .map(|req| {
                let sads = conn
                    .audio_caps
                    .as_ref()
                    .map(|c| c.sads.as_slice())
                    .unwrap_or(&[]);
                crate::amdgpu_dcn20_audio::dcn20_audio_enable_sequence(
                    dcn_base, dcn_base2, &req, sads,
                )
            })
            .unwrap_or_default()
    } else {
        Vec::new()
    };
    Ok(ModesetPlan {
        crtc_idx,
        connector_idx,
        timing,
        writes,
        audio_writes,
    })
}

/// Feed a connector's sink audio capabilities, parsed from its
/// EDID CEA block. Returns `false` when the connector index is
/// out of range. The caps are stored regardless of connector
/// kind — the plan layer only emits audio for external HDMI/DP
/// outputs, so caps on an internal panel stay inert.
pub fn feed_connector_audio_caps(
    kms: &mut KmsState,
    connector_idx: u8,
    sads: Vec<crate::amdgpu_hdmi_audio::ShortAudioDescriptor>,
    speakers: u8,
) -> bool {
    let Some(conn) = kms.connectors.get_mut(connector_idx as usize) else {
        return false;
    };
    conn.audio_caps = Some(SinkAudioCaps { sads, speakers });
    true
}

/// Retain a connector's EDID preferred mode (#1787), resolved by
/// the caller from a fed EDID blob. Returns `false` when the
/// connector index is out of range; overwriting a previous mode
/// on a re-feed is the caller's intent (a re-plugged sink may
/// report a different preferred mode).
pub fn feed_connector_preferred_mode(
    kms: &mut KmsState,
    connector_idx: u8,
    mode: PreferredMode,
) -> bool {
    let Some(conn) = kms.connectors.get_mut(connector_idx as usize) else {
        return false;
    };
    conn.preferred_mode = Some(mode);
    true
}

/// The sample rate a negotiated request programs: the best LPCM
/// rate the sink's SADs admit among the rates the ACR tables
/// cover (32 / 44.1 / 48 kHz), preferring 48 kHz; the baseline
/// 48 kHz when no SAD admits one (every HDMI sink must accept
/// basic LPCM stereo 48 kHz, so the fallback is always safe).
/// Higher SAD rates (88.2 / 96 / 176.4 / 192 kHz) are not
/// selected: the enable sequence's ACR pairs cover 32 / 44.1 /
/// 48 kHz only.
fn negotiated_rate(caps: &SinkAudioCaps) -> u32 {
    use crate::amdgpu_hdmi_audio::AudioFormat;
    let mut best = 0;
    for sad in &caps.sads {
        if sad.format != AudioFormat::LinearPcm {
            continue;
        }
        if sad.sample_rates.r48k {
            return 48_000;
        }
        if sad.sample_rates.r44k {
            best = 44_100;
        } else if sad.sample_rates.r32k && best == 0 {
            best = 32_000;
        }
    }
    if best == 0 {
        48_000
    } else {
        best
    }
}

/// The display-audio request for a connector being modeset, if the
/// connector is an external HDMI/DP output. The DIG and the Azalia
/// endpoint follow the bound encoder's ATOM instance (falling back
/// to the connector's own instance); the DTO source is the bound
/// CRTC's pipe. Rate and speaker byte are negotiated from the
/// connector's fed caps when present, else the baseline LPCM
/// stereo 48 kHz / FL-FR.
fn display_audio_request(
    kms: &KmsState,
    conn: &Connector,
    crtc_idx: u8,
    timing: &ModeTiming,
) -> Option<crate::amdgpu_dcn20_audio::Dcn20AudioRequest> {
    use crate::amdgpu_dcn20_audio::{Dcn20AudioRequest, DisplayAudioSignal};
    let signal = match conn.kind {
        ConnectorKind::HdmiA | ConnectorKind::HdmiB => DisplayAudioSignal::Hdmi,
        ConnectorKind::Dp => DisplayAudioSignal::Dp,
        _ => return None,
    };
    let dig = conn
        .bound_encoder
        .and_then(|e| kms.encoders.get(e as usize))
        .map_or(conn.instance, |e| e.instance);
    let otg = kms.crtcs.get(crtc_idx as usize)?.pipe;
    let (speakers, sample_rate_hz) = match &conn.audio_caps {
        Some(caps) => (caps.speakers, negotiated_rate(caps)),
        None => (0x01, 48_000),
    };
    Some(Dcn20AudioRequest {
        otg,
        dig,
        endpoint: dig,
        signal,
        pixel_clock_khz: timing.pixel_clock_khz,
        h_total: timing.h_total,
        h_active: timing.h_active,
        speakers,
        sample_rate_hz,
    })
}

/// Display-audio teardown writes for a connector, or `None` when
/// the connector has no audio endpoint on this path. Execute the
/// returned writes BEFORE the OTG master-enable clear that tears
/// the mode down: the sequence mutes and disables the endpoint
/// while scanout is still live, the mirror of `ModesetPlan::
/// audio_writes` starting after it.
pub fn plan_audio_disable(
    kms: &KmsState,
    connector_idx: u8,
    dcn_base: u32,
    dcn_base2: u32,
) -> Option<Vec<DcnWrite>> {
    if dcn_base2 == 0 {
        return None;
    }
    let conn = kms.connectors.get(connector_idx as usize)?;
    let crtc_idx = conn.bound_crtc?;
    // The disable builder reads only the routing fields; the timing
    // fields are inert there, so a zeroed timing is honest.
    let timing = ModeTiming {
        h_active: 0,
        v_active: 0,
        h_total: 0,
        v_total: 0,
        h_blank_start: 0,
        h_blank_end: 0,
        v_blank_start: 0,
        v_blank_end: 0,
        h_sync_start: 0,
        h_sync_end: 0,
        v_sync_start: 0,
        v_sync_end: 0,
        pixel_clock_khz: 0,
        h_sync_positive: false,
        v_sync_positive: false,
    };
    let req = display_audio_request(kms, conn, crtc_idx, &timing)?;
    Some(crate::amdgpu_dcn20_audio::dcn20_audio_disable_sequence(
        dcn_base, dcn_base2, &req,
    ))
}

/// What the display-audio layer needs on a connector hotplug
/// transition. Compute this from the PRE-transition `KmsState`
/// and apply the status change afterwards: disconnect drops
/// the CRTC binding in `set_status`, so a disable computed
/// after the transition would find nothing to tear down.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HotplugAudioAction {
    /// The connector now needs a modeset: the caller runs
    /// `plan_modeset` + `execute_modeset_chained` for it. Audio
    /// rides the plan when the connector is an external HDMI/DP
    /// output.
    ReprogramAudio { connector_idx: u8 },
    /// Execute these writes BEFORE video teardown (the OTG
    /// master-enable clear): they mute and disable the endpoint
    /// while scanout is still live.
    DisableAudio { writes: Vec<DcnWrite> },
    /// No audio action (internal panel, unknown connector, or a
    /// status that doesn't move audio).
    None,
}

/// Map a hotplug transition to its display-audio action.
/// `new_status` is the status the connector is moving TO;
/// `kms` must still be in the pre-transition state (see
/// [`HotplugAudioAction`]).
pub fn hotplug_audio_action(
    kms: &KmsState,
    connector_idx: u8,
    new_status: ConnectorStatus,
    dcn_base: u32,
    dcn_base2: u32,
) -> HotplugAudioAction {
    let Some(conn) = kms.connectors.get(connector_idx as usize) else {
        return HotplugAudioAction::None;
    };
    match new_status {
        ConnectorStatus::Connected => match conn.kind {
            ConnectorKind::HdmiA | ConnectorKind::HdmiB | ConnectorKind::Dp => {
                HotplugAudioAction::ReprogramAudio { connector_idx }
            }
            _ => HotplugAudioAction::None,
        },
        ConnectorStatus::Disconnected => {
            match plan_audio_disable(kms, connector_idx, dcn_base, dcn_base2) {
                Some(writes) if !writes.is_empty() => HotplugAudioAction::DisableAudio { writes },
                _ => HotplugAudioAction::None,
            }
        }
        ConnectorStatus::Unknown => HotplugAudioAction::None,
    }
}

/// Display-audio enable writes to re-execute on PM resume, for
/// every still-Connected external connector with a programmed
/// mode. The resume handler runs these AFTER `set_mode`
/// re-programs video (audio starts only once scanout is live),
/// mirroring the plan layer's video-then-audio order.
/// Connectors without a mode, without a timing-table entry, or
/// without an audio endpoint contribute nothing.
pub fn resume_display_audio_writes(kms: &KmsState, dcn_base: u32, dcn_base2: u32) -> Vec<DcnWrite> {
    if dcn_base2 == 0 {
        return Vec::new();
    }
    let mut writes = Vec::new();
    for conn in kms.connectors.iter() {
        if conn.status != ConnectorStatus::Connected {
            continue;
        }
        let Some(crtc_idx) = conn.bound_crtc else {
            continue;
        };
        let Some(crtc) = kms.crtcs.get(crtc_idx as usize) else {
            continue;
        };
        let Some(mode) = crtc.mode else {
            continue;
        };
        let Some(timing) = timing_for_mode(mode.width, mode.height, mode.refresh_hz) else {
            continue;
        };
        if let Some(req) = display_audio_request(kms, conn, crtc_idx, &timing) {
            let sads = conn
                .audio_caps
                .as_ref()
                .map(|c| c.sads.as_slice())
                .unwrap_or(&[]);
            writes.extend(crate::amdgpu_dcn20_audio::dcn20_audio_enable_sequence(
                dcn_base, dcn_base2, &req, sads,
            ));
        }
    }
    writes
}
pub fn commit_modeset(kms: &mut KmsState, plan: &ModesetPlan) {
    if let Some(crtc) = kms.crtcs.get_mut(plan.crtc_idx as usize) {
        crtc.state = CrtcState::Programmed;
        crtc.mode = Some(CrtcMode {
            width: plan.timing.h_active as u32,
            height: plan.timing.v_active as u32,
            refresh_hz: refresh_from_timing(&plan.timing),
            stride_pixels: derive_stride(plan),
            surface_phys: derive_surface(plan),
        });
    }
}

/// Mark a CRTC as `Active` (OTG_MASTER_EN written). Separate from
/// `commit_modeset` because the codec emits the master-enable as
/// the last write in the sequence; the bookkeeping update flows
/// after the write retires.
pub fn mark_active(kms: &mut KmsState, crtc_idx: u8) {
    if let Some(crtc) = kms.crtcs.get_mut(crtc_idx as usize) {
        if matches!(crtc.state, CrtcState::Programmed | CrtcState::Active) {
            crtc.state = CrtcState::Active;
        }
    }
}

/// Tear down a CRTC's mode — reset state to `Inactive`. The
/// driver still needs to write OTG_MASTER_EN=0 itself; this is
/// the post-write bookkeeping. For a connector with display
/// audio, execute `plan_audio_disable`'s writes BEFORE that
/// master-enable clear.
pub fn unset_mode(kms: &mut KmsState, crtc_idx: u8) {
    if let Some(crtc) = kms.crtcs.get_mut(crtc_idx as usize) {
        crtc.state = CrtcState::Inactive;
        crtc.mode = None;
    }
}

fn refresh_from_timing(t: &ModeTiming) -> u32 {
    if t.h_total == 0 || t.v_total == 0 {
        return 0;
    }
    // pixel_clock_khz × 1000 / (htotal × vtotal). Rounded.
    let pix_per_frame = (t.h_total as u64) * (t.v_total as u64);
    let hz = ((t.pixel_clock_khz as u64) * 1000 + pix_per_frame / 2) / pix_per_frame;
    hz as u32
}

// `ModesetPlan` doesn't separately carry stride / phys after
// the codec runs — both are encoded in the write list. Recover
// from the plan by scanning the writes for the relevant offsets.
fn derive_stride(_plan: &ModesetPlan) -> u32 {
    // Codec emits PRIMARY_SURFACE_PITCH, but the offset varies
    // by family. The KMS bookkeeping uses the value the caller
    // passed into `plan_modeset`, so we don't actually need to
    // back-derive it here — the field is carried in plan-builder
    // state. Return 0 as a sentinel; the real value is recorded
    // before commit by `commit_modeset_full`.
    0
}

fn derive_surface(_plan: &ModesetPlan) -> u64 {
    0
}

/// Variant of [`commit_modeset`] that takes stride + surface in
/// hand so the bookkeeping stores the actual values. Prefer this
/// over the unsuffixed variant — the unsuffixed version is kept
/// for callers that don't have the originals to hand.
pub fn commit_modeset_full(
    kms: &mut KmsState,
    plan: &ModesetPlan,
    stride_pixels: u32,
    surface_phys: u64,
) {
    if let Some(crtc) = kms.crtcs.get_mut(plan.crtc_idx as usize) {
        crtc.state = CrtcState::Programmed;
        crtc.mode = Some(CrtcMode {
            width: plan.timing.h_active as u32,
            height: plan.timing.v_active as u32,
            refresh_hz: refresh_from_timing(&plan.timing),
            stride_pixels,
            surface_phys,
        });
    }
}

// ── Errors ───────────────────────────────────────────────────────

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum KmsError {
    NoSuchConnector,
    NoSuchEncoder,
    EncoderMismatch,
    ConnectorDisconnected,
    NoFreeCrtc,
    NoCrtc,
    UnsupportedMode,
    /// The driver cannot program a mode yet: KMS state was never
    /// initialised at probe, firmware is not loaded, or the DCN
    /// block is undiscoverable. The specific cause goes in the
    /// caller's console log; the variant only says "not ready".
    NotReady,
}

// ── Helpers exposed for amdgpu_dcn re-export ─────────────────────

/// Convenience: count active CRTCs. Used by power-management to
/// decide whether to allow APU C-state entry (any active CRTC
/// disables deep idle).
pub fn active_crtc_count(kms: &KmsState) -> usize {
    kms.crtcs
        .iter()
        .filter(|c| c.state == CrtcState::Active)
        .count()
}

/// Convenience: count connected sinks. Used by the firmware path
/// to decide whether to load the eDP-specific DMCUB blob or skip
/// it (no panels → DMCUB is a no-op).
pub fn connected_count(kms: &KmsState) -> usize {
    kms.connectors
        .iter()
        .filter(|c| c.status == ConnectorStatus::Connected)
        .count()
}

// Re-export so callers writing `amdgpu_modeset::DcnWrite` find it.
pub use crate::amdgpu_dcn::DcnWrite as Write;

// ── Smoke tests ──────────────────────────────────────────────────

#[cfg(target_arch = "x86_64")]
mod smoke_tests {
    use super::*;
    use crate::amdgpu_atom_displayobj::ConnectorKind;
    use narf_kernel_test::{kernel_test_in, TestResult};

    fn smoke_kms_state_starts_empty() -> TestResult {
        let s = KmsState::default();
        if !s.connectors.is_empty() {
            return TestResult::Fail("default connectors not empty");
        }
        if !s.encoders.is_empty() {
            return TestResult::Fail("default encoders not empty");
        }
        if !s.crtcs.is_empty() {
            return TestResult::Fail("default crtcs not empty");
        }
        // n_pipes path mints CRTCs in Inactive state.
        let s = KmsState::new(4);
        if s.crtcs.len() != 4 {
            return TestResult::Fail("new(4) didn't mint 4 crtcs");
        }
        for (i, c) in s.crtcs.iter().enumerate() {
            if c.pipe != i as u8 {
                return TestResult::Fail("pipe index mismatch");
            }
            if c.state != CrtcState::Inactive {
                return TestResult::Fail("new crtc not Inactive");
            }
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/gpu", smoke_kms_state_starts_empty);

    fn smoke_kms_connector_ingestion_classifies_internal() -> TestResult {
        let mut s = KmsState::new(4);
        let paths = [
            DisplayPath {
                device_tag: 0x0040,
                connector_kind: ConnectorKind::Edp,
                connector_index: 0,
                gpu_object_id: 0x2100,
            },
            DisplayPath {
                device_tag: 0x0080,
                connector_kind: ConnectorKind::HdmiA,
                connector_index: 0,
                gpu_object_id: 0x2101,
            },
            DisplayPath {
                device_tag: 0x0100,
                connector_kind: ConnectorKind::Dp,
                connector_index: 1,
                gpu_object_id: 0x2102,
            },
        ];
        s.ingest_atom_paths(paths.iter().copied());
        if s.connectors.len() != 3 {
            return TestResult::Fail("path ingest dropped entries");
        }
        // eDP is an internal panel — starts Connected.
        if s.connectors[0].status != ConnectorStatus::Connected {
            return TestResult::Fail("eDP did not start Connected");
        }
        // External (HDMI / DP) — start Disconnected, await HPD.
        if s.connectors[1].status != ConnectorStatus::Disconnected {
            return TestResult::Fail("HDMI did not start Disconnected");
        }
        if s.connectors[2].status != ConnectorStatus::Disconnected {
            return TestResult::Fail("DP did not start Disconnected");
        }
        // Connector predicates.
        if !s.connectors[0].is_internal_panel() {
            return TestResult::Fail("eDP not flagged internal");
        }
        if !s.connectors[2].requires_link_training() {
            return TestResult::Fail("DP not flagged link-training");
        }
        if s.connectors[1].requires_link_training() {
            return TestResult::Fail("HDMI flagged link-training");
        }
        // device_tag lookup round-trips.
        if s.connector_by_device_tag(0x0080) != Some(1) {
            return TestResult::Fail("device_tag lookup failed");
        }
        if s.connector_by_device_tag(0xBEEF).is_some() {
            return TestResult::Fail("device_tag for missing returned Some");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/gpu",
        smoke_kms_connector_ingestion_classifies_internal
    );

    fn smoke_kms_pick_crtc_first_fit() -> TestResult {
        let mut s = KmsState::new(4);
        s.ingest_atom_paths(
            [DisplayPath {
                device_tag: 0x0040,
                connector_kind: ConnectorKind::Edp,
                connector_index: 0,
                gpu_object_id: 0x2100,
            }]
            .iter()
            .copied(),
        );
        // eDP starts Connected → pick succeeds, returns pipe 0.
        let pipe = s.pick_crtc(0).expect("pick_crtc Connected eDP failed");
        if pipe != 0 {
            return TestResult::Fail("pick_crtc didn't return first pipe");
        }
        // Re-picking returns same pipe (idempotent).
        let pipe2 = s.pick_crtc(0).expect("pick_crtc re-pick failed");
        if pipe2 != pipe {
            return TestResult::Fail("pick_crtc not idempotent");
        }
        // Disconnect drops the CRTC binding.
        s.set_status(0, ConnectorStatus::Disconnected);
        if s.connectors[0].bound_crtc.is_some() {
            return TestResult::Fail("disconnect did not unbind crtc");
        }
        if s.crtcs[0].state != CrtcState::Inactive {
            return TestResult::Fail("CRTC not returned to Inactive on unbind");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/gpu", smoke_kms_pick_crtc_first_fit);

    fn smoke_kms_pick_crtc_no_free() -> TestResult {
        // 1 pipe in pool, 2 modesettable connectors — second pick
        // returns NoFreeCrtc.
        let mut s = KmsState::new(1);
        s.ingest_atom_paths(
            [
                DisplayPath {
                    device_tag: 0x0040,
                    connector_kind: ConnectorKind::Edp,
                    connector_index: 0,
                    gpu_object_id: 0x2100,
                },
                DisplayPath {
                    device_tag: 0x0080,
                    connector_kind: ConnectorKind::Lvds,
                    connector_index: 0,
                    gpu_object_id: 0x2101,
                },
            ]
            .iter()
            .copied(),
        );
        if s.pick_crtc(0).is_err() {
            return TestResult::Fail("first pick should succeed");
        }
        if s.pick_crtc(1) != Err(KmsError::NoFreeCrtc) {
            return TestResult::Fail("second pick should hit NoFreeCrtc");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/gpu", smoke_kms_pick_crtc_no_free);

    fn smoke_kms_modeset_plan_round_trip() -> TestResult {
        let mut s = KmsState::new(4);
        s.ingest_atom_paths(
            [DisplayPath {
                device_tag: 0x0040,
                connector_kind: ConnectorKind::Edp,
                connector_index: 0,
                gpu_object_id: 0x2100,
            }]
            .iter()
            .copied(),
        );
        s.pick_crtc(0).expect("pick_crtc");
        let plan = match plan_modeset(
            &s,
            Family::Renoir,
            0,
            1920,
            1080,
            60,
            1920,
            0x8000_0000,
            0x0000_5000,
            0,
        ) {
            Ok(p) => p,
            Err(_) => return TestResult::Fail("plan_modeset failed"),
        };
        if plan.crtc_idx != 0 {
            return TestResult::Fail("plan crtc_idx wrong");
        }
        if plan.timing.h_active != 1920 {
            return TestResult::Fail("plan timing h_active wrong");
        }
        if plan.writes.is_empty() {
            return TestResult::Fail("plan writes empty");
        }
        // Commit bookkeeping.
        commit_modeset_full(&mut s, &plan, 1920, 0x8000_0000);
        if s.crtcs[0].state != CrtcState::Programmed {
            return TestResult::Fail("commit didn't move CRTC to Programmed");
        }
        mark_active(&mut s, 0);
        if s.crtcs[0].state != CrtcState::Active {
            return TestResult::Fail("mark_active didn't activate");
        }
        if active_crtc_count(&s) != 1 {
            return TestResult::Fail("active_crtc_count wrong");
        }
        unset_mode(&mut s, 0);
        if s.crtcs[0].state != CrtcState::Inactive {
            return TestResult::Fail("unset_mode didn't reset state");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/gpu", smoke_kms_modeset_plan_round_trip);

    /// Cezanne (0x1638) shares `Family::Renoir` with Renoir (0x1636),
    /// so the same `dcn20_modeset_sequence` serves it. Pins that a
    /// Cezanne plan flows through the 2.0 sequence: the master enable
    /// lands on OTG_CONTROL 0x1b41 (the 3.5 sequence would put it at
    /// 0x1b43, two dwords past where it lives on DCN 2.1).
    fn smoke_kms_modeset_plan_cezanne_uses_dcn20_sequence() -> TestResult {
        let mut s = KmsState::new(4);
        s.ingest_atom_paths(
            [DisplayPath {
                device_tag: 0x0040,
                connector_kind: ConnectorKind::Edp,
                connector_index: 0,
                gpu_object_id: 0x2100,
            }]
            .iter()
            .copied(),
        );
        s.pick_crtc(0).expect("pick_crtc");
        let plan = match plan_modeset(
            &s,
            Family::Renoir,
            0,
            1920,
            1080,
            60,
            1920,
            0x8000_0000,
            0x0000_5000,
            0,
        ) {
            Ok(p) => p,
            Err(_) => return TestResult::Fail("plan_modeset failed"),
        };
        if plan.writes.is_empty() {
            return TestResult::Fail("plan writes empty");
        }
        if !plan
            .writes
            .iter()
            .any(|w| w.addr == 0x0000_5000 + crate::amdgpu_dcn::OTG0_OTG_CONTROL)
        {
            return TestResult::Fail("no OTG master-enable write at 0x1b41");
        }
        if plan.writes.iter().any(|w| w.addr == 0x0000_5000 + 0x1b43) {
            return TestResult::Fail("DCN 3.5 OTG address in a DCN 2.1 plan");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/gpu",
        smoke_kms_modeset_plan_cezanne_uses_dcn20_sequence
    );

    fn smoke_kms_modeset_plan_display_audio() -> TestResult {
        use crate::amdgpu_dcn20_audio::{
            AFMT_AUDIO_PACKET_CONTROL, DCCG_AUDIO_DTO_SOURCE, DIG_STRIDE,
        };
        let mut s = KmsState::new(4);
        s.connectors.push(Connector {
            kind: ConnectorKind::HdmiA,
            instance: 1,
            status: ConnectorStatus::Connected,
            bound_crtc: None,
            bound_encoder: Some(0),
            device_tag: 0x0080,
            audio_caps: None,
            preferred_mode: None,
        });
        s.encoders.push(Encoder {
            kind: EncoderKind::Hdmi,
            instance: 1,
            possible_connectors: 0b0001,
        });
        if s.pick_crtc(0).is_err() {
            return TestResult::Fail("pick_crtc for HDMI");
        }
        // Without the BASE_IDX 2 segment the plan stays video-only.
        let plan = match plan_modeset(
            &s,
            Family::Renoir,
            0,
            1920,
            1080,
            60,
            1920,
            0x8000_0000,
            0x0000_5000,
            0,
        ) {
            Ok(p) => p,
            Err(_) => return TestResult::Fail("plan_modeset (no base2) failed"),
        };
        if !plan.audio_writes.is_empty() {
            return TestResult::Fail("audio writes without a BASE_IDX 2 base");
        }
        if plan_audio_disable(&s, 0, 0x5000, 0).is_some() {
            return TestResult::Fail("audio disable without a BASE_IDX 2 base");
        }
        // With the segment resolved, the plan carries the audio
        // enable sequence: DTO folded on the video base, AFMT on
        // the segment-2 base at the bound encoder's DIG (instance 1).
        let plan = match plan_modeset(
            &s,
            Family::Renoir,
            0,
            1920,
            1080,
            60,
            1920,
            0x8000_0000,
            0x0000_5000,
            0x0000_9000,
        ) {
            Ok(p) => p,
            Err(_) => return TestResult::Fail("plan_modeset (base2) failed"),
        };
        if plan.audio_writes.is_empty() {
            return TestResult::Fail("HDMI plan must carry audio writes");
        }
        if plan.audio_writes[0]
            != (DcnWrite {
                addr: 0x5000 + DCCG_AUDIO_DTO_SOURCE,
                value: 0,
            })
        {
            return TestResult::Fail("audio writes must lead with the DTO source (OTG 0)");
        }
        let afmt = 0x9000 + AFMT_AUDIO_PACKET_CONTROL + DIG_STRIDE;
        if !plan.audio_writes.iter().any(|w| w.addr == afmt) {
            return TestResult::Fail("audio writes must reach DIG1's AFMT block");
        }
        // Teardown mirrors it: disable writes exist and mute first.
        let off = match plan_audio_disable(&s, 0, 0x5000, 0x9000) {
            Some(w) => w,
            None => return TestResult::Fail("HDMI teardown must have audio writes"),
        };
        if off.first().copied()
            != Some(DcnWrite {
                addr: afmt,
                value: 0,
            })
        {
            return TestResult::Fail("audio teardown must mute DIG1 first");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/gpu", smoke_kms_modeset_plan_display_audio);

    fn smoke_kms_encoder_binding_validation() -> TestResult {
        let mut s = KmsState::new(4);
        s.ingest_atom_paths(
            [DisplayPath {
                device_tag: 0x0040,
                connector_kind: ConnectorKind::Edp,
                connector_index: 0,
                gpu_object_id: 0x2100,
            }]
            .iter()
            .copied(),
        );
        // Encoder 0 supports connector 0 only.
        s.push_encoder(EncoderKind::DigitalPort, 0, 0b0001);
        if s.bind_encoder(0, 0).is_err() {
            return TestResult::Fail("compatible encoder bind failed");
        }
        if s.connectors[0].bound_encoder != Some(0) {
            return TestResult::Fail("encoder binding not recorded");
        }
        // Encoder 1 supports only connector 5 (out of range).
        s.push_encoder(EncoderKind::Hdmi, 1, 0b100000);
        if s.bind_encoder(0, 1) != Err(KmsError::EncoderMismatch) {
            return TestResult::Fail("incompatible encoder bind not rejected");
        }
        // Missing slot.
        if s.bind_encoder(99, 0) != Err(KmsError::NoSuchConnector) {
            return TestResult::Fail("missing connector not flagged");
        }
        if s.bind_encoder(0, 99) != Err(KmsError::NoSuchEncoder) {
            return TestResult::Fail("missing encoder not flagged");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/gpu", smoke_kms_encoder_binding_validation);

    fn hdmi_kms_with_crtc() -> KmsState {
        let mut s = KmsState::new(4);
        s.ingest_atom_paths(
            [DisplayPath {
                device_tag: 0x0080,
                connector_kind: ConnectorKind::HdmiA,
                connector_index: 0,
                gpu_object_id: 0x2101,
            }]
            .iter()
            .copied(),
        );
        s.set_status(0, ConnectorStatus::Connected);
        s.push_encoder(EncoderKind::Hdmi, 1, 0b0001);
        s.bind_encoder(0, 0).expect("bind encoder");
        s.pick_crtc(0).expect("pick crtc");
        s
    }

    fn smoke_kms_display_audio_negotiated_plan() -> TestResult {
        use crate::amdgpu_dcn20_audio::{
            AFMT_AUDIO_PACKET_CONTROL, AZF0ENDPOINT0_INDEX, AZ_ENDPOINT_STRIDE, AZ_HDMI_CONNECTION,
            DCCG_AUDIO_DTO0_MODULE, DCCG_AUDIO_DTO0_PHASE, DCCG_AUDIO_DTO_SOURCE, DIG_STRIDE,
        };
        use crate::amdgpu_hdmi_audio::{
            AudioFormat, SampleRates, ShortAudioDescriptor, IX_PIN_CONTROL_AUDIO_DESCRIPTOR0,
        };
        let mut s = hdmi_kms_with_crtc();
        // Baseline first: no caps fed → LPCM stereo 48 kHz.
        let plan = match plan_modeset(
            &s,
            Family::Renoir,
            0,
            1920,
            1080,
            60,
            1920,
            0x8000_0000,
            0x5000,
            0x9000,
        ) {
            Ok(p) => p,
            Err(_) => return TestResult::Fail("baseline plan failed"),
        };
        if plan.audio_writes.len() < 3
            || plan.audio_writes[0]
                != (DcnWrite {
                    addr: 0x5000 + DCCG_AUDIO_DTO_SOURCE,
                    value: 0,
                })
            || plan.audio_writes[1]
                != (DcnWrite {
                    addr: 0x5000 + DCCG_AUDIO_DTO0_MODULE,
                    value: 148_500_000,
                })
            || plan.audio_writes[2]
                != (DcnWrite {
                    addr: 0x5000 + DCCG_AUDIO_DTO0_PHASE,
                    value: 48_000,
                })
        {
            return TestResult::Fail("baseline DTO must be 48 kHz");
        }
        // Feed caps: LPCM 44.1 kHz-only + AC-3, speakers FL/FR.
        let sads = alloc::vec![
            ShortAudioDescriptor {
                format: AudioFormat::LinearPcm,
                channel_count: 2,
                sample_rates: SampleRates {
                    r44k: true,
                    ..Default::default()
                },
                size_or_bitrate: 0x01,
            },
            ShortAudioDescriptor {
                format: AudioFormat::Ac3,
                channel_count: 6,
                sample_rates: SampleRates {
                    r48k: true,
                    ..Default::default()
                },
                size_or_bitrate: 0x00,
            },
        ];
        if !feed_connector_audio_caps(&mut s, 0, sads, 0x01) {
            return TestResult::Fail("feed caps failed");
        }
        if feed_connector_audio_caps(&mut s, 99, alloc::vec![], 0x01) {
            return TestResult::Fail("feed caps must reject bad index");
        }
        let plan = match plan_modeset(
            &s,
            Family::Renoir,
            0,
            1920,
            1080,
            60,
            1920,
            0x8000_0000,
            0x5000,
            0x9000,
        ) {
            Ok(p) => p,
            Err(_) => return TestResult::Fail("negotiated plan failed"),
        };
        // Negotiated rate: 44.1 kHz is the only LPCM rate admitted.
        if plan.audio_writes.len() < 3
            || plan.audio_writes[2]
                != (DcnWrite {
                    addr: 0x5000 + DCCG_AUDIO_DTO0_PHASE,
                    value: 44_100,
                })
        {
            return TestResult::Fail("negotiated DTO phase must be 44100");
        }
        // Endpoint 1 (encoder instance): speaker byte + HDMI bit,
        // descriptor words for both SADs, samples flowing last.
        let az_index = 0x9000 + AZF0ENDPOINT0_INDEX + AZ_ENDPOINT_STRIDE;
        let mut pairs: Vec<(u32, u32)> = Vec::new();
        let mut i = 0;
        while i + 1 < plan.audio_writes.len() {
            if plan.audio_writes[i].addr == az_index {
                pairs.push((plan.audio_writes[i].value, plan.audio_writes[i + 1].value));
            }
            i += 1;
        }
        if !pairs
            .iter()
            .any(|&(ix, v)| ix == 0x25 && v == (0x01 | AZ_HDMI_CONNECTION))
        {
            return TestResult::Fail("speaker write must carry 0x01 + HDMI connection");
        }
        // LPCM 44.1k-only: 1 | 0x02<<8 | 0x01<<16 | 0x02<<24.
        if !pairs
            .iter()
            .any(|&(ix, v)| ix == IX_PIN_CONTROL_AUDIO_DESCRIPTOR0 && v == 0x0201_0201)
        {
            return TestResult::Fail("LPCM descriptor word must be 0x02010201");
        }
        if !pairs
            .iter()
            .any(|&(ix, v)| ix == IX_PIN_CONTROL_AUDIO_DESCRIPTOR0 + 1 && v == 0x0405)
        {
            return TestResult::Fail("AC-3 descriptor word must be 0x0405");
        }
        let afmt = 0x9000 + AFMT_AUDIO_PACKET_CONTROL + DIG_STRIDE;
        if plan.audio_writes.last().copied()
            != Some(DcnWrite {
                addr: afmt,
                value: 1,
            })
        {
            return TestResult::Fail("samples must flow last");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/gpu", smoke_kms_display_audio_negotiated_plan);

    fn smoke_kms_hotplug_audio_actions() -> TestResult {
        use crate::amdgpu_dcn20_audio::{
            AFMT_AUDIO_PACKET_CONTROL, DCCG_AUDIO_DTO_SOURCE, DIG_STRIDE,
        };
        let mut s = hdmi_kms_with_crtc();
        // Connect on an external HDMI connector: reprogram.
        if hotplug_audio_action(&s, 0, ConnectorStatus::Connected, 0x5000, 0x9000)
            != (HotplugAudioAction::ReprogramAudio { connector_idx: 0 })
        {
            return TestResult::Fail("HDMI connect must reprogram audio");
        }
        // Disconnect, computed pre-transition (binding still held):
        // disable writes that mute first and release the DTO last.
        let afmt = 0x9000 + AFMT_AUDIO_PACKET_CONTROL + DIG_STRIDE;
        match hotplug_audio_action(&s, 0, ConnectorStatus::Disconnected, 0x5000, 0x9000) {
            HotplugAudioAction::DisableAudio { writes } => {
                if writes.first().copied()
                    != Some(DcnWrite {
                        addr: afmt,
                        value: 0,
                    })
                {
                    return TestResult::Fail("disconnect disable must mute first");
                }
                if writes.last().copied()
                    != Some(DcnWrite {
                        addr: 0x5000 + DCCG_AUDIO_DTO_SOURCE,
                        value: 0,
                    })
                {
                    return TestResult::Fail("disconnect disable must release DTO last");
                }
            }
            _ => return TestResult::Fail("HDMI disconnect must disable audio"),
        }
        // Unknown status / connector: no action.
        if hotplug_audio_action(&s, 0, ConnectorStatus::Unknown, 0x5000, 0x9000)
            != HotplugAudioAction::None
        {
            return TestResult::Fail("Unknown status must be no action");
        }
        if hotplug_audio_action(&s, 99, ConnectorStatus::Connected, 0x5000, 0x9000)
            != HotplugAudioAction::None
        {
            return TestResult::Fail("unknown connector must be no action");
        }
        // Internal panel: connect needs no audio action.
        s.ingest_atom_paths(
            [DisplayPath {
                device_tag: 0x0040,
                connector_kind: ConnectorKind::Edp,
                connector_index: 0,
                gpu_object_id: 0x2100,
            }]
            .iter()
            .copied(),
        );
        if hotplug_audio_action(&s, 1, ConnectorStatus::Connected, 0x5000, 0x9000)
            != HotplugAudioAction::None
        {
            return TestResult::Fail("eDP connect must be no audio action");
        }
        // After the transition lands, the binding is gone, so a
        // late disconnect action finds nothing to tear down.
        s.set_status(0, ConnectorStatus::Disconnected);
        if hotplug_audio_action(&s, 0, ConnectorStatus::Disconnected, 0x5000, 0x9000)
            != HotplugAudioAction::None
        {
            return TestResult::Fail("post-transition disconnect must be no action");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/gpu", smoke_kms_hotplug_audio_actions);

    fn smoke_kms_resume_display_audio_writes() -> TestResult {
        use crate::amdgpu_dcn20_audio::DCCG_AUDIO_DTO_SOURCE;
        let mut s = hdmi_kms_with_crtc();
        let plan = match plan_modeset(
            &s,
            Family::Renoir,
            0,
            1920,
            1080,
            60,
            1920,
            0x8000_0000,
            0x5000,
            0x9000,
        ) {
            Ok(p) => p,
            Err(_) => return TestResult::Fail("resume plan failed"),
        };
        commit_modeset_full(&mut s, &plan, 1920, 0x8000_0000);
        let writes = resume_display_audio_writes(&s, 0x5000, 0x9000);
        if writes.is_empty()
            || writes[0]
                != (DcnWrite {
                    addr: 0x5000 + DCCG_AUDIO_DTO_SOURCE,
                    value: 0,
                })
        {
            return TestResult::Fail("resume must re-emit the audio enable writes");
        }
        // Disconnected at resume: nothing to re-program.
        s.set_status(0, ConnectorStatus::Disconnected);
        if !resume_display_audio_writes(&s, 0x5000, 0x9000).is_empty() {
            return TestResult::Fail("resume after disconnect must be empty");
        }
        // No BASE_IDX 2 segment: nothing to program.
        if !resume_display_audio_writes(&s, 0x5000, 0).is_empty() {
            return TestResult::Fail("resume without base2 must be empty");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/gpu", smoke_kms_resume_display_audio_writes);
}
