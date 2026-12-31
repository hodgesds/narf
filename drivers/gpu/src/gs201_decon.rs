// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! GS201 DECON0 + DSIM KMS and Samsung S6E3FC3 panel model
//! (Pixel 7 "panther" programme #5676, issue #5684).
//!
//! Host/fixture model over the DRM core types in [`crate::drm`]:
//! one CRTC (DECON0), one DSI encoder (DSIM0), one DSI connector
//! (the panel), `max_win` planes, a mode/plane/DPMS state
//! machine, and the panel brightness/DPMS command model.
//! Silicon is unrun: no device interaction happened in this
//! lane, and nothing here has touched hardware.
//!
//! ## Evidence, and what is deliberately not claimed
//!
//! `[image]` = stock DTB `gs201-1.dtb` + panther MP overlay
//! `dtbo.img.22.dtbo` from the M0 audit; `[source]` = cited
//! community source; `[unknown]` = not assumed, fail-closed.
//!
//! - DECON0 `samsung,exynos-decon` `[image]`: windows
//!   main `0x1c240000+0x6000`, win `0x1c250000+0x6000`,
//!   sub `0x1c260000+0x10000`, wincon `0x1c270000+0x6000`,
//!   dqe `0x1c2a0000+0xf000`, cgc-dma `0x1c0be000+0x1000`;
//!   `decon,id = <0>`, `max_win = <6>`, `ppc = <2>`,
//!   `connector = <1 2 8>`, one `power-domains` phandle (the
//!   disp domain), three `iommus` (SysMMU) phandles,
//!   `hibernation` present, six interrupts
//!   (frame_start/frame_done/extra/dimming_start/dimming_end/
//!   cgc-dma). No `clocks` property: clock ownership is
//!   `[unknown]` from DT, so this model never gates a clock
//!   (clocks bind DT-generically via #5677/#5714 when a tree
//!   states them; the vendor node there never gates either).
//! - DSIM0 `samsung,exynos-dsim` `[image]`: windows
//!   dsi `0x1c2c0000+0x300`, dphy `0x1c2e0100+0x700`,
//!   dphy-extra `0x1c2e0000+0x100`; `dsim,id = <0>`, one
//!   interrupt, `te-gpio` present, `te_from = <0>`.
//!   `dsim_mode`/`dphy_diag` are phandle references whose
//!   targets' semantics are `[unknown]` here; unused.
//! - Panel `[image]`: overlay `panel@0`,
//!   `samsung,s6e3fc3-p10`, label `sdc-s6e3fc3-p10`,
//!   `channel = <0>`, `reset-gpios`, `vci-supply` and
//!   `vddi-supply` phandles, a `touch` phandle. The overlay
//!   `dsim-modes/1080x2400` node states `pmsk = <2 0xb3 2
//!   0x5cab>`, `hs-clk = <0x44e>`, `esc-clk = <0x14>`; units
//!   and `pmsk` field meanings are `[unknown]`, so the raw
//!   cells are carried, never interpreted. Refresh rate is
//!   not stated in the DT evidence: `[unknown]`, modelled as
//!   `None`, never invented.
//! - Panel init sequence: `[unknown]`. No DCS init table is
//!   in the DT evidence, so [`Panel::init`] fails closed
//!   unless the caller supplies a sequence as evidence data.
//!   The same holds for the DECON command-mode trigger: the
//!   only lead is a community simplefb unmask write
//!   `0x1c240030 = 0x3061` `[source: omamobile device.conf,
//!   via the M0 audit]`, register semantics unverified. It
//!   is emitted only when the caller explicitly presents
//!   that lead as evidence, labelled unverified.
//! - DCS opcodes and DSI packet data types below are the
//!   MIPI DCS/DSI standards (sleep in/out, display on/off,
//!   write display brightness), not panel-specific data.
//!   Whether this panel honours each one, its brightness
//!   curve/maximum, and any vendor unlock prefix are
//!   `[unknown]` and named in the remainder.
//! - Regulators/power domains (#5679): `vci`/`vddi` and the
//!   disp power domain are bootloader-owned. This model may
//!   request power-up; it refuses rail disable, voltage
//!   changes and power-domain gating outright. "Works
//!   because ABL left it on" is the stated assumption until
//!   a silicon lane reads state back.
//!
//! ## Remainder (named, not hidden)
//!
//! DECON/DSIM register programming (window/plane config,
//! DPHY PLL/timing, DSC, command-mode TE trigger timing),
//! the S6E3FC3 vendor init/brightness-calibration sequences,
//! refresh-rate and lane-count evidence, SysMMU binding
//! (#5680), clock/PD readback, and all silicon validation.

use alloc::vec;
use alloc::vec::Vec;

use crate::drm::card::{Connector, ConnectorStatus, ConnectorType, Crtc, Encoder, EncoderType};
use crate::drm::connector_state::Dpms;
use crate::Mode;

/// DECON compatible in the stock DT `[image]`.
pub const DECON_COMPATIBLE: &str = "samsung,exynos-decon";
/// DSIM compatible in the stock DT `[image]`.
pub const DSIM_COMPATIBLE: &str = "samsung,exynos-dsim";
/// Panel compatible in the panther MP overlay `[image]`.
pub const PANEL_COMPATIBLE: &str = "samsung,s6e3fc3-p10";
/// Panel label in the panther MP overlay `[image]`.
pub const PANEL_LABEL: &str = "sdc-s6e3fc3-p10";

/// One DT `reg` window, bound generically from the tree.
/// The panther constants below are the expected fixture
/// values, not a substitute for reading the received DT.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct DtWindow {
    pub name: &'static str,
    pub base: u64,
    pub size: u64,
}

impl DtWindow {
    pub const fn contains(&self, addr: u64) -> bool {
        addr >= self.base && addr < self.base + self.size
    }
}

/// DECON0 windows `[image]`, in `reg-names` order.
pub const DECON0_WINDOWS: [DtWindow; 6] = [
    DtWindow {
        name: "main",
        base: 0x1c24_0000,
        size: 0x6000,
    },
    DtWindow {
        name: "win",
        base: 0x1c25_0000,
        size: 0x6000,
    },
    DtWindow {
        name: "sub",
        base: 0x1c26_0000,
        size: 0x1_0000,
    },
    DtWindow {
        name: "wincon",
        base: 0x1c27_0000,
        size: 0x6000,
    },
    DtWindow {
        name: "dqe",
        base: 0x1c2a_0000,
        size: 0xf000,
    },
    DtWindow {
        name: "cgc-dma",
        base: 0x1c0b_e000,
        size: 0x1000,
    },
];

/// DSIM0 windows `[image]`, in `reg-names` order.
pub const DSIM0_WINDOWS: [DtWindow; 3] = [
    DtWindow {
        name: "dsi",
        base: 0x1c2c_0000,
        size: 0x300,
    },
    DtWindow {
        name: "dphy",
        base: 0x1c2e_0100,
        size: 0x700,
    },
    DtWindow {
        name: "dphy-extra",
        base: 0x1c2e_0000,
        size: 0x100,
    },
];

/// `max_win` on DECON0 `[image]`: the plane count ceiling.
pub const DECON0_MAX_WIN: u32 = 6;
/// `ppc` (pixels per clock) on DECON0 `[image]`. Carried as
/// evidence; no timing is derived from it here.
pub const DECON0_PPC: u32 = 2;
/// `connector = <1 2 8>` on DECON0 `[image]`. Field meanings
/// are vendor `[unknown]`; carried raw, never interpreted.
pub const DECON0_CONNECTOR_CELLS: [u32; 3] = [1, 2, 8];

/// The one evidenced panel mode: 1080x2400 `[image]`.
/// Refresh is `[unknown]` in the DT evidence.
pub const PANEL_WIDTH: u32 = 1080;
pub const PANEL_HEIGHT: u32 = 2400;
/// `hs-clk` raw cell from `dsim-modes/1080x2400` `[image]`;
/// unit `[unknown]`.
pub const DSIM_HS_CLK_RAW: u32 = 0x44e;
/// `esc-clk` raw cell from `dsim-modes/1080x2400` `[image]`;
/// unit `[unknown]`.
pub const DSIM_ESC_CLK_RAW: u32 = 0x14;
/// `pmsk` raw cells from `dsim-modes/1080x2400` `[image]`;
/// field meanings `[unknown]`.
pub const DSIM_PMSK_RAW: [u32; 4] = [2, 0xb3, 2, 0x5cab];

/// Community simplefb trigger-unmask lead `[source:
/// omamobile device.conf via M0 audit]`, semantics
/// unverified. Offset within the DECON main window and the
/// value written. Never emitted without explicit evidence
/// presentation; see [`DeconKms::trigger_flip`].
pub const TRIGGER_LEAD_OFFSET: u64 = 0x30;
pub const TRIGGER_LEAD_VALUE: u32 = 0x3061;

/// Errors. `UnknownSequence` is the fail-closed stub: it
/// names the remainder instead of inventing register or
/// command values.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum DeconError {
    /// Compatible/id/window shape does not match the
    /// evidenced DECON0/DSIM0/panel binding.
    ProbeMismatch(&'static str),
    /// Mode is not the evidenced 1080x2400 panel mode.
    InvalidMode,
    /// Plane index/rect/format/pitch rejected.
    InvalidPlane(&'static str),
    /// Operation not valid in the current state.
    InvalidState(&'static str),
    /// The sequence is `[unknown]` from evidence; the
    /// payload names exactly what evidence is owed.
    UnknownSequence(&'static str),
    /// Bootloader-owned rail/PD/clock: gating refused
    /// (#5679 policy, #5677 never-gate-unknown).
    BootloaderOwned(&'static str),
}

/// How clocks bind. The stock DT states no `clocks` on
/// DECON/DSIM `[image]`; a tree that does binds generically
/// through the #5677 providers. Either way this driver
/// never gates a clock it does not provably own.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum ClockBinding {
    /// No `clocks` property in DT: bootloader/ACPM-left
    /// clocks stay on, `clk_ignore_unused` equivalent.
    AbsentInDt,
    /// DT stated clock specifiers; resolved by the clock
    /// framework, enable-only from here.
    DtGeneric { count: u32 },
}

/// A bootloader-owned supply/power-domain declaration from
/// DT (`vci-supply`, `vddi-supply`, disp `power-domains`).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Supply {
    pub name: &'static str,
    /// Phandle as stated in DT (0 = not stated).
    pub phandle: u32,
}

/// Everything probe needs, read from the received DT by the
/// caller. Addresses are data, not panther hardcoding: the
/// fixture constants above are what the stock tree states.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Probe {
    pub decon_compatible: &'static str,
    pub decon_id: u32,
    pub decon_windows: Vec<DtWindow>,
    pub max_win: u32,
    pub dsim_compatible: &'static str,
    pub dsim_id: u32,
    pub dsim_windows: Vec<DtWindow>,
    pub panel_compatible: &'static str,
    pub panel_channel: u32,
    pub supplies: Vec<Supply>,
    /// Disp power-domain phandle (0 = not stated).
    pub power_domain: u32,
    pub clocks: ClockBinding,
}

impl Probe {
    /// The stock panther binding `[image]`, as a fixture.
    /// Phandles are the raw overlay/base values; a real boot
    /// re-reads them from the merged tree ABL hands over.
    pub fn panther_fixture() -> Self {
        Self {
            decon_compatible: DECON_COMPATIBLE,
            decon_id: 0,
            decon_windows: DECON0_WINDOWS.to_vec(),
            max_win: DECON0_MAX_WIN,
            dsim_compatible: DSIM_COMPATIBLE,
            dsim_id: 0,
            dsim_windows: DSIM0_WINDOWS.to_vec(),
            panel_compatible: PANEL_COMPATIBLE,
            panel_channel: 0,
            supplies: vec![
                Supply {
                    name: "vci",
                    phandle: 0x77,
                },
                Supply {
                    name: "vddi",
                    phandle: 0x78,
                },
            ],
            power_domain: 0x21,
            clocks: ClockBinding::AbsentInDt,
        }
    }

    fn validate(&self) -> Result<(), DeconError> {
        if self.decon_compatible != DECON_COMPATIBLE || self.decon_id != 0 {
            return Err(DeconError::ProbeMismatch("decon compatible/id"));
        }
        if self.dsim_compatible != DSIM_COMPATIBLE || self.dsim_id != 0 {
            return Err(DeconError::ProbeMismatch("dsim compatible/id"));
        }
        if self.panel_compatible != PANEL_COMPATIBLE || self.panel_channel != 0 {
            return Err(DeconError::ProbeMismatch("panel compatible/channel"));
        }
        for name in ["main", "win", "sub", "wincon", "dqe", "cgc-dma"] {
            if !self
                .decon_windows
                .iter()
                .any(|w| w.name == name && w.size > 0)
            {
                return Err(DeconError::ProbeMismatch("decon window missing"));
            }
        }
        for name in ["dsi", "dphy", "dphy-extra"] {
            if !self
                .dsim_windows
                .iter()
                .any(|w| w.name == name && w.size > 0)
            {
                return Err(DeconError::ProbeMismatch("dsim window missing"));
            }
        }
        if self.max_win == 0 || self.max_win > DECON0_MAX_WIN {
            return Err(DeconError::ProbeMismatch("max_win out of range"));
        }
        // Supplies and the disp PD must be declared so the
        // bootloader-owned policy has something to protect;
        // an undeclared rail is not permission to gate it.
        for name in ["vci", "vddi"] {
            if !self
                .supplies
                .iter()
                .any(|s| s.name == name && s.phandle != 0)
            {
                return Err(DeconError::ProbeMismatch("panel supply undeclared"));
            }
        }
        if self.power_domain == 0 {
            return Err(DeconError::ProbeMismatch("disp power-domain undeclared"));
        }
        Ok(())
    }

    fn window(&self, windows: &[DtWindow], name: &str) -> DtWindow {
        // validate() has already proven presence.
        *windows.iter().find(|w| w.name == name).unwrap()
    }
}

/// Panel mode. Refresh is `None` until evidence states it;
/// a caller with evidence may state it, this model never
/// invents one.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct PanelMode {
    pub width: u32,
    pub height: u32,
    pub refresh_hz: Option<u16>,
}

impl PanelMode {
    pub const EVIDENCED: Self = Self {
        width: PANEL_WIDTH,
        height: PANEL_HEIGHT,
        refresh_hz: None,
    };

    pub fn validate(&self) -> Result<(), DeconError> {
        if self.width != PANEL_WIDTH || self.height != PANEL_HEIGHT {
            return Err(DeconError::InvalidMode);
        }
        if self.refresh_hz == Some(0) {
            return Err(DeconError::InvalidMode);
        }
        Ok(())
    }

    /// DRM core mode. Unknown refresh surfaces as 0, the
    /// same "not stated" convention, never a guessed rate.
    pub fn drm_mode(&self) -> Mode {
        Mode {
            width: self.width,
            height: self.height,
            refresh_hz: self.refresh_hz.unwrap_or(0),
            bpp: 32,
        }
    }
}

/// MIPI DCS standard commands used by the panel model.
/// Opcodes are the DCS standard, not S6E3FC3 vendor data;
/// panel support for each is silicon-owed.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum DcsCommand {
    SleepIn,
    SleepOut,
    DisplayOff,
    DisplayOn,
    /// Write display brightness, one parameter byte.
    /// Curve/maximum on this panel: `[unknown]`.
    WriteBrightness(u8),
    /// A caller-supplied vendor command, presented as
    /// evidence data (e.g. a transcribed init table). This
    /// model never fabricates these.
    Vendor {
        opcode: u8,
        params: &'static [u8],
    },
}

impl DcsCommand {
    pub fn opcode(&self) -> u8 {
        match self {
            Self::SleepIn => 0x10,
            Self::SleepOut => 0x11,
            Self::DisplayOff => 0x28,
            Self::DisplayOn => 0x29,
            Self::WriteBrightness(_) => 0x51,
            Self::Vendor { opcode, .. } => *opcode,
        }
    }

    pub fn params(&self) -> &[u8] {
        match self {
            Self::WriteBrightness(v) => core::slice::from_ref(v),
            Self::Vendor { params, .. } => params,
            _ => &[],
        }
    }
}

/// DSI packet encoding for a DCS command (MIPI DSI data
/// types: 0x05 DCS short write, no parameter; 0x15 one
/// parameter; 0x39 DCS long write). Header only; ECC/CRC
/// and lane timing are DSIM hardware/`[unknown]` here.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DsiPacket {
    pub data_type: u8,
    pub payload: Vec<u8>,
}

pub fn dsi_encode(cmd: &DcsCommand) -> DsiPacket {
    let mut payload = vec![cmd.opcode()];
    payload.extend_from_slice(cmd.params());
    let data_type = match payload.len() {
        1 => 0x05,
        2 => 0x15,
        _ => 0x39,
    };
    DsiPacket { data_type, payload }
}

/// Where panel commands go. The fixture sink records them;
/// a silicon sink would hand packets to DSIM, whose
/// register programming is `[unknown]` remainder.
pub trait DcsSink: core::fmt::Debug {
    fn send(&mut self, cmd: DcsCommand) -> Result<(), DeconError>;
}

/// Recording sink for fixture tests.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RecordingSink {
    pub sent: Vec<DcsCommand>,
}

impl DcsSink for RecordingSink {
    fn send(&mut self, cmd: DcsCommand) -> Result<(), DeconError> {
        self.sent.push(cmd);
        Ok(())
    }
}

/// Panel power/DPMS state. `Uninitialised` until an
/// evidenced init sequence runs; DPMS transitions before
/// that fail closed rather than guessing the panel state
/// ABL left behind.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum PanelState {
    Uninitialised,
    /// Sleep-in: DPMS Off.
    Off,
    /// Sleep-out, display off: DPMS Standby/Suspend.
    Standby,
    /// Sleep-out, display on: DPMS On.
    On,
}

/// Evidence for panel initialisation. There is no default:
/// the vendor sequence is `[unknown]` from DT.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum InitEvidence<'a> {
    /// No sequence available: init fails closed.
    Unknown,
    /// A sequence transcribed from vendor/DT evidence by
    /// the caller, sent verbatim in order. SleepOut and
    /// DisplayOn are appended by the state machine only if
    /// `append_standard_wake` is set, because whether the
    /// vendor table already contains them is part of the
    /// evidence, not an assumption.
    VendorSequence {
        steps: &'a [DcsCommand],
        append_standard_wake: bool,
    },
}

/// The S6E3FC3 panel model: brightness + DPMS over DCS.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Panel {
    state: PanelState,
    /// Last brightness byte written (DCS 0x51 parameter).
    /// Default is a model value, not a panel claim: it is
    /// only sent on an explicit brightness/DPMS-on request.
    brightness: u8,
    brightness_written: bool,
}

impl Default for Panel {
    fn default() -> Self {
        Self {
            state: PanelState::Uninitialised,
            brightness: 0,
            brightness_written: false,
        }
    }
}

impl Panel {
    pub fn state(&self) -> PanelState {
        self.state
    }

    pub fn brightness(&self) -> u8 {
        self.brightness
    }

    /// Run the evidenced init sequence. Fails closed with
    /// the remainder named when no sequence is presented;
    /// sends nothing in that case.
    pub fn init(
        &mut self,
        evidence: InitEvidence<'_>,
        sink: &mut dyn DcsSink,
    ) -> Result<(), DeconError> {
        if self.state != PanelState::Uninitialised {
            return Err(DeconError::InvalidState("panel already initialised"));
        }
        let (steps, wake) = match evidence {
            InitEvidence::Unknown => {
                return Err(DeconError::UnknownSequence(
                    "S6E3FC3 vendor DCS init sequence (not in DT evidence)",
                ));
            }
            InitEvidence::VendorSequence {
                steps,
                append_standard_wake,
            } => (steps, append_standard_wake),
        };
        if steps.is_empty() {
            return Err(DeconError::UnknownSequence(
                "S6E3FC3 vendor DCS init sequence (empty evidence)",
            ));
        }
        for step in steps {
            sink.send(*step)?;
        }
        if wake {
            sink.send(DcsCommand::SleepOut)?;
            sink.send(DcsCommand::DisplayOn)?;
            self.state = PanelState::On;
        } else {
            // The vendor table's end state is part of the
            // evidence; without a stated wake we only claim
            // standby, and DPMS On will wake explicitly.
            self.state = PanelState::Standby;
        }
        Ok(())
    }

    /// Set brightness as a raw DCS byte. Percent mapping is
    /// a model convenience ([`Self::set_brightness_percent`]);
    /// the panel curve/maximum is `[unknown]`.
    pub fn set_brightness(&mut self, value: u8, sink: &mut dyn DcsSink) -> Result<(), DeconError> {
        if self.state == PanelState::Uninitialised {
            return Err(DeconError::InvalidState("brightness before panel init"));
        }
        self.brightness = value;
        self.brightness_written = true;
        // Writing brightness while the display is off only
        // records it; it is applied on the next DPMS On so
        // a dark panel is never lit by a brightness write.
        if self.state == PanelState::On {
            sink.send(DcsCommand::WriteBrightness(value))?;
        }
        Ok(())
    }

    /// Percent (0..=100) to DCS byte, linear model mapping.
    pub fn set_brightness_percent(
        &mut self,
        percent: u8,
        sink: &mut dyn DcsSink,
    ) -> Result<(), DeconError> {
        if percent > 100 {
            return Err(DeconError::InvalidState("brightness percent > 100"));
        }
        let value = ((percent as u16 * 255) / 100) as u8;
        self.set_brightness(value, sink)
    }

    /// DPMS transition, emitting the standard DCS sequence
    /// for the edge taken. Idempotent requests emit nothing.
    /// Standby and Suspend share the display-off state:
    /// whether this panel has a distinct suspend behaviour
    /// is `[unknown]`, so none is invented.
    pub fn set_dpms(&mut self, dpms: Dpms, sink: &mut dyn DcsSink) -> Result<(), DeconError> {
        let target = match dpms {
            Dpms::On => PanelState::On,
            Dpms::Standby | Dpms::Suspend => PanelState::Standby,
            Dpms::Off => PanelState::Off,
        };
        if self.state == PanelState::Uninitialised {
            return Err(DeconError::InvalidState("DPMS before panel init"));
        }
        if self.state == target {
            return Ok(());
        }
        match (self.state, target) {
            (PanelState::Off, PanelState::Standby) => {
                sink.send(DcsCommand::SleepOut)?;
            }
            (PanelState::Off, PanelState::On) => {
                sink.send(DcsCommand::SleepOut)?;
                sink.send(DcsCommand::DisplayOn)?;
                self.apply_brightness(sink)?;
            }
            (PanelState::Standby, PanelState::On) => {
                sink.send(DcsCommand::DisplayOn)?;
                self.apply_brightness(sink)?;
            }
            (PanelState::On, PanelState::Standby) => {
                sink.send(DcsCommand::DisplayOff)?;
            }
            (PanelState::On, PanelState::Off) => {
                sink.send(DcsCommand::DisplayOff)?;
                sink.send(DcsCommand::SleepIn)?;
            }
            (PanelState::Standby, PanelState::Off) => {
                sink.send(DcsCommand::SleepIn)?;
            }
            _ => return Err(DeconError::InvalidState("unreachable DPMS edge")),
        }
        self.state = target;
        Ok(())
    }

    fn apply_brightness(&mut self, sink: &mut dyn DcsSink) -> Result<(), DeconError> {
        if self.brightness_written {
            sink.send(DcsCommand::WriteBrightness(self.brightness))?;
        }
        Ok(())
    }
}

/// Plane pixel formats the model accepts. DECON window
/// format register encodings are `[unknown]`; these are
/// DRM-side formats only.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum PlaneFormat {
    Xrgb8888,
    Argb8888,
}

impl PlaneFormat {
    pub const fn bytes_per_pixel(self) -> u32 {
        4
    }
}

/// One DECON window/plane assignment.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Plane {
    pub fb_width: u32,
    pub fb_height: u32,
    pub pitch: u32,
    pub format: PlaneFormat,
    /// Destination rect on the CRTC.
    pub dst_x: u32,
    pub dst_y: u32,
    pub dst_w: u32,
    pub dst_h: u32,
    pub zpos: u32,
}

impl Plane {
    fn validate(&self, mode: &PanelMode) -> Result<(), DeconError> {
        if self.fb_width == 0 || self.fb_height == 0 || self.dst_w == 0 || self.dst_h == 0 {
            return Err(DeconError::InvalidPlane("zero-size plane/fb"));
        }
        // No scaler evidence: destination must match the
        // framebuffer size until scaler programming is
        // evidenced, rather than assuming it works.
        if self.dst_w != self.fb_width || self.dst_h != self.fb_height {
            return Err(DeconError::InvalidPlane(
                "scaled plane (scaler programming unknown)",
            ));
        }
        if self.pitch < self.fb_width * self.format.bytes_per_pixel() {
            return Err(DeconError::InvalidPlane("pitch too small"));
        }
        if self.dst_x + self.dst_w > mode.width || self.dst_y + self.dst_h > mode.height {
            return Err(DeconError::InvalidPlane("plane outside CRTC mode"));
        }
        Ok(())
    }
}

/// CRTC/encoder/connector state for the one DECON0 pipe.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum KmsState {
    /// No mode set.
    Disabled,
    /// Mode set, panel not yet DPMS-on.
    ModeSet,
    /// Mode set and scanning out (DPMS On).
    Active,
}

/// Evidence presented for a command-mode trigger flip.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum TriggerEvidence {
    /// No evidenced trigger programming: refuse.
    Unknown,
    /// The omamobile simplefb unmask lead, explicitly
    /// presented as unverified `[source]`. Emits the lead
    /// write labelled as such; silicon must verify before
    /// this is ever a default.
    CommunityLeadUnverified,
}

/// One modelled MMIO write, for fixture assertion. A real
/// sink performs it; this model never touches MMIO itself.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct MmioWrite {
    pub addr: u64,
    pub value: u32,
    /// True only for the unverified community lead.
    pub unverified_lead: bool,
}

/// The DECON0/DSIM KMS device model.
#[derive(Clone, Debug)]
pub struct DeconKms {
    probe: Probe,
    state: KmsState,
    mode: Option<PanelMode>,
    planes: Vec<Option<Plane>>,
    panel: Panel,
    power_requested: bool,
}

impl DeconKms {
    pub fn probe(probe: Probe) -> Result<Self, DeconError> {
        probe.validate()?;
        let planes = vec![None; probe.max_win as usize];
        Ok(Self {
            probe,
            state: KmsState::Disabled,
            mode: None,
            planes,
            panel: Panel::default(),
            power_requested: false,
        })
    }

    pub fn state(&self) -> KmsState {
        self.state
    }

    pub fn panel(&self) -> &Panel {
        &self.panel
    }

    pub fn panel_mut(&mut self) -> &mut Panel {
        &mut self.panel
    }

    pub fn decon_main(&self) -> DtWindow {
        self.probe.window(&self.probe.decon_windows, "main")
    }

    pub fn dsim_dsi(&self) -> DtWindow {
        self.probe.window(&self.probe.dsim_windows, "dsi")
    }

    /// DRM core objects for this card: one DSI connector
    /// (panel, connected, evidenced mode), one DSI encoder
    /// bound to CRTC 0, one CRTC. Same object shapes a
    /// simpledrm card registers, so userspace ABI does not
    /// change when DECON replaces the firmware scanout
    /// (programme §8, #5683).
    pub fn kms_objects(&self) -> (Connector, Encoder, Crtc) {
        let connector = Connector {
            id: 0,
            connector_type: ConnectorType::Dsi,
            connector_type_id: 0,
            status: ConnectorStatus::Connected,
            encoder_id: Some(0),
            modes: vec![PanelMode::EVIDENCED.drm_mode()],
        };
        let encoder = Encoder {
            id: 0,
            encoder_type: EncoderType::Dsi,
            possible_crtcs: 1,
            possible_clones: 0,
            crtc_id: Some(0),
        };
        let crtc = Crtc {
            id: 0,
            mode: self.mode.map(|m| m.drm_mode()),
            enabled: self.state == KmsState::Active,
            primary_fb: None,
            x: 0,
            y: 0,
        };
        (connector, encoder, crtc)
    }

    /// Request power-up of the disp domain and panel
    /// supplies. This is a request to the bootloader-owned
    /// policy layer (#5679), recorded here; it gates
    /// nothing off and changes no voltage.
    pub fn request_power_up(&mut self) {
        self.power_requested = true;
    }

    pub fn power_requested(&self) -> bool {
        self.power_requested
    }

    /// Refused, always: no rail/PD/clock gating without
    /// readback evidence (#5679 D1/D2 lean, #5677
    /// never-gate-unknown). Named so callers get the policy
    /// error instead of silently assuming it worked.
    pub fn request_power_down(&mut self) -> Result<(), DeconError> {
        Err(DeconError::BootloaderOwned(
            "disp PD / vci / vddi gating (bootloader-owned, #5679)",
        ))
    }

    pub fn gate_clocks(&mut self) -> Result<(), DeconError> {
        Err(DeconError::BootloaderOwned(
            "DECON/DSIM clocks (ownership unknown from DT, #5677)",
        ))
    }

    /// Set the CRTC mode. Only the evidenced panel mode is
    /// accepted; anything else is `InvalidMode`, not a
    /// best-effort timing invention.
    pub fn set_mode(&mut self, mode: PanelMode) -> Result<(), DeconError> {
        mode.validate()?;
        if !self.power_requested {
            return Err(DeconError::InvalidState("mode set before power-up request"));
        }
        self.mode = Some(mode);
        if self.state == KmsState::Disabled {
            self.state = KmsState::ModeSet;
        }
        Ok(())
    }

    pub fn disable(&mut self, sink: &mut dyn DcsSink) -> Result<(), DeconError> {
        if self.panel.state() != PanelState::Uninitialised {
            self.panel.set_dpms(Dpms::Off, sink)?;
        }
        for plane in &mut self.planes {
            *plane = None;
        }
        self.mode = None;
        self.state = KmsState::Disabled;
        Ok(())
    }

    /// Assign or clear a plane (`None` clears). Plane 0 is
    /// the primary; indices are bounded by `max_win`.
    /// Duplicate zpos among enabled planes is rejected.
    pub fn set_plane(&mut self, index: u32, plane: Option<Plane>) -> Result<(), DeconError> {
        let mode = self
            .mode
            .ok_or(DeconError::InvalidState("plane before mode set"))?;
        if index as usize >= self.planes.len() {
            return Err(DeconError::InvalidPlane("plane index >= max_win"));
        }
        if let Some(p) = plane {
            p.validate(&mode)?;
            for (i, other) in self.planes.iter().enumerate() {
                if i as u32 != index {
                    if let Some(o) = other {
                        if o.zpos == p.zpos {
                            return Err(DeconError::InvalidPlane("duplicate zpos"));
                        }
                    }
                }
            }
        }
        self.planes[index as usize] = plane;
        Ok(())
    }

    pub fn plane(&self, index: u32) -> Option<Plane> {
        self.planes.get(index as usize).copied().flatten()
    }

    /// DPMS through the panel, keeping KMS state in sync:
    /// On requires a mode and an initialised panel and
    /// moves to Active; Off returns to ModeSet (mode kept)
    /// so a later On does not need a modeset.
    pub fn set_dpms(&mut self, dpms: Dpms, sink: &mut dyn DcsSink) -> Result<(), DeconError> {
        if dpms == Dpms::On && self.mode.is_none() {
            return Err(DeconError::InvalidState("DPMS On before mode set"));
        }
        self.panel.set_dpms(dpms, sink)?;
        self.state = match dpms {
            Dpms::On => KmsState::Active,
            _ if self.mode.is_some() => KmsState::ModeSet,
            _ => KmsState::Disabled,
        };
        Ok(())
    }

    /// Command-mode trigger flip. Without evidenced
    /// trigger programming this fails closed; the
    /// community lead is emitted only when explicitly
    /// presented, labelled unverified, and only while
    /// Active with a primary plane.
    pub fn trigger_flip(&self, evidence: TriggerEvidence) -> Result<MmioWrite, DeconError> {
        if self.state != KmsState::Active {
            return Err(DeconError::InvalidState("trigger flip while not Active"));
        }
        if self.plane(0).is_none() {
            return Err(DeconError::InvalidState(
                "trigger flip without primary plane",
            ));
        }
        match evidence {
            TriggerEvidence::Unknown => Err(DeconError::UnknownSequence(
                "DECON command-mode trigger register programming",
            )),
            TriggerEvidence::CommunityLeadUnverified => Ok(MmioWrite {
                addr: self.decon_main().base + TRIGGER_LEAD_OFFSET,
                value: TRIGGER_LEAD_VALUE,
                unverified_lead: true,
            }),
        }
    }

    /// DSIM link parameters as evidenced: raw DT cells,
    /// uninterpreted. Lane count and DPHY programming are
    /// `[unknown]` and fail closed.
    pub fn dsim_link_raw(&self) -> (u32, u32, [u32; 4]) {
        (DSIM_HS_CLK_RAW, DSIM_ESC_CLK_RAW, DSIM_PMSK_RAW)
    }

    pub fn dsim_set_lanes(&mut self, _lanes: u32) -> Result<(), DeconError> {
        Err(DeconError::UnknownSequence(
            "DSIM lane count / DPHY programming (not in DT evidence)",
        ))
    }
}
