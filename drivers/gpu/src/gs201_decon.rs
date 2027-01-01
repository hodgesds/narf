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
//! - Panel init sequence: not in DT, but the vendor table is
//!   public GPL source (round 4, below): Google's
//!   `panel-samsung-s6e3fc3-p10.c` in
//!   `kernel/google-modules/display` at `17f49979bfde`
//!   (GPL-2.0-only; tables transcribed with credit, dated
//!   2026-12-31). [`Panel::init`] still fails closed without
//!   presented evidence; the transcribed table is presented
//!   explicitly via [`Panel::init_p10_vendor`], never run
//!   implicitly. Its LHBM gamma step reads panel NVM in the
//!   vendor driver and is NOT transcribed: named remainder.
//! - DECON command-mode trigger: community lead only,
//!   fail-closed, never a default (task rule, unchanged).
//!   Evidence hunt (round 4) graded it: omamobile's panther
//!   bring-up record (`device/panther/BRINGUP-M1.md` +
//!   `device.conf` `SIMPLEFB_TRIG_CON`) read DECON0
//!   `TRIG_CON` (`0x1c240030`) as `0x3070` (ABL-masked),
//!   wrote `0x3061` once by hand, read it back, and the
//!   panel switched logo -> Linux console; boot 3 moved the
//!   write into init and simpledrm showed the console with
//!   no manual step. Their `gs-decon.c`
//!   (`omamobile/linux-omamobile` @ `0ae2eef909f4`, GPL-2.0)
//!   names the bits: `HW_TRIG_MASK_DECON` BIT(4),
//!   `HW_TRIG_EN` BIT(0), and unmasks by read-modify-write
//!   preserving every other bit (`0x3070 -> 0x3061` is
//!   exactly clear-bit4/set-bit0). That is silicon-observed
//!   on panther by that project, but it is still not
//!   verified on Daniel's device or against a TRM, so this
//!   model emits it only when the caller explicitly
//!   presents the lead, labelled `unverified_lead`.
//! - DCS opcodes and DSI packet data types below are the
//!   MIPI DCS/DSI standards (sleep in/out, display on/off,
//!   write display brightness), not panel-specific data.
//!   Vendor facts now evidenced from the p10 driver above:
//!   modes 1080x2400@60/90Hz (timings in
//!   [`P10_MODE_60`]/[`P10_MODE_90`]), 4 DSI data lanes,
//!   DSC on (2 slices), brightness level 4..=4095 (default
//!   1023) written 11-bit little-endian after `0x51`, and
//!   the `0xF0 0x5A 0x5A` test-key unlock prefix. Refresh
//!   and lane count therefore have a cited source, but the
//!   seams below still require explicit presentation:
//!   nothing silicon-unrun becomes a silent default.
//! - Regulators/power domains (#5679): `vci`/`vddi` and the
//!   disp power domain are bootloader-owned. This model may
//!   request power-up; it refuses rail disable, voltage
//!   changes and power-domain gating outright. "Works
//!   because ABL left it on" is the stated assumption until
//!   a silicon lane reads state back.
//!
//! Round 3 (#5684 child) adds the KMS-proper layer on top of
//! that model: an atomic check/commit transaction (all-or-
//! nothing, `TEST_ONLY`, `allow_modeset` gating, mirroring
//! Linux `drm_atomic_state` semantics in
//! `drivers/gpu/drm/drm_atomic.c`), DECON window/blending
//! fixtures (source rect, alpha, DRM pixel-blend modes,
//! z-order/occlusion, damage clips, caller-budgeted scanout
//! bandwidth — pure model math, no register encodings), a
//! page-flip pending/complete lifecycle for command mode,
//! and the panel mode/brightness seam (refresh and
//! brightness curve/maximum are evidence inputs, refused
//! when unevidenced, never defaulted).
//!
//! Round 4 (#5684/#5683 child) adds: the trigger evidence
//! grade above as RMW/classify/restore fixtures (still
//! lead-only), the transcribed p10 init/off/frequency/
//! WRCTRLD/brightness/DSC-PPS sequence fixtures with
//! revision gating and post-command delays, and the
//! simpledrm -> DECON handoff state machine (boot-state
//! check, lead-only trigger unmask, aperture eviction of
//! simpledrm before DECON card registration, rollback that
//! restores the boot trigger bits and leaves simpledrm
//! owning the display).
//!
//! Round 5 (#5684 child) adds host exactness only: probe
//! refuses duplicate/overlapping/wrapping DT windows and
//! duplicate supplies, the DRM objects carry stable non-zero
//! ids (CRTC 1 / encoder 2 / connector 3, `DSI-1`) with the
//! presented refresh in the connector mode, and a panel sink
//! failure mid-sequence marks the panel state unknown
//! (`Uninitialised`, re-init required) instead of leaving a
//! state the sent commands may already have moved past.
//!
//! ## Remainder (named, not hidden)
//!
//! DECON/DSIM register programming beyond the trigger lead
//! (window/plane config, DPP shadow update, DPHY
//! PLL/timing, TE IRQ wiring), LHBM gamma (panel-NVM read),
//! panel revision readback (DDIC id), SysMMU binding
//! (#5680), clock/PD readback, DT probe plumbing and wiring
//! this model into the DRM ioctl/card registry so userspace
//! atomic commits reach it, and all silicon validation on
//! Daniel's device.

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
        if self.size == 0 {
            return false;
        }
        match self.base.checked_add(self.size) {
            Some(end) => addr >= self.base && addr < end,
            // Wrapping window: the tail past the top of the
            // address space is part of it, not nothing.
            // Probe refuses such windows; this is the honest
            // arithmetic for unvalidated callers.
            None => addr >= self.base || addr < self.base.wrapping_add(self.size),
        }
    }

    /// Whether two windows share any byte. Empty windows
    /// overlap nothing; wrapping windows are refused by
    /// probe before this is load-bearing.
    pub fn overlaps(&self, other: &DtWindow) -> bool {
        if self.size == 0 || other.size == 0 {
            return false;
        }
        self.contains(other.base) || other.contains(self.base)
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
            if self.decon_windows.iter().filter(|w| w.name == name).count() != 1 {
                return Err(DeconError::ProbeMismatch(
                    "decon window missing or duplicated",
                ));
            }
        }
        for name in ["dsi", "dphy", "dphy-extra"] {
            if self.dsim_windows.iter().filter(|w| w.name == name).count() != 1 {
                return Err(DeconError::ProbeMismatch(
                    "dsim window missing or duplicated",
                ));
            }
        }
        // Every stated window (required or extra) must be a
        // real, non-wrapping range, and no two windows across
        // DECON+DSIM may alias: a duplicated/overlapping reg
        // entry would make trigger/window writes land in a
        // second block the model thinks is distinct.
        let all: Vec<&DtWindow> = self
            .decon_windows
            .iter()
            .chain(self.dsim_windows.iter())
            .collect();
        for (i, w) in all.iter().enumerate() {
            if w.base == 0 || w.size == 0 || w.base.checked_add(w.size).is_none() {
                return Err(DeconError::ProbeMismatch("window empty or wrapping"));
            }
            if all[i + 1..].iter().any(|o| w.overlaps(o)) {
                return Err(DeconError::ProbeMismatch("windows overlap"));
            }
        }
        if matches!(self.clocks, ClockBinding::DtGeneric { count: 0 }) {
            return Err(DeconError::ProbeMismatch("clock binding with no clocks"));
        }
        if self.max_win == 0 || self.max_win > DECON0_MAX_WIN {
            return Err(DeconError::ProbeMismatch("max_win out of range"));
        }
        // Supplies and the disp PD must be declared so the
        // bootloader-owned policy has something to protect;
        // an undeclared rail is not permission to gate it.
        for name in ["vci", "vddi"] {
            let mut stated = self.supplies.iter().filter(|s| s.name == name);
            match (stated.next(), stated.next()) {
                (Some(s), None) if s.phandle != 0 => {}
                _ => {
                    return Err(DeconError::ProbeMismatch(
                        "panel supply undeclared or duplicated",
                    ));
                }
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
    /// The legacy model path; the vendor p10 path is
    /// 11-bit ([`Self::WriteBrightnessLevel`]).
    WriteBrightness(u8),
    /// Vendor p10 brightness: `0x51` + level 4..=4095
    /// little-endian. The vendor driver byte-swaps the
    /// level then calls `mipi_dsi_dcs_set_display_brightness`
    /// (which emits `0x51, br>>8, br&0xff`), so the wire
    /// order is low byte first. Construct via
    /// [`brightness_level_command`], which range-checks.
    WriteBrightnessLevel([u8; 2]),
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
            Self::WriteBrightness(_) | Self::WriteBrightnessLevel(_) => 0x51,
            Self::Vendor { opcode, .. } => *opcode,
        }
    }

    pub fn params(&self) -> &[u8] {
        match self {
            Self::WriteBrightness(v) => core::slice::from_ref(v),
            Self::WriteBrightnessLevel(bytes) => bytes,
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
    /// Post-command delay (vendor `delay_ms`: sleep after
    /// the command, `panel-samsung-drv.c` send_cmd_set).
    /// Default: a fixture sink may ignore timing; a silicon
    /// sink must actually wait.
    fn delay_ms(&mut self, _ms: u16) -> Result<(), DeconError> {
        Ok(())
    }
    /// Raw DSI packet that is not a DCS command (DSC
    /// compression mode `0x07`, picture parameter set
    /// `0x0A`). Default fails closed: a sink that cannot
    /// emit it must not silently drop DSC setup.
    fn send_packet(&mut self, _data_type: u8, _payload: &[u8]) -> Result<(), DeconError> {
        Err(DeconError::UnknownSequence(
            "DSI non-DCS packet sink (DSC PPS/compression)",
        ))
    }
}

/// Recording sink for fixture tests.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RecordingSink {
    pub sent: Vec<DcsCommand>,
    /// Post-command delays, in order (non-zero only).
    pub delays_ms: Vec<u16>,
    /// Non-DCS DSI packets: (data_type, payload).
    pub packets: Vec<(u8, Vec<u8>)>,
}

impl DcsSink for RecordingSink {
    fn send(&mut self, cmd: DcsCommand) -> Result<(), DeconError> {
        self.sent.push(cmd);
        Ok(())
    }
    fn delay_ms(&mut self, ms: u16) -> Result<(), DeconError> {
        if ms != 0 {
            self.delays_ms.push(ms);
        }
        Ok(())
    }
    fn send_packet(&mut self, data_type: u8, payload: &[u8]) -> Result<(), DeconError> {
        self.packets.push((data_type, payload.to_vec()));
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
    /// A sink failure mid-sequence: commands already sent
    /// cannot be unsent, so the panel state is unknown.
    /// Fail closed to `Uninitialised`; only a full evidenced
    /// re-init may move it again. Brightness record is kept
    /// (it is re-applied on the next DPMS On).
    pub fn mark_unknown(&mut self) {
        self.state = PanelState::Uninitialised;
    }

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
        let send_all = |sink: &mut dyn DcsSink| -> Result<(), DeconError> {
            for step in steps {
                sink.send(*step)?;
            }
            if wake {
                sink.send(DcsCommand::SleepOut)?;
                sink.send(DcsCommand::DisplayOn)?;
            }
            Ok(())
        };
        if let Err(e) = send_all(sink) {
            self.mark_unknown();
            return Err(e);
        }
        if wake {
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
        // Writing brightness while the display is off only
        // records it; it is applied on the next DPMS On so
        // a dark panel is never lit by a brightness write.
        // While On, send first: a failed write must not
        // replace the recorded value the panel still shows.
        if self.state == PanelState::On {
            sink.send(DcsCommand::WriteBrightness(value))?;
        }
        self.brightness = value;
        self.brightness_written = true;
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
        if let Err(e) = self.dpms_edge(target, sink) {
            // A partial edge (e.g. SleepOut sent, DisplayOn
            // failed) leaves the real panel between states.
            if !matches!(e, DeconError::InvalidState(_)) {
                self.mark_unknown();
            }
            return Err(e);
        }
        self.state = target;
        Ok(())
    }

    fn dpms_edge(&mut self, target: PanelState, sink: &mut dyn DcsSink) -> Result<(), DeconError> {
        match (self.state, target) {
            (PanelState::Off, PanelState::Standby) => sink.send(DcsCommand::SleepOut),
            (PanelState::Off, PanelState::On) => {
                sink.send(DcsCommand::SleepOut)?;
                sink.send(DcsCommand::DisplayOn)?;
                self.apply_brightness(sink)
            }
            (PanelState::Standby, PanelState::On) => {
                sink.send(DcsCommand::DisplayOn)?;
                self.apply_brightness(sink)
            }
            (PanelState::On, PanelState::Standby) => sink.send(DcsCommand::DisplayOff),
            (PanelState::On, PanelState::Off) => {
                sink.send(DcsCommand::DisplayOff)?;
                sink.send(DcsCommand::SleepIn)
            }
            (PanelState::Standby, PanelState::Off) => sink.send(DcsCommand::SleepIn),
            _ => Err(DeconError::InvalidState("unreachable DPMS edge")),
        }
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
        let min_pitch = self
            .fb_width
            .checked_mul(self.format.bytes_per_pixel())
            .ok_or(DeconError::InvalidPlane("pitch overflow"))?;
        if self.pitch < min_pitch {
            return Err(DeconError::InvalidPlane("pitch too small"));
        }
        let dst_right = self
            .dst_x
            .checked_add(self.dst_w)
            .ok_or(DeconError::InvalidPlane("plane rect overflow"))?;
        let dst_bottom = self
            .dst_y
            .checked_add(self.dst_h)
            .ok_or(DeconError::InvalidPlane("plane rect overflow"))?;
        if dst_right > mode.width || dst_bottom > mode.height {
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
    windows: Vec<Option<WindowConfig>>,
    panel: Panel,
    power_requested: bool,
    frame_seq: u64,
    flip_pending: bool,
}

impl DeconKms {
    pub fn probe(probe: Probe) -> Result<Self, DeconError> {
        probe.validate()?;
        let planes = vec![None; probe.max_win as usize];
        let windows = vec![None; probe.max_win as usize];
        Ok(Self {
            probe,
            state: KmsState::Disabled,
            mode: None,
            planes,
            windows,
            panel: Panel::default(),
            power_requested: false,
            frame_seq: 0,
            flip_pending: false,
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
    /// bound to CRTC 1, one CRTC. Same object shapes a
    /// simpledrm card registers, so userspace ABI does not
    /// change when DECON replaces the firmware scanout
    /// (programme §8, #5683).
    pub fn kms_objects(&self) -> (Connector, Encoder, Crtc) {
        // Stable non-zero DRM ids, the same 1/2/3 shape
        // simpledrm registers (#5683), so a compositor's
        // object references survive the handoff; id 0 is
        // never a valid DRM object and `DSI-1` needs
        // connector_type_id 1. The connector mode carries
        // the presented refresh once a mode is set, not a
        // permanent unknown-refresh placeholder.
        let connector = Connector {
            id: 3,
            connector_type: ConnectorType::Dsi,
            connector_type_id: 1,
            status: ConnectorStatus::Connected,
            encoder_id: Some(2),
            modes: vec![self.mode.unwrap_or(PanelMode::EVIDENCED).drm_mode()],
        };
        let encoder = Encoder {
            id: 2,
            encoder_type: EncoderType::Dsi,
            possible_crtcs: 1,
            possible_clones: 0,
            crtc_id: Some(1),
        };
        let crtc = Crtc {
            id: 1,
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
        for window in &mut self.windows {
            *window = None;
        }
        self.flip_pending = false;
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
        self.windows[index as usize] = plane.map(WindowConfig::opaque);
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

// ── Round 3: windows/blending, atomic KMS, panel seam ─────

/// DRM pixel blend mode (`pixel blend mode` plane property,
/// Linux `drm_plane_create_blend_mode_property`). Semantics
/// are the DRM standard; DECON blend register encodings are
/// `[unknown]` and no encoding is claimed here.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum BlendMode {
    /// Source replaces destination (alpha ignored).
    None,
    /// Premultiplied alpha: `out = src + dst*(1-src_a)`.
    Premultiplied,
    /// Coverage: `out = src*src_a + dst*(1-src_a)`.
    Coverage,
}

/// A damage rectangle in CRTC coordinates
/// (`FB_DAMAGE_CLIPS` shape). `None` on a window means the
/// whole destination is damaged, as in Linux.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct DamageRect {
    pub x: u32,
    pub y: u32,
    pub w: u32,
    pub h: u32,
}

/// One DECON window assignment with blending state: the
/// round-2 [`Plane`] plus source rect, plane alpha
/// (DRM `alpha`, 0..=0xffff), blend mode and damage.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct WindowConfig {
    pub plane: Plane,
    pub src_x: u32,
    pub src_y: u32,
    pub src_w: u32,
    pub src_h: u32,
    /// DRM plane alpha, 0 (transparent) ..= 0xffff (opaque).
    pub alpha: u16,
    pub blend: BlendMode,
    pub damage: Option<DamageRect>,
}

impl WindowConfig {
    /// Full-source opaque window: what the legacy
    /// `set_plane` path installs.
    pub fn opaque(plane: Plane) -> Self {
        Self {
            src_x: 0,
            src_y: 0,
            src_w: plane.fb_width,
            src_h: plane.fb_height,
            plane,
            alpha: 0xffff,
            blend: BlendMode::None,
            damage: None,
        }
    }

    pub fn validate(&self, mode: &PanelMode, max_win: u32) -> Result<(), DeconError> {
        self.plane.validate(mode)?;
        if self.plane.zpos >= max_win {
            return Err(DeconError::InvalidPlane("zpos >= max_win"));
        }
        if self.src_w == 0 || self.src_h == 0 {
            return Err(DeconError::InvalidPlane("zero-size source rect"));
        }
        // No scaler evidence (as for dst==fb): source size
        // must equal destination size.
        if self.src_w != self.plane.dst_w || self.src_h != self.plane.dst_h {
            return Err(DeconError::InvalidPlane(
                "scaled window (scaler programming unknown)",
            ));
        }
        let src_right = self
            .src_x
            .checked_add(self.src_w)
            .ok_or(DeconError::InvalidPlane("source rect overflow"))?;
        let src_bottom = self
            .src_y
            .checked_add(self.src_h)
            .ok_or(DeconError::InvalidPlane("source rect overflow"))?;
        if src_right > self.plane.fb_width || src_bottom > self.plane.fb_height {
            return Err(DeconError::InvalidPlane("source rect outside fb"));
        }
        // Alpha blending needs an alpha channel to blend
        // with; Xrgb8888 carries none, so a blended or
        // translucent Xrgb window is refused rather than
        // silently treated as opaque.
        if self.plane.format == PlaneFormat::Xrgb8888
            && (self.blend != BlendMode::None || self.alpha != 0xffff)
        {
            return Err(DeconError::InvalidPlane(
                "alpha/blend on Xrgb8888 (no alpha channel)",
            ));
        }
        if let Some(d) = self.damage {
            if d.w == 0 || d.h == 0 {
                return Err(DeconError::InvalidPlane("zero-size damage rect"));
            }
            let right =
                d.x.checked_add(d.w)
                    .ok_or(DeconError::InvalidPlane("damage rect overflow"))?;
            let bottom =
                d.y.checked_add(d.h)
                    .ok_or(DeconError::InvalidPlane("damage rect overflow"))?;
            if d.x < self.plane.dst_x
                || d.y < self.plane.dst_y
                || right > self.plane.dst_x + self.plane.dst_w
                || bottom > self.plane.dst_y + self.plane.dst_h
            {
                return Err(DeconError::InvalidPlane("damage outside window dst"));
            }
        }
        Ok(())
    }

    /// True when this window fully hides everything under
    /// it inside its destination rect.
    pub fn is_opaque_cover(&self) -> bool {
        self.alpha == 0xffff
            && (self.blend == BlendMode::None || self.plane.format == PlaneFormat::Xrgb8888)
    }

    /// Scanout bytes read per frame for the source rect.
    pub fn bytes_per_frame(&self) -> u64 {
        u64::from(self.src_w)
            * u64::from(self.src_h)
            * u64::from(self.plane.format.bytes_per_pixel())
    }
}

/// Blend one ARGB8888 pixel over another under a blend mode
/// and plane alpha. Pure fixture math pinning the DRM
/// semantics; rounding is truncating, stated so fixtures
/// are exact. `BlendMode::None` returns `src` with alpha
/// forced opaque, as scanout of an opaque window does.
pub fn blend_pixel(dst: u32, src: u32, alpha: u16, mode: BlendMode) -> u32 {
    if mode == BlendMode::None {
        return src | 0xff00_0000;
    }
    // Effective source alpha: pixel alpha scaled by plane
    // alpha, 0..=255.
    let sa = ((src >> 24) & 0xff) * u32::from(alpha) / 0xffff;
    let inv = 255 - sa;
    let chan = |shift: u32| -> u32 {
        let s = (src >> shift) & 0xff;
        let d = (dst >> shift) & 0xff;
        let s_term = match mode {
            BlendMode::Premultiplied => s * u32::from(alpha) / 0xffff,
            BlendMode::Coverage => s * sa / 255,
            BlendMode::None => s,
        };
        (s_term + d * inv / 255).min(255)
    };
    let out_a = (sa + ((dst >> 24) & 0xff) * inv / 255).min(255);
    (out_a << 24) | (chan(16) << 16) | (chan(8) << 8) | chan(0)
}

/// Composite order: window indices sorted by zpos,
/// bottom first. Windows fully covered by an opaque window
/// above them are reported occluded (a compositor may skip
/// rendering them; DECON still scans what it is given).
pub fn composite_order(windows: &[Option<WindowConfig>]) -> (Vec<usize>, Vec<usize>) {
    let mut order: Vec<usize> = windows
        .iter()
        .enumerate()
        .filter_map(|(i, w)| w.map(|_| i))
        .collect();
    order.sort_by_key(|&i| windows[i].unwrap().plane.zpos);
    let mut occluded = Vec::new();
    for (pos, &i) in order.iter().enumerate() {
        let w = windows[i].unwrap().plane;
        let covered = order[pos + 1..].iter().any(|&j| {
            let above = windows[j].unwrap();
            let a = above.plane;
            above.is_opaque_cover()
                && a.dst_x <= w.dst_x
                && a.dst_y <= w.dst_y
                && a.dst_x + a.dst_w >= w.dst_x + w.dst_w
                && a.dst_y + a.dst_h >= w.dst_y + w.dst_h
        });
        if covered {
            occluded.push(i);
        }
    }
    (order, occluded)
}

/// Panel mode evidence seam. The evidenced mode needs no
/// evidence; any refresh rate does, because DT states none.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum ModeEvidence<'a> {
    /// No refresh evidence: only the evidenced mode with
    /// unknown refresh resolves.
    Unknown,
    /// Refresh rates transcribed from vendor/DT evidence.
    EvidencedRefreshHz(&'a [u16]),
}

/// Resolve a requested panel mode against evidence.
/// Unevidenced resolution is `InvalidMode`; an unevidenced
/// refresh rate fails closed naming the remainder — this
/// is where a future 60/90Hz claim must present its source.
pub fn resolve_panel_mode(
    width: u32,
    height: u32,
    refresh_hz: Option<u16>,
    evidence: ModeEvidence<'_>,
) -> Result<PanelMode, DeconError> {
    let mode = PanelMode {
        width,
        height,
        refresh_hz,
    };
    mode.validate()?;
    if let Some(hz) = refresh_hz {
        match evidence {
            ModeEvidence::EvidencedRefreshHz(rates) if rates.contains(&hz) => {}
            _ => {
                return Err(DeconError::UnknownSequence(
                    "S6E3FC3 refresh rate (not in DT evidence)",
                ));
            }
        }
    }
    Ok(mode)
}

/// Brightness seam: how a percent becomes a DCS byte, and
/// the evidenced ceiling. The panel curve/maximum are
/// `[unknown]`; the linear model is labelled as such and an
/// evidenced table, when presented, must be monotonic.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum BrightnessCurve<'a> {
    /// Linear percent->byte model mapping (not a panel
    /// claim), ceiling 255.
    LinearModel,
    /// Evidenced percent table: exactly 101 entries
    /// (0..=100%), monotonic non-decreasing; its last entry
    /// is the evidenced maximum byte.
    EvidencedTable(&'a [u8]),
}

impl BrightnessCurve<'_> {
    pub fn max_byte(&self) -> Result<u8, DeconError> {
        match self {
            Self::LinearModel => Ok(255),
            Self::EvidencedTable(t) => {
                self.validate_table(t)?;
                Ok(t[100])
            }
        }
    }

    fn validate_table(&self, t: &[u8]) -> Result<(), DeconError> {
        if t.len() != 101 || t.windows(2).any(|w| w[1] < w[0]) {
            return Err(DeconError::InvalidState(
                "brightness table not 101 monotonic entries",
            ));
        }
        Ok(())
    }

    pub fn percent_to_byte(&self, percent: u8) -> Result<u8, DeconError> {
        if percent > 100 {
            return Err(DeconError::InvalidState("brightness percent > 100"));
        }
        match self {
            Self::LinearModel => Ok(((u16::from(percent) * 255) / 100) as u8),
            Self::EvidencedTable(t) => {
                self.validate_table(t)?;
                Ok(t[usize::from(percent)])
            }
        }
    }
}

impl Panel {
    /// Brightness through the seam: percent mapped by the
    /// presented curve, refused above its evidenced ceiling
    /// by construction of the table.
    pub fn set_brightness_curve(
        &mut self,
        percent: u8,
        curve: BrightnessCurve<'_>,
        sink: &mut dyn DcsSink,
    ) -> Result<(), DeconError> {
        let byte = curve.percent_to_byte(percent)?;
        self.set_brightness(byte, sink)
    }
}

/// One atomic KMS transaction for the DECON0 pipe,
/// mirroring Linux `drm_atomic_state`: every field is a
/// delta (`None` = untouched), check validates the whole
/// resulting state, commit applies all of it or none.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AtomicCommit {
    /// `DRM_MODE_ATOMIC_ALLOW_MODESET`.
    pub allow_modeset: bool,
    /// `DRM_MODE_ATOMIC_TEST_ONLY`: check, never apply.
    pub test_only: bool,
    /// Mode delta: `Some(None)` disables the CRTC.
    pub mode: Option<Option<PanelMode>>,
    /// Active (DPMS On) delta.
    pub active: Option<bool>,
    /// Window deltas by plane index; `None` clears.
    pub windows: Vec<(u32, Option<WindowConfig>)>,
    /// Brightness percent delta, applied through the
    /// linear model unless `brightness_curve` is presented.
    pub brightness_percent: Option<u8>,
    /// Caller scanout budget in bytes/frame. No hardware
    /// limit is invented: `None` reports usage unchecked.
    pub bandwidth_budget: Option<u64>,
}

/// What a checked commit would do / did.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct AtomicReceipt {
    pub modeset: bool,
    pub windows_changed: usize,
    pub bytes_per_frame: u64,
    pub frame_seq: u64,
    pub test_only: bool,
}

/// A presented frame awaiting completion (command-mode
/// flip). `trigger` is the modelled MMIO write when the
/// community lead was explicitly presented, else `None`
/// and completion is the caller's evidenced path.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct PresentReceipt {
    pub frame_seq: u64,
    pub trigger: Option<MmioWrite>,
}

/// Validated resulting atomic state: (mode, active, windows).
type ResultingState = (Option<PanelMode>, bool, Vec<Option<WindowConfig>>);

impl DeconKms {
    pub fn window(&self, index: u32) -> Option<WindowConfig> {
        self.windows.get(index as usize).copied().flatten()
    }

    pub fn frame_seq(&self) -> u64 {
        self.frame_seq
    }

    pub fn flip_pending(&self) -> bool {
        self.flip_pending
    }

    /// Resulting window set if `commit` applied, validated
    /// whole. Shared by check and commit so they cannot
    /// disagree (Linux `atomic_check`/`atomic_commit`).
    fn resulting_state(&self, commit: &AtomicCommit) -> Result<ResultingState, DeconError> {
        let mode = match commit.mode {
            Some(m) => m,
            None => self.mode,
        };
        if let Some(m) = mode {
            m.validate()?;
            if !self.power_requested {
                return Err(DeconError::InvalidState("atomic mode before power-up"));
            }
        }
        let active = match commit.active {
            Some(a) => a,
            None => self.state == KmsState::Active,
        };
        let modeset = mode != self.mode || active != (self.state == KmsState::Active);
        if modeset && !commit.allow_modeset {
            return Err(DeconError::InvalidState("modeset without ALLOW_MODESET"));
        }
        if active && mode.is_none() {
            return Err(DeconError::InvalidState("atomic active without mode"));
        }
        if active && self.panel.state() == PanelState::Uninitialised {
            return Err(DeconError::InvalidState(
                "atomic active before panel init (init sequence unknown)",
            ));
        }
        let mut windows = self.windows.clone();
        for (index, window) in &commit.windows {
            if *index as usize >= windows.len() {
                return Err(DeconError::InvalidPlane("plane index >= max_win"));
            }
            if commit.windows.iter().filter(|(i, _)| i == index).count() > 1 {
                return Err(DeconError::InvalidPlane("duplicate plane in commit"));
            }
            windows[*index as usize] = *window;
        }
        if mode.is_none() && windows.iter().any(|w| w.is_some()) {
            return Err(DeconError::InvalidState("windows on a disabled CRTC"));
        }
        if let Some(m) = mode {
            for window in windows.iter().flatten() {
                window.validate(&m, self.probe.max_win)?;
            }
            for (i, a) in windows.iter().enumerate() {
                for b in windows.iter().skip(i + 1).flatten() {
                    if let Some(a) = a {
                        if a.plane.zpos == b.plane.zpos {
                            return Err(DeconError::InvalidPlane("duplicate zpos"));
                        }
                    }
                }
            }
        }
        if active && windows.first().copied().flatten().is_none() {
            return Err(DeconError::InvalidState(
                "atomic active without primary window",
            ));
        }
        if let Some(p) = commit.brightness_percent {
            if p > 100 {
                return Err(DeconError::InvalidState("brightness percent > 100"));
            }
            if self.panel.state() == PanelState::Uninitialised {
                return Err(DeconError::InvalidState(
                    "atomic brightness before panel init",
                ));
            }
        }
        Ok((mode, active, windows))
    }

    fn receipt(&self, commit: &AtomicCommit, windows: &[Option<WindowConfig>]) -> AtomicReceipt {
        AtomicReceipt {
            modeset: commit.mode.is_some_and(|m| m != self.mode)
                || commit
                    .active
                    .is_some_and(|a| a != (self.state == KmsState::Active)),
            windows_changed: commit.windows.len(),
            bytes_per_frame: windows.iter().flatten().map(|w| w.bytes_per_frame()).sum(),
            frame_seq: self.frame_seq,
            test_only: commit.test_only,
        }
    }

    /// `atomic_check`: validate the whole resulting state,
    /// mutate nothing, send nothing.
    pub fn atomic_check(&self, commit: &AtomicCommit) -> Result<AtomicReceipt, DeconError> {
        let (_mode, _active, windows) = self.resulting_state(commit)?;
        let receipt = self.receipt(commit, &windows);
        if let Some(budget) = commit.bandwidth_budget {
            if receipt.bytes_per_frame > budget {
                return Err(DeconError::InvalidPlane(
                    "scanout bytes/frame over caller budget",
                ));
            }
        }
        Ok(receipt)
    }

    /// `atomic_commit`: check, then apply all-or-nothing.
    /// A sink failure mid-DPMS/brightness restores the prior
    /// KMS model state but marks the panel unknown
    /// (`Uninitialised`): commands already sent cannot be
    /// unsent, so claiming the prior panel state would be
    /// false. Re-init is required before the next active
    /// commit. A
    /// plane-only commit while Active queues a flip.
    pub fn atomic_commit(
        &mut self,
        commit: &AtomicCommit,
        sink: &mut dyn DcsSink,
    ) -> Result<AtomicReceipt, DeconError> {
        let receipt = self.atomic_check(commit)?;
        if commit.test_only {
            return Ok(receipt);
        }
        let (mode, active, windows) = self.resulting_state(commit)?;
        let snapshot = (
            self.state,
            self.mode,
            self.planes.clone(),
            self.windows.clone(),
            self.panel.clone(),
            self.flip_pending,
        );
        let apply = |kms: &mut Self, sink: &mut dyn DcsSink| -> Result<(), DeconError> {
            kms.mode = mode;
            kms.windows = windows.clone();
            kms.planes = windows.iter().map(|w| w.map(|w| w.plane)).collect();
            // Brightness before a wake is recorded dark and
            // restored by DPMS On exactly once; after a
            // sleep it records without lighting the panel.
            let waking = active && mode.is_some();
            if waking {
                if let Some(p) = commit.brightness_percent {
                    kms.panel.set_brightness_percent(p, sink)?;
                }
            }
            if commit.active.is_some() || commit.mode == Some(None) {
                let dpms = if waking {
                    Dpms::On
                } else if mode.is_none() {
                    Dpms::Off
                } else {
                    Dpms::Standby
                };
                if kms.panel.state() != PanelState::Uninitialised {
                    kms.panel.set_dpms(dpms, sink)?;
                }
            }
            if !waking {
                if let Some(p) = commit.brightness_percent {
                    kms.panel.set_brightness_percent(p, sink)?;
                }
            }
            kms.state = if mode.is_none() {
                KmsState::Disabled
            } else if active {
                KmsState::Active
            } else {
                KmsState::ModeSet
            };
            Ok(())
        };
        if let Err(e) = apply(self, sink) {
            (
                self.state,
                self.mode,
                self.planes,
                self.windows,
                self.panel,
                self.flip_pending,
            ) = snapshot;
            self.panel.mark_unknown();
            return Err(e);
        }
        self.frame_seq = self.frame_seq.wrapping_add(1);
        if self.state == KmsState::Active && !commit.windows.is_empty() {
            self.flip_pending = true;
        }
        Ok(AtomicReceipt {
            frame_seq: self.frame_seq,
            ..receipt
        })
    }

    /// Present the current primary window (command-mode
    /// flip): one flip in flight at a time, as a page-flip
    /// event contract. Trigger programming stays
    /// fail-closed: `Unknown` refuses and queues nothing;
    /// the community lead is emitted labelled unverified.
    pub fn present(&mut self, evidence: TriggerEvidence) -> Result<PresentReceipt, DeconError> {
        if self.flip_pending {
            return Err(DeconError::InvalidState("flip already pending"));
        }
        let trigger = match evidence {
            TriggerEvidence::Unknown => {
                return Err(DeconError::UnknownSequence(
                    "DECON command-mode trigger register programming",
                ));
            }
            TriggerEvidence::CommunityLeadUnverified => Some(self.trigger_flip(evidence)?),
        };
        self.flip_pending = true;
        self.frame_seq = self.frame_seq.wrapping_add(1);
        Ok(PresentReceipt {
            frame_seq: self.frame_seq,
            trigger,
        })
    }

    /// Flip completion (TE/frame-done on silicon; the IRQ
    /// wiring is remainder). Completing with none pending
    /// is an error, not a no-op.
    pub fn complete_flip(&mut self) -> Result<u64, DeconError> {
        if !self.flip_pending {
            return Err(DeconError::InvalidState("complete_flip with none pending"));
        }
        self.flip_pending = false;
        Ok(self.frame_seq)
    }
}

// ── Round 4: trigger evidence, p10 init fixtures, handoff ──

/// `TRIG_CON` offset in the DECON main window, and the two
/// bits the community `gs-decon.c` names (see header).
/// Lead-classified: usable only with
/// [`TriggerEvidence::CommunityLeadUnverified`] presented.
pub const TRIG_CON_HW_TRIG_MASK: u32 = 1 << 4;
pub const TRIG_CON_HW_TRIG_EN: u32 = 1 << 0;
/// Value ABL leaves on panther (masked) and the unmasked
/// value, both read back on silicon by omamobile.
pub const TRIGGER_LEAD_BOOT_MASKED: u32 = 0x3070;
pub const TRIGGER_LEAD_UNMASKED: u32 = TRIGGER_LEAD_VALUE;

/// How a read-back `TRIG_CON` classifies under the lead's
/// bit semantics. `Other` is not an error in the register;
/// it is this model refusing to guess at bits it has no
/// evidence for beyond mask/enable.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum TriggerState {
    /// Mask set, enable clear: ABL boot state, no frames.
    Masked,
    /// Mask clear, enable set: frames run on TE.
    Unmasked,
    /// Any other mask/enable combination.
    Other,
}

pub fn classify_trigger(value: u32) -> TriggerState {
    match (
        value & TRIG_CON_HW_TRIG_MASK != 0,
        value & TRIG_CON_HW_TRIG_EN != 0,
    ) {
        (true, false) => TriggerState::Masked,
        (false, true) => TriggerState::Unmasked,
        _ => TriggerState::Other,
    }
}

fn lead_write(base: u64, value: u32) -> MmioWrite {
    MmioWrite {
        addr: base + TRIGGER_LEAD_OFFSET,
        value,
        unverified_lead: true,
    }
}

impl DeconKms {
    /// Unmask the hardware trigger by RMW on a read-back
    /// value: clear MASK, set EN, preserve every other bit
    /// (`gs_decon_set_trigger(true)` shape). This is the
    /// evidenced form of the lead; the absolute
    /// `0x3061` write in [`Self::trigger_flip`] is only
    /// correct when the boot value really is `0x3070`.
    /// Fail-closed without the lead presented.
    pub fn trigger_unmask_write(
        &self,
        current: u32,
        evidence: TriggerEvidence,
    ) -> Result<MmioWrite, DeconError> {
        match evidence {
            TriggerEvidence::Unknown => Err(DeconError::UnknownSequence(
                "DECON TRIG_CON unmask (community lead not presented)",
            )),
            TriggerEvidence::CommunityLeadUnverified => Ok(lead_write(
                self.decon_main().base,
                (current & !TRIG_CON_HW_TRIG_MASK) | TRIG_CON_HW_TRIG_EN,
            )),
        }
    }

    /// Mask the trigger (screen-off shape): set MASK,
    /// preserve EN and all other bits. Same lead gating.
    pub fn trigger_mask_write(
        &self,
        current: u32,
        evidence: TriggerEvidence,
    ) -> Result<MmioWrite, DeconError> {
        match evidence {
            TriggerEvidence::Unknown => Err(DeconError::UnknownSequence(
                "DECON TRIG_CON mask (community lead not presented)",
            )),
            TriggerEvidence::CommunityLeadUnverified => Ok(lead_write(
                self.decon_main().base,
                current | TRIG_CON_HW_TRIG_MASK,
            )),
        }
    }

    /// Restore the boot mask/enable bits after a failed or
    /// removed takeover, preserving bits changed since
    /// (`gs_decon_restore_boot_trigger` shape).
    pub fn trigger_restore_write(
        &self,
        current: u32,
        boot: u32,
        evidence: TriggerEvidence,
    ) -> Result<MmioWrite, DeconError> {
        match evidence {
            TriggerEvidence::Unknown => Err(DeconError::UnknownSequence(
                "DECON TRIG_CON restore (community lead not presented)",
            )),
            TriggerEvidence::CommunityLeadUnverified => {
                let mask = TRIG_CON_HW_TRIG_MASK | TRIG_CON_HW_TRIG_EN;
                Ok(lead_write(
                    self.decon_main().base,
                    (current & !mask) | (boot & mask),
                ))
            }
        }
    }
}

/// Panel revision class for vendor sequence gating.
/// Vendor rev bits: PROTO1..EVT1(BIT3)..PVT(BIT8); the
/// init table gates two steps at `>= EVT1` and the IRC
/// table runs only at exactly EVT1. Reading the real rev
/// (DDIC id) is silicon remainder, so callers present it.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum PanelRev {
    PreEvt1,
    Evt1,
    PostEvt1,
}

/// Which revisions a step applies to.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum RevGate {
    All,
    Evt1OrLater,
    Evt1Only,
}

impl RevGate {
    pub fn applies(self, rev: PanelRev) -> bool {
        match self {
            Self::All => true,
            Self::Evt1OrLater => rev != PanelRev::PreEvt1,
            Self::Evt1Only => rev == PanelRev::Evt1,
        }
    }
}

/// One step of a transcribed vendor sequence.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum InitStepKind {
    Dcs(DcsCommand),
    /// DSI compression-mode packet (type `0x07`).
    CompressionMode(bool),
    /// DSI picture-parameter-set packet (type `0x0A`),
    /// payload is the vendor PPS table verbatim.
    PictureParameterSet(&'static [u8]),
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct InitStep {
    pub kind: InitStepKind,
    /// Delay after this step (vendor `delay_ms`).
    pub delay_ms_after: u16,
    pub rev: RevGate,
}

const fn dcs(opcode: u8, params: &'static [u8]) -> InitStep {
    InitStep {
        kind: InitStepKind::Dcs(DcsCommand::Vendor { opcode, params }),
        delay_ms_after: 0,
        rev: RevGate::All,
    }
}
const fn dcs_delay(opcode: u8, params: &'static [u8], delay_ms_after: u16) -> InitStep {
    InitStep {
        kind: InitStepKind::Dcs(DcsCommand::Vendor { opcode, params }),
        delay_ms_after,
        rev: RevGate::All,
    }
}
const fn dcs_rev(opcode: u8, params: &'static [u8], rev: RevGate) -> InitStep {
    InitStep {
        kind: InitStepKind::Dcs(DcsCommand::Vendor { opcode, params }),
        delay_ms_after: 0,
        rev,
    }
}

/// Reset GPIO timing from `exynos_panel_reset`: high 5ms,
/// low 5ms, high 10ms, then init. Modelled as data; the
/// GPIO itself is pinctrl (#5678) remainder.
pub const P10_RESET_TIMING_MS: [u16; 3] = [5, 5, 10];

/// `s6e3fc3_p10_init_cmds` transcribed verbatim (Google
/// `panel-samsung-s6e3fc3-p10.c` @ `17f49979bfde`,
/// GPL-2.0-only, transcribed 2026-12-31): sleep out +
/// 120ms, TE on, CASET 0..=1079, PASET 0..=2399 (the
/// 1080x2400 geometry in DCS form), then the test-key
/// frequency/LTPS block. CASET/PASET ends cross-check
/// [`PANEL_WIDTH`]/[`PANEL_HEIGHT`] in fixtures.
pub const P10_INIT_STEPS: &[InitStep] = &[
    dcs_delay(0x11, &[], 120),            // sleep out
    dcs(0x35, &[]),                       // TE on
    dcs(0x2A, &[0x00, 0x00, 0x04, 0x37]), // CASET
    dcs(0x2B, &[0x00, 0x00, 0x09, 0x5F]), // PASET
    dcs(0xF0, &[0x5A, 0x5A]),             // test key on
    dcs(0xB0, &[0x27, 0xF2]),
    dcs(0xF2, &[0x00]), // FQ CON
    dcs(0xB0, &[0x0E, 0xF2]),
    dcs(0xF2, &[0x04, 0xD4]),
    dcs(0xB0, &[0x4C, 0xF6]),
    dcs(0xF6, &[0x48, 0x21]),
    dcs(0xB0, &[0x88, 0xCB]),
    dcs(0xCB, &[0x2D, 0x22]),
    dcs(0xB0, &[0x8E, 0xCB]),
    dcs(0xCB, &[0x2D, 0x22]),
    dcs(0xB0, &[0xA6, 0xCB]),
    dcs(0xCB, &[0x05, 0x18, 0x22, 0x21]),
    dcs(0xB0, &[0xBF, 0xCB]),
    dcs(0xCB, &[0x09, 0x28]),
    dcs(0xB0, &[0xC5, 0xCB]),
    dcs(0xCB, &[0x09, 0x28]),
    dcs_rev(0xB0, &[0xDF, 0x66], RevGate::Evt1OrLater),
    dcs_rev(0x66, &[0x71], RevGate::Evt1OrLater), // EM off
    dcs(0xF7, &[0x0F]),                           // freq update
    dcs(0xF0, &[0xA5, 0xA5]),                     // test key off
];

/// `s6e3fc3_p10_evt1_irc_setting_cmds` (EVT1 only).
pub const P10_EVT1_IRC_STEPS: &[InitStep] = &[
    dcs(0xF0, &[0x5A, 0x5A]),
    dcs(0xB0, &[0x28, 0xF2]),
    dcs(0xF2, &[0xCC]),
    dcs(0xB0, &[0x01, 0x18, 0x68]),
    dcs(
        0x68,
        &[
            0xE2, 0x0A, 0x0A, 0x0A, 0x82, 0x0E, 0xCB, 0x80, 0x00, 0x00, 0x00, 0x00, 0xFF, 0x90,
        ],
    ),
    dcs(0xB0, &[0x00, 0x28, 0xF2]),
    dcs(0xF2, &[0xC4]),
    dcs(0xF7, &[0x0F]),
    dcs(0xF0, &[0xA5, 0xA5]),
];

/// `s6e3fc3_p10_lhbm_location_cmds`. The LHBM gamma
/// write that precedes it in vendor enable reads panel
/// NVM and is not transcribed (remainder).
pub const P10_LHBM_LOCATION_STEPS: &[InitStep] = &[
    dcs(0xF0, &[0x5A, 0x5A]),
    dcs(0xF1, &[0x5A, 0x5A]),
    dcs(0xB0, &[0x28, 0xF2]),
    dcs(0xF2, &[0xCC]),
    dcs(0xB0, &[0x01, 0x33, 0x68]),
    dcs(0x68, &[0xCC]),
    dcs(0xB0, &[0x01, 0x34, 0x68]),
    dcs(0x68, &[0x21, 0xC6, 0xB1, 0x63]),
    dcs(0xB0, &[0x00, 0x28, 0xF2]),
    dcs(0xF2, &[0xC4]),
    dcs(0xF1, &[0xA5, 0xA5]),
    dcs(0xF0, &[0xA5, 0xA5]),
];

/// `s6e3fc3_p10_off_cmds`: display off, sleep in + 120ms.
pub const P10_OFF_STEPS: &[InitStep] = &[dcs(0x28, &[]), dcs_delay(0x10, &[], 120)];

/// Vendor DSC PPS table (`PPS_SETTING`, 128 bytes).
pub const P10_DSC_PPS: &[u8] = &[
    0x11, 0x00, 0x00, 0x89, 0x30, 0x80, 0x09, 0x60, 0x04, 0x38, 0x00, 0x30, 0x02, 0x1C, 0x02, 0x1C,
    0x02, 0x00, 0x02, 0x0E, 0x00, 0x20, 0x04, 0xA6, 0x00, 0x07, 0x00, 0x0C, 0x02, 0x0B, 0x02, 0x1F,
    0x18, 0x00, 0x10, 0xF0, 0x03, 0x0C, 0x20, 0x00, 0x06, 0x0B, 0x0B, 0x33, 0x0E, 0x1C, 0x2A, 0x38,
    0x46, 0x54, 0x62, 0x69, 0x70, 0x77, 0x79, 0x7B, 0x7D, 0x7E, 0x01, 0x02, 0x01, 0x00, 0x09, 0x40,
    0x09, 0xBE, 0x19, 0xFC, 0x19, 0xFA, 0x19, 0xF8, 0x1A, 0x38, 0x1A, 0x78, 0x1A, 0xB6, 0x2A, 0xF6,
    0x2B, 0x34, 0x2B, 0x74, 0x3B, 0x74, 0x6B, 0xF4, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];

/// Vendor panel facts (`samsung_s6e3fc3_p10` desc).
pub const P10_DATA_LANES: u32 = 4;
pub const P10_BRIGHTNESS_MIN: u16 = 4;
pub const P10_BRIGHTNESS_MAX: u16 = 4095;
pub const P10_BRIGHTNESS_DEFAULT: u16 = 1023;

/// Vendor mode timing (porches from `s6e3fc3_p10_modes`).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct PanelTiming {
    pub refresh_hz: u16,
    pub clock_khz: u32,
    pub htotal: u32,
    pub vtotal: u32,
    pub width_mm: u32,
    pub height_mm: u32,
    pub dsc_slices: u32,
    pub dsc_slice_height: u32,
}

pub const P10_MODE_60: PanelTiming = PanelTiming {
    refresh_hz: 60,
    clock_khz: 168_498,
    htotal: 1080 + 32 + 12 + 26,
    vtotal: 2400 + 12 + 4 + 26,
    width_mm: 66,
    height_mm: 146,
    dsc_slices: 2,
    dsc_slice_height: 48,
};
pub const P10_MODE_90: PanelTiming = PanelTiming {
    refresh_hz: 90,
    clock_khz: 252_747,
    ..P10_MODE_60
};

/// Refresh rates the vendor table evidences. Presenting
/// this to [`resolve_panel_mode`] is the caller's explicit
/// evidence act; it is not wired as a default.
pub const P10_EVIDENCED_REFRESH_HZ: [u16; 2] = [60, 90];

/// Frequency-change step (`s6e3fc3_p10_change_frequency`):
/// `0x60, 0x08` for 90Hz, `0x60, 0x00` for 60Hz, anything
/// else refused as the vendor driver refuses it.
pub fn p10_frequency_step(refresh_hz: u16) -> Result<InitStep, DeconError> {
    match refresh_hz {
        60 => Ok(dcs(0x60, &[0x00])),
        90 => Ok(dcs(0x60, &[0x08])),
        _ => Err(DeconError::InvalidMode),
    }
}

/// WRCTRLD (`0x53`) value: brightness-control bit always,
/// plus HBM/local-HBM/dimming bits as requested
/// (`s6e3fc3_p10_update_wrctrld`).
pub fn p10_wrctrld(hbm: bool, local_hbm: bool, dimming: bool) -> u8 {
    let mut val = 0x20; // BCTRL
    if hbm {
        val |= 0xC0;
    }
    if local_hbm {
        val |= 0x10;
    }
    if dimming {
        val |= 0x08;
    }
    val
}

/// Range-checked 11-bit brightness command.
pub fn brightness_level_command(level: u16) -> Result<DcsCommand, DeconError> {
    if !(P10_BRIGHTNESS_MIN..=P10_BRIGHTNESS_MAX).contains(&level) {
        return Err(DeconError::InvalidState(
            "p10 brightness level outside 4..=4095",
        ));
    }
    Ok(DcsCommand::WriteBrightnessLevel([
        (level & 0xff) as u8,
        (level >> 8) as u8,
    ]))
}

/// The vendor enable sequence as steps, in vendor order:
/// init table, EVT1 IRC, frequency, LHBM location, DSC
/// compression on + PPS + `0xC2 0x14` + `0x9D 0x01`,
/// WRCTRLD (dimming/HBM state as given), display on.
/// Excluded, named: reset GPIO (caller, [`P10_RESET_TIMING_MS`])
/// and LHBM gamma (panel-NVM read, remainder). Revision
/// gating is applied here so fixtures assert exactly what
/// a given rev receives.
pub fn p10_enable_sequence(
    rev: PanelRev,
    refresh_hz: u16,
    hbm: bool,
    local_hbm: bool,
    dimming: bool,
) -> Result<Vec<InitStep>, DeconError> {
    let freq = p10_frequency_step(refresh_hz)?;
    let mut steps: Vec<InitStep> = Vec::new();
    steps.extend(
        P10_INIT_STEPS
            .iter()
            .filter(|s| s.rev.applies(rev))
            .copied(),
    );
    if rev == PanelRev::Evt1 {
        steps.extend(
            P10_EVT1_IRC_STEPS
                .iter()
                .filter(|s| s.rev.applies(rev))
                .copied(),
        );
    }
    steps.push(freq);
    steps.extend(
        P10_LHBM_LOCATION_STEPS
            .iter()
            .filter(|s| s.rev.applies(rev))
            .copied(),
    );
    steps.push(InitStep {
        kind: InitStepKind::CompressionMode(true),
        delay_ms_after: 0,
        rev: RevGate::All,
    });
    steps.push(InitStep {
        kind: InitStepKind::PictureParameterSet(P10_DSC_PPS),
        delay_ms_after: 0,
        rev: RevGate::All,
    });
    steps.push(dcs(0xC2, &[0x14])); // PPS_MIC_OFF
    steps.push(dcs(0x9D, &[0x01])); // PPS_DSC_EN
                                    // WRCTRLD params are dynamic; encode via a leaked-free
                                    // match on the three flag bits is overkill — the sink
                                    // path below sends it directly. Here it is represented
                                    // by the BCTRL-only step and corrected by caller flags
                                    // in `init_p10_vendor`; sequence-only callers with
                                    // flags set must use that path. Refuse flag combos
                                    // here rather than emit a wrong byte.
    if hbm || local_hbm || dimming {
        return Err(DeconError::UnknownSequence(
            "p10 WRCTRLD flag byte in static sequence (use init_p10_vendor)",
        ));
    }
    steps.push(dcs(0x53, &[0x20]));
    steps.push(dcs(0x29, &[])); // display on
    Ok(steps)
}

impl Panel {
    /// Initialise with the transcribed vendor sequence.
    /// Explicit evidence presentation: revision and refresh
    /// are caller-supplied (rev readback is remainder), the
    /// LHBM gamma step is absent (named in the header), and
    /// a sink that cannot emit DSC packets fails the init
    /// closed with state left `Uninitialised`.
    pub fn init_p10_vendor(
        &mut self,
        rev: PanelRev,
        refresh_hz: u16,
        sink: &mut dyn DcsSink,
    ) -> Result<(), DeconError> {
        if self.state != PanelState::Uninitialised {
            return Err(DeconError::InvalidState("panel already initialised"));
        }
        let steps = p10_enable_sequence(rev, refresh_hz, false, false, false)?;
        let run = |sink: &mut dyn DcsSink| -> Result<(), DeconError> {
            for step in &steps {
                match step.kind {
                    InitStepKind::Dcs(cmd) => sink.send(cmd)?,
                    InitStepKind::CompressionMode(on) => sink.send_packet(0x07, &[on as u8])?,
                    InitStepKind::PictureParameterSet(pps) => sink.send_packet(0x0A, pps)?,
                }
                sink.delay_ms(step.delay_ms_after)?;
            }
            Ok(())
        };
        if let Err(e) = run(sink) {
            self.mark_unknown();
            return Err(e);
        }
        self.state = PanelState::On;
        Ok(())
    }

    /// Vendor off sequence (display off, sleep in +120ms),
    /// replacing the generic DPMS-off edges when the caller
    /// presents the vendor table. State must be On/Standby.
    pub fn off_p10_vendor(&mut self, sink: &mut dyn DcsSink) -> Result<(), DeconError> {
        if self.state == PanelState::Uninitialised {
            return Err(DeconError::InvalidState("vendor off before panel init"));
        }
        if self.state == PanelState::Off {
            return Ok(());
        }
        let run = |sink: &mut dyn DcsSink| -> Result<(), DeconError> {
            for step in P10_OFF_STEPS {
                if let InitStepKind::Dcs(cmd) = step.kind {
                    sink.send(cmd)?;
                }
                sink.delay_ms(step.delay_ms_after)?;
            }
            Ok(())
        };
        if let Err(e) = run(sink) {
            self.mark_unknown();
            return Err(e);
        }
        self.state = PanelState::Off;
        Ok(())
    }

    /// 11-bit brightness through the vendor encoding.
    /// Recorded while dark exactly like the byte path: the
    /// level is stored and only sent while On. (DPMS wake
    /// restores the byte-model value; mixing paths is the
    /// caller's stated choice, disclosed here.)
    pub fn set_brightness_level(
        &mut self,
        level: u16,
        sink: &mut dyn DcsSink,
    ) -> Result<(), DeconError> {
        if self.state == PanelState::Uninitialised {
            return Err(DeconError::InvalidState("brightness before panel init"));
        }
        let cmd = brightness_level_command(level)?;
        if self.state == PanelState::On {
            sink.send(cmd)?;
        }
        Ok(())
    }
}

/// simpledrm -> DECON handoff (#5683 -> #5684).
///
/// Linux shape (`gs-decon` probe + aperture): check the
/// bootloader left DECON running on the boot framebuffer,
/// unmask the trigger (lead-only here), evict simpledrm
/// from the boot aperture, hold the aperture so simpledrm
/// cannot re-probe as a phantom second output, then
/// register the DECON card. Any failure before registration
/// rolls back: boot trigger bits restored, simpledrm left
/// owning the display. This model emits ordered actions;
/// executing them (MMIO, registry) is the silicon/DT
/// remainder, so nothing here touches hardware.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum HandoffState {
    SimpledrmOwns,
    BootStateChecked,
    TriggerUnmasked,
    ApertureEvicted,
    DeconOwns,
    /// Rolled back: simpledrm owns, boot trigger restored.
    RolledBack,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HandoffAction {
    /// Verify DECON scans the boot fb at panel geometry.
    CheckBootState {
        fb_base: u64,
        width: u32,
        height: u32,
    },
    /// Lead-labelled TRIG_CON write.
    WriteTrigger(MmioWrite),
    /// `aperture_remove_conflicting_devices` on the boot fb:
    /// unplugs the simpledrm card (`sysfb::
    /// remove_conflicting_framebuffers` in-tree).
    EvictSimpledrm { base: u64, size: u64 },
    /// Hold the aperture against simpledrm re-probe.
    HoldAperture { base: u64, size: u64 },
    /// Register the DECON DRM card (same uAPI shape).
    RegisterDeconCard,
    /// Rollback: restore boot trigger bits.
    RestoreTrigger(MmioWrite),
}

/// Boot display facts the caller read from DT/registers.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct BootDisplay {
    pub fb_base: u64,
    pub fb_size: u64,
    pub width: u32,
    pub height: u32,
    pub pitch: u32,
    /// Read-back TRIG_CON, if the caller read it.
    pub trig_con: Option<u32>,
    /// A simpledrm card is currently published.
    pub simpledrm_published: bool,
}

#[derive(Clone, Debug)]
pub struct Handoff {
    state: HandoffState,
    boot: BootDisplay,
    actions: Vec<HandoffAction>,
}

impl Handoff {
    pub fn new(boot: BootDisplay) -> Self {
        Self {
            state: HandoffState::SimpledrmOwns,
            boot,
            actions: Vec::new(),
        }
    }

    pub fn state(&self) -> HandoffState {
        self.state
    }

    pub fn actions(&self) -> &[HandoffAction] {
        &self.actions
    }

    /// Geometry gate, before any action is emitted: the
    /// boot fb must be the panel geometry with a sane
    /// pitch/size, or DECON would take over a scanout it
    /// cannot describe. Refusal leaves simpledrm owning.
    pub fn check_boot_state(&mut self) -> Result<(), DeconError> {
        if self.state != HandoffState::SimpledrmOwns {
            return Err(DeconError::InvalidState("handoff check out of order"));
        }
        let b = &self.boot;
        let row = b
            .width
            .checked_mul(4)
            .ok_or(DeconError::InvalidPlane("boot fb pitch overflow"))?;
        if b.width != PANEL_WIDTH
            || b.height != PANEL_HEIGHT
            || b.pitch < row
            || b.fb_base == 0
            || b.fb_size < u64::from(b.pitch) * u64::from(b.height)
        {
            return Err(DeconError::InvalidPlane(
                "boot fb is not the panel scanout (handoff refused)",
            ));
        }
        self.actions.push(HandoffAction::CheckBootState {
            fb_base: b.fb_base,
            width: b.width,
            height: b.height,
        });
        self.state = HandoffState::BootStateChecked;
        Ok(())
    }

    /// Unmask via the lead. Requires a read-back TRIG_CON:
    /// without it the RMW has nothing evidenced to preserve,
    /// so this fails closed instead of writing `0x3061`
    /// blind. Already-unmasked is a no-write success.
    pub fn unmask_trigger(
        &mut self,
        kms: &DeconKms,
        evidence: TriggerEvidence,
    ) -> Result<(), DeconError> {
        if self.state != HandoffState::BootStateChecked {
            return Err(DeconError::InvalidState("trigger unmask out of order"));
        }
        let current = self.boot.trig_con.ok_or(DeconError::UnknownSequence(
            "TRIG_CON read-back (handoff RMW needs the boot value)",
        ))?;
        if classify_trigger(current) == TriggerState::Unmasked {
            self.state = HandoffState::TriggerUnmasked;
            return Ok(());
        }
        let write = kms.trigger_unmask_write(current, evidence)?;
        self.actions.push(HandoffAction::WriteTrigger(write));
        self.state = HandoffState::TriggerUnmasked;
        Ok(())
    }

    /// Evict simpledrm and hold the aperture. Only after
    /// the trigger step: evicting first would leave no
    /// owner able to present if the unmask then refused.
    pub fn evict_simpledrm(&mut self) -> Result<(), DeconError> {
        if self.state != HandoffState::TriggerUnmasked {
            return Err(DeconError::InvalidState("aperture eviction out of order"));
        }
        if self.boot.simpledrm_published {
            self.actions.push(HandoffAction::EvictSimpledrm {
                base: self.boot.fb_base,
                size: self.boot.fb_size,
            });
        }
        self.actions.push(HandoffAction::HoldAperture {
            base: self.boot.fb_base,
            size: self.boot.fb_size,
        });
        self.state = HandoffState::ApertureEvicted;
        Ok(())
    }

    pub fn register_decon(&mut self) -> Result<(), DeconError> {
        if self.state != HandoffState::ApertureEvicted {
            return Err(DeconError::InvalidState(
                "DECON registration before aperture eviction",
            ));
        }
        self.actions.push(HandoffAction::RegisterDeconCard);
        self.state = HandoffState::DeconOwns;
        Ok(())
    }

    /// Roll back a handoff that has not registered: restore
    /// boot trigger bits if we unmasked, leave simpledrm
    /// owning. After registration there is no rollback —
    /// removal is a driver remove, not a handoff undo.
    pub fn rollback(
        &mut self,
        kms: &DeconKms,
        evidence: TriggerEvidence,
    ) -> Result<(), DeconError> {
        match self.state {
            HandoffState::DeconOwns => Err(DeconError::InvalidState(
                "rollback after DECON registration",
            )),
            HandoffState::RolledBack => Ok(()),
            HandoffState::TriggerUnmasked | HandoffState::ApertureEvicted => {
                if let Some(boot) = self.boot.trig_con {
                    if classify_trigger(boot) != TriggerState::Unmasked {
                        // Current value after our unmask, as
                        // modelled: mask cleared, enable set.
                        let current = (boot & !TRIG_CON_HW_TRIG_MASK) | TRIG_CON_HW_TRIG_EN;
                        let write = kms.trigger_restore_write(current, boot, evidence)?;
                        self.actions.push(HandoffAction::RestoreTrigger(write));
                    }
                }
                self.state = HandoffState::RolledBack;
                Ok(())
            }
            _ => {
                self.state = HandoffState::RolledBack;
                Ok(())
            }
        }
    }

    /// Whole handoff in order, or the first refusal with
    /// state left wherever it stopped (caller rolls back).
    pub fn run(&mut self, kms: &DeconKms, evidence: TriggerEvidence) -> Result<(), DeconError> {
        self.check_boot_state()?;
        self.unmask_trigger(kms, evidence)?;
        self.evict_simpledrm()?;
        self.register_decon()
    }
}
