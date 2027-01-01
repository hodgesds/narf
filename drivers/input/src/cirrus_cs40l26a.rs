// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Cirrus CS40L26A haptics driver model (Refs #5738, D4 tracker
//! #5694, Pixel 7 programme tracker #5676).
//!
//! Evidence, and its limits:
//!
//! - Stock panther DTBO (M0 factory-image parse): node
//!   `cs40l26a@43`, compatible `cirrus,cs40l26a`, status okay, on
//!   `hsi2c_8` (`/hsi2c@10970000`, `samsung,exynos5-hsi2c`), I2C
//!   address 0x43, `input-device-name = "cs40l26_input"`, IRQ on
//!   `gpa8` (`interrupts = <1 0 0>`), `reset-gpios` pin 3 flags 1
//!   on `gpp24` (bank phandles are overlay fixups, resolved
//!   against the merged tree at runtime — this module binds
//!   DT-generically and never hard-codes a bank), and a child
//!   `cs40l26_codec@snd` (`cs40l26-codec`, the ASoC DAI side;
//!   AoC audio is a separate programme, out of scope here).
//! - DT tuning/protection defaults, obeyed here as ceilings and
//!   passed to the wiring slice unchanged, never exceeded and
//!   never "corrected": `cirrus,vpbr-enable`,
//!   `cirrus,vpbr-thld-uv = 3000000`,
//!   `cirrus,bst-ipk-microamp = 2500000`,
//!   `cirrus,bst-ctl-microvolt = 11000000`,
//!   `cirrus,bst-expl-mode-disable`, `cirrus,pwle-zero-cross-en`,
//!   `cirrus,bst-dcm-en = <0>`, `cirrus,pm-active-timeout-ms = 5`,
//!   plus raw cells `cirrus,f0-default = <0x00244000>` and
//!   `cirrus,redc-default = <0x00068000>` whose fixed-point
//!   encodings are not established — they are carried raw and
//!   never decoded by guess.
//! - Unknown, deliberately not invented: the CS40L26A register
//!   map, DSP firmware/waveform format and filenames, chip-ID
//!   value, IRQ status encoding, reset timing, and any mapping
//!   from FF magnitude to boost current. The bus seam below is
//!   therefore abstract operations ([`Cs40l26aBus::apply_ceilings`],
//!   [`Cs40l26aBus::set_level`], [`Cs40l26aBus::stop`]), not
//!   registers; the wiring slice maps them once datasheet or
//!   silicon evidence exists. No firmware blob is loaded,
//!   requested by a guessed name, or committed; a DT description
//!   asking for one is refused.
//!
//! This module is the host/fixture slice: DT admission, FF
//! effect admission against the existing `narf_input::ff` core,
//! and the playback state machine over the bus seam, with a
//! scripted fake in tests. The wiring slice supplies Exynos
//! HSI2C transport (shared with #5686), GPIO/IRQ binding, evdev
//! FF registration and DSP firmware load from an extracted
//! rootfs file; silicon validation is owed and disclosed.
//! Nothing here touches hardware.

use alloc::string::String;
use alloc::vec::Vec;

use narf_input::ff::{code, FfEffect};

/// DT compatible of the stock panther haptics node.
pub const COMPATIBLE: &str = "cirrus,cs40l26a";
/// I2C address the stock panther node describes (`reg`). Other
/// boards may differ; admission accepts any 7-bit address and
/// this constant is evidence, not a requirement.
pub const PANTHER_I2C_ADDR: u32 = 0x43;
/// Driver policy, not a hardware constant: longest single
/// playback this model will run without a fresh request. An
/// LRA held at full level is a protection and battery hazard,
/// and no DT value bounds effect length, so the bound is
/// stated here as policy and enforced fail-closed.
pub const MAX_PLAY_MS: u32 = 10_000;

/// One DT GPIO specifier (`<phandle pin flags>`), unresolved:
/// the phandle is matched against the merged tree's banks by
/// the pinctrl layer, never assumed here.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GpioSpec {
    /// Bank phandle from the merged DT.
    pub phandle: u32,
    /// Pin within the bank.
    pub pin: u32,
    /// Flags cell (active-level / pull encoding is bank-defined).
    pub flags: u32,
}

/// Haptics-node facts parsed generically from a DT blob. Every
/// `cirrus,*` value is carried exactly as described; `None`
/// means the property was absent, which admission treats as a
/// refusal for the protection ceilings — a guessed ceiling is
/// worse than no driver.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Cs40l26aDt {
    /// I2C address (`reg`), when described.
    pub i2c_addr: Option<u32>,
    /// `input-device-name`, when described.
    pub input_device_name: Option<String>,
    /// IRQ line: `interrupts` first cell, when described. The
    /// interrupt-parent bank is a fixup and is not recorded.
    pub irq_line: Option<u32>,
    /// `reset-gpios`, when described.
    pub reset_gpio: Option<GpioSpec>,
    /// `cirrus,vpbr-enable` present.
    pub vpbr_enable: bool,
    /// `cirrus,vpbr-thld-uv`, when described.
    pub vpbr_thld_uv: Option<u32>,
    /// `cirrus,bst-ipk-microamp`, when described.
    pub bst_ipk_microamp: Option<u32>,
    /// `cirrus,bst-ctl-microvolt`, when described.
    pub bst_ctl_microvolt: Option<u32>,
    /// `cirrus,bst-expl-mode-disable` present.
    pub bst_expl_mode_disable: bool,
    /// `cirrus,pwle-zero-cross-en` present.
    pub pwle_zero_cross_en: bool,
    /// `cirrus,bst-dcm-en` cell, when described. Panther
    /// describes `<0>`; the encoding is carried, not decoded.
    pub bst_dcm_en: Option<u32>,
    /// `cirrus,f0-default` raw cell, when described.
    pub f0_default_raw: Option<u32>,
    /// `cirrus,redc-default` raw cell, when described.
    pub redc_default_raw: Option<u32>,
    /// `cirrus,pm-active-timeout-ms`, when described.
    pub pm_active_timeout_ms: Option<u32>,
    /// A firmware blob was requested by name.
    pub firmware_name_present: bool,
    /// Node `status` is not `disabled`.
    pub enabled: bool,
}

/// Why DT admission was refused. Every variant is a
/// fail-closed stop: no partial power-on, no guessed defaults,
/// no substituted protection ceilings.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProbeError {
    /// No `cirrus,cs40l26a` node in the blob.
    NoNode,
    /// Node present but `status = "disabled"`.
    Disabled,
    /// `reg` absent, zero, or outside the 7-bit I2C range.
    BadI2cAddr {
        /// Value described, if any.
        value: Option<u32>,
    },
    /// IRQ line not described; polling a protection fault is
    /// not a fallback.
    MissingIrq,
    /// Reset GPIO not described; the part cannot be recovered
    /// from a wedged DSP state without it.
    MissingResetGpio,
    /// A protection ceiling property is absent or zero. The
    /// named property must come from DT evidence.
    MissingCeiling {
        /// Which `cirrus,*` property.
        property: &'static str,
    },
    /// Boost control voltage at or below the brownout
    /// threshold: the described ceilings are incoherent (or
    /// the properties were swapped), so neither is trusted.
    /// Model invariant, silicon-owed.
    IncoherentCeilings,
    /// `cirrus,f0-default` / `cirrus,redc-default` absent or
    /// zero: LRA tuning would be a guess.
    MissingTuning {
        /// Which `cirrus,*` property.
        property: &'static str,
    },
    /// DT asks for a firmware blob. DSP firmware format and
    /// filenames are unknown for this part and no blob may be
    /// committed or loaded by name-guess; refuse instead of
    /// half-applying.
    FirmwareBlobRefused,
}

/// DT protection ceilings, exactly as described. The wiring
/// slice programs these and nothing above them; this model
/// never derives a magnitude cap from them, because the
/// magnitude-to-boost-current mapping is unknown.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ceilings {
    /// `cirrus,vpbr-enable`.
    pub vpbr_enable: bool,
    /// `cirrus,vpbr-thld-uv` (microvolts).
    pub vpbr_thld_uv: u32,
    /// `cirrus,bst-ipk-microamp` (microamps).
    pub bst_ipk_microamp: u32,
    /// `cirrus,bst-ctl-microvolt` (microvolts).
    pub bst_ctl_microvolt: u32,
    /// `cirrus,bst-expl-mode-disable`.
    pub bst_expl_mode_disable: bool,
    /// `cirrus,pwle-zero-cross-en`.
    pub pwle_zero_cross_en: bool,
    /// `cirrus,bst-dcm-en` raw cell, when described.
    pub bst_dcm_en: Option<u32>,
    /// `cirrus,f0-default` raw cell, undecoded.
    pub f0_default_raw: u32,
    /// `cirrus,redc-default` raw cell, undecoded.
    pub redc_default_raw: u32,
    /// `cirrus,pm-active-timeout-ms`.
    pub pm_active_timeout_ms: u32,
}

/// A validated haptics configuration, ready for the wiring
/// slice.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Cs40l26aConfig {
    /// I2C address (`reg`).
    pub i2c_addr: u32,
    /// `input-device-name`, when described.
    pub input_device_name: Option<String>,
    /// IRQ line within its (fixup-resolved) bank.
    pub irq_line: u32,
    /// Reset GPIO specifier.
    pub reset_gpio: GpioSpec,
    /// Protection ceilings from DT, unchanged.
    pub ceilings: Ceilings,
}

/// Validate parsed DT facts into a configuration, fail-closed.
pub fn admit(dt: &Cs40l26aDt) -> Result<Cs40l26aConfig, ProbeError> {
    if !dt.enabled {
        return Err(ProbeError::Disabled);
    }
    if dt.firmware_name_present {
        return Err(ProbeError::FirmwareBlobRefused);
    }
    let i2c_addr = match dt.i2c_addr {
        Some(addr) if (1..=0x7f).contains(&addr) => addr,
        other => return Err(ProbeError::BadI2cAddr { value: other }),
    };
    let irq_line = dt.irq_line.ok_or(ProbeError::MissingIrq)?;
    let reset_gpio = dt.reset_gpio.ok_or(ProbeError::MissingResetGpio)?;
    let ceiling = |value: Option<u32>, property: &'static str| match value {
        Some(v) if v > 0 => Ok(v),
        _ => Err(ProbeError::MissingCeiling { property }),
    };
    let vpbr_thld_uv = ceiling(dt.vpbr_thld_uv, "cirrus,vpbr-thld-uv")?;
    let bst_ipk_microamp = ceiling(dt.bst_ipk_microamp, "cirrus,bst-ipk-microamp")?;
    let bst_ctl_microvolt = ceiling(dt.bst_ctl_microvolt, "cirrus,bst-ctl-microvolt")?;
    let pm_active_timeout_ms = ceiling(dt.pm_active_timeout_ms, "cirrus,pm-active-timeout-ms")?;
    if bst_ctl_microvolt <= vpbr_thld_uv {
        return Err(ProbeError::IncoherentCeilings);
    }
    let tuning = |value: Option<u32>, property: &'static str| match value {
        Some(v) if v > 0 => Ok(v),
        _ => Err(ProbeError::MissingTuning { property }),
    };
    Ok(Cs40l26aConfig {
        i2c_addr,
        input_device_name: dt.input_device_name.clone(),
        irq_line,
        reset_gpio,
        ceilings: Ceilings {
            vpbr_enable: dt.vpbr_enable,
            vpbr_thld_uv,
            bst_ipk_microamp,
            bst_ctl_microvolt,
            bst_expl_mode_disable: dt.bst_expl_mode_disable,
            pwle_zero_cross_en: dt.pwle_zero_cross_en,
            bst_dcm_en: dt.bst_dcm_en,
            f0_default_raw: tuning(dt.f0_default_raw, "cirrus,f0-default")?,
            redc_default_raw: tuning(dt.redc_default_raw, "cirrus,redc-default")?,
            pm_active_timeout_ms,
        },
    })
}

/// Parse the first `cirrus,cs40l26a` node from a DT blob,
/// generically: every value comes from the tree. Returns
/// `None` when no such node exists. Overlay fixup phandles are
/// returned as-is; resolution is the merged tree's business.
pub fn parse_dt(blob: &[u8]) -> Option<Cs40l26aDt> {
    let mut found: Option<Cs40l26aDt> = None;
    narf_firmware_fdt::walk_nodes(blob, |_path, props| {
        if found.is_some() {
            return;
        }
        let mut dt = Cs40l26aDt {
            i2c_addr: None,
            input_device_name: None,
            irq_line: None,
            reset_gpio: None,
            vpbr_enable: false,
            vpbr_thld_uv: None,
            bst_ipk_microamp: None,
            bst_ctl_microvolt: None,
            bst_expl_mode_disable: false,
            pwle_zero_cross_en: false,
            bst_dcm_en: None,
            f0_default_raw: None,
            redc_default_raw: None,
            pm_active_timeout_ms: None,
            firmware_name_present: false,
            enabled: true,
        };
        let mut is_haptics = false;
        for (name, value) in props {
            let cells: Vec<u32> = value
                .chunks_exact(4)
                .map(|c| u32::from_be_bytes([c[0], c[1], c[2], c[3]]))
                .collect();
            let first = cells.first().copied();
            match name {
                "compatible" => {
                    is_haptics = value.split(|&b| b == 0).any(|s| s == COMPATIBLE.as_bytes());
                }
                "reg" => dt.i2c_addr = first,
                "input-device-name" => {
                    dt.input_device_name = value
                        .split(|&b| b == 0)
                        .find(|s| !s.is_empty())
                        .and_then(|s| core::str::from_utf8(s).ok())
                        .map(String::from);
                }
                "interrupts" => dt.irq_line = first,
                "reset-gpios" => {
                    if cells.len() >= 2 {
                        dt.reset_gpio = Some(GpioSpec {
                            phandle: cells[0],
                            pin: cells[1],
                            flags: cells.get(2).copied().unwrap_or(0),
                        });
                    }
                }
                "cirrus,vpbr-enable" => dt.vpbr_enable = true,
                "cirrus,vpbr-thld-uv" => dt.vpbr_thld_uv = first,
                "cirrus,bst-ipk-microamp" => dt.bst_ipk_microamp = first,
                "cirrus,bst-ctl-microvolt" => dt.bst_ctl_microvolt = first,
                "cirrus,bst-expl-mode-disable" => dt.bst_expl_mode_disable = true,
                "cirrus,pwle-zero-cross-en" => dt.pwle_zero_cross_en = true,
                "cirrus,bst-dcm-en" => dt.bst_dcm_en = first,
                "cirrus,f0-default" => dt.f0_default_raw = first,
                "cirrus,redc-default" => dt.redc_default_raw = first,
                "cirrus,pm-active-timeout-ms" => dt.pm_active_timeout_ms = first,
                "firmware-name" | "cirrus,firmware-name" => {
                    dt.firmware_name_present = true;
                }
                "status" => {
                    dt.enabled = !value.split(|&b| b == 0).any(|s| s == b"disabled");
                }
                _ => {}
            }
        }
        if is_haptics {
            found = Some(dt);
        }
    });
    found
}

/// Why a bus operation did not complete. The wiring slice maps
/// HSI2C errors onto these; no register-level detail is
/// invented here.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BusFault {
    /// The part did not acknowledge / the transfer timed out.
    NoAck,
    /// The bus controller itself faulted.
    Controller,
}

/// Abstract device operations the wiring slice implements over
/// Exynos HSI2C + GPIO once the register map is evidenced.
/// Operations, not registers: this seam must not accrete
/// guessed addresses.
pub trait Cs40l26aBus {
    /// Program the DT protection ceilings, unchanged, and
    /// confirm they took. Playback is refused until this has
    /// succeeded once since reset.
    fn apply_ceilings(&mut self, ceilings: &Ceilings) -> Result<(), BusFault>;
    /// Drive the LRA at `level` (FF full scale 0..=0xffff)
    /// until [`Self::stop`] or a new level.
    fn set_level(&mut self, level: u16) -> Result<(), BusFault>;
    /// Stop driving the LRA now.
    fn stop(&mut self) -> Result<(), BusFault>;
    /// Pulse the reset GPIO. Timing is the wiring slice's,
    /// from evidence; this model invents no delay.
    fn reset_pulse(&mut self) -> Result<(), BusFault>;
}

/// Reset/bring-up sequence as data, in order. Durations are
/// deliberately absent: reset timing is unknown and belongs to
/// the wiring slice's evidence, not to a guessed constant.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BringUpStep {
    /// Mask the IRQ so a stale fault cannot fire mid-reset.
    MaskIrq,
    /// Pulse reset via the bus seam.
    ResetPulse,
    /// Program DT ceilings; playback stays refused until done.
    ApplyCeilings,
    /// Unmask the IRQ; the device may now accept effects.
    UnmaskIrq,
}

/// Bring-up order: ceilings are applied before the IRQ is
/// unmasked, and playback requires the whole sequence.
pub const BRING_UP_STEPS: &[BringUpStep] = &[
    BringUpStep::MaskIrq,
    BringUpStep::ResetPulse,
    BringUpStep::ApplyCeilings,
    BringUpStep::UnmaskIrq,
];

/// Why an FF effect was not admitted for playback.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EffectError {
    /// Effect kind this single-LRA device does not take
    /// (only `FF_RUMBLE` and sine `FF_PERIODIC` are admitted
    /// until DSP waveform evidence exists).
    UnsupportedKind {
        /// `ff_effect.type` requested.
        kind: u16,
    },
    /// Periodic waveform other than sine.
    UnsupportedWaveform {
        /// `u.periodic.waveform` requested.
        waveform: u16,
    },
    /// Zero magnitude: nothing to play, refused rather than
    /// silently succeeding.
    ZeroMagnitude,
    /// Replay length above the [`MAX_PLAY_MS`] policy cap.
    /// Zero length (play until stopped) is admitted and still
    /// bounded by the cap in the state machine.
    TooLong {
        /// `replay.length` requested, ms.
        length_ms: u16,
    },
}

/// An admitted effect, collapsed to the single actuator: one
/// level, one bounded duration. Rumble strong/weak collapse
/// to the larger magnitude, so the played level never exceeds
/// either requested motor level.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AdmittedEffect {
    /// Drive level, FF full scale 0..=0xffff, before gain.
    pub level: u16,
    /// Playback length in ms; 0 means until stopped, still
    /// bounded by [`MAX_PLAY_MS`] in the state machine.
    pub length_ms: u32,
    /// Delay before playback in ms.
    pub delay_ms: u32,
}

/// Admit one FF effect for this device, fail-closed.
pub fn admit_effect(effect: &FfEffect) -> Result<AdmittedEffect, EffectError> {
    let length_ms = u32::from(effect.replay_length_ms());
    if length_ms > MAX_PLAY_MS {
        return Err(EffectError::TooLong {
            length_ms: effect.replay_length_ms(),
        });
    }
    let level = match effect.kind() {
        code::FF_RUMBLE => {
            let (strong, weak) = effect.rumble_magnitudes();
            strong.max(weak)
        }
        code::FF_PERIODIC => {
            let waveform = effect.waveform();
            if waveform != code::FF_SINE {
                return Err(EffectError::UnsupportedWaveform { waveform });
            }
            effect.periodic_magnitude().unsigned_abs()
        }
        kind => return Err(EffectError::UnsupportedKind { kind }),
    };
    if level == 0 {
        return Err(EffectError::ZeroMagnitude);
    }
    Ok(AdmittedEffect {
        level,
        length_ms,
        delay_ms: u32::from(effect.replay_delay_ms()),
    })
}

/// Playback state. `Fault` is latched: only a fresh bring-up
/// (reset + ceilings) clears it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PlayState {
    /// Ceilings not yet applied since reset; play is refused.
    Unarmed,
    /// Armed and idle.
    Idle,
    /// Waiting out an effect delay.
    Delayed {
        /// Level to drive when the delay expires, after gain.
        level: u16,
        /// When playback starts, monotonic ms.
        starts_at_ms: u64,
        /// When playback must stop, monotonic ms.
        ends_at_ms: u64,
    },
    /// Driving the LRA.
    Playing {
        /// Level being driven, after gain.
        level: u16,
        /// When playback must stop, monotonic ms.
        ends_at_ms: u64,
    },
    /// Latched fault; bring-up required.
    Fault,
}

/// Why a playback request was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PlayError {
    /// Ceilings have not been applied since reset.
    Unarmed,
    /// Latched fault; bring-up required first.
    Faulted,
    /// The effect itself was not admitted.
    Effect(EffectError),
    /// The bus seam faulted; state is now latched `Fault`.
    Bus(BusFault),
}

/// The playback state machine over a [`Cs40l26aBus`]. Time is
/// supplied by the caller in monotonic ms; this model owns no
/// timer and invents no clock.
#[derive(Debug)]
pub struct Player {
    config: Cs40l26aConfig,
    state: PlayState,
    /// FF gain, full scale 0..=0xffff.
    gain: u16,
}

impl Player {
    /// A player for an admitted config, unarmed until
    /// [`Self::bring_up`] applies the ceilings.
    pub fn new(config: Cs40l26aConfig) -> Self {
        Self {
            config,
            state: PlayState::Unarmed,
            gain: u16::MAX,
        }
    }

    /// Current state.
    pub fn state(&self) -> PlayState {
        self.state
    }

    /// The admitted configuration.
    pub fn config(&self) -> &Cs40l26aConfig {
        &self.config
    }

    /// `FF_GAIN`: scale every admitted level. Gain can only
    /// attenuate; it never raises a level above the request.
    pub fn set_gain(&mut self, gain: u16) {
        self.gain = gain;
    }

    /// Run the bring-up sequence's bus steps (reset pulse,
    /// then ceilings). IRQ masking is the wiring slice's.
    /// Any bus fault latches `Fault`.
    pub fn bring_up(&mut self, bus: &mut dyn Cs40l26aBus) -> Result<(), BusFault> {
        self.state = PlayState::Unarmed;
        if let Err(e) = bus
            .reset_pulse()
            .and_then(|()| bus.apply_ceilings(&self.config.ceilings))
        {
            self.state = PlayState::Fault;
            return Err(e);
        }
        self.state = PlayState::Idle;
        Ok(())
    }

    /// Play an admitted effect at monotonic time `now_ms`.
    /// A new effect replaces any current one (stop first, so
    /// the LRA is never driven by two requests at once).
    pub fn play(
        &mut self,
        bus: &mut dyn Cs40l26aBus,
        effect: &FfEffect,
        now_ms: u64,
    ) -> Result<AdmittedEffect, PlayError> {
        match self.state {
            PlayState::Unarmed => return Err(PlayError::Unarmed),
            PlayState::Fault => return Err(PlayError::Faulted),
            _ => {}
        }
        let admitted = admit_effect(effect).map_err(PlayError::Effect)?;
        let level =
            ((u32::from(admitted.level) * u32::from(self.gain)) / u32::from(u16::MAX)) as u16;
        if level == 0 {
            return Err(PlayError::Effect(EffectError::ZeroMagnitude));
        }
        let starts_at_ms = now_ms.saturating_add(u64::from(admitted.delay_ms));
        let run_ms = if admitted.length_ms == 0 {
            u64::from(MAX_PLAY_MS)
        } else {
            u64::from(admitted.length_ms)
        };
        let ends_at_ms = starts_at_ms.saturating_add(run_ms);
        if matches!(self.state, PlayState::Playing { .. }) {
            self.stop_bus(bus)?;
        }
        if admitted.delay_ms == 0 {
            bus.set_level(level)
                .map_err(|e| PlayError::Bus(self.latch(e)))?;
            self.state = PlayState::Playing { level, ends_at_ms };
        } else {
            self.state = PlayState::Delayed {
                level,
                starts_at_ms,
                ends_at_ms,
            };
        }
        Ok(admitted)
    }

    /// Advance time: start a delayed effect whose delay has
    /// expired, stop a playing effect at its bound. Returns
    /// the state after the tick.
    pub fn tick(&mut self, bus: &mut dyn Cs40l26aBus, now_ms: u64) -> Result<PlayState, BusFault> {
        match self.state {
            PlayState::Delayed {
                level,
                starts_at_ms,
                ends_at_ms,
            } if now_ms >= starts_at_ms => {
                if now_ms >= ends_at_ms {
                    self.state = PlayState::Idle;
                } else {
                    bus.set_level(level).inspect_err(|_| {
                        self.state = PlayState::Fault;
                    })?;
                    self.state = PlayState::Playing { level, ends_at_ms };
                }
            }
            PlayState::Playing { ends_at_ms, .. } if now_ms >= ends_at_ms => {
                self.stop_bus(bus).map_err(|e| match e {
                    PlayError::Bus(b) => b,
                    _ => BusFault::Controller,
                })?;
                self.state = PlayState::Idle;
            }
            _ => {}
        }
        Ok(self.state)
    }

    /// Stop playback now (effect erase / client close /
    /// suspend). Idle and unarmed stops are no-ops; a faulted
    /// device stays faulted.
    pub fn stop(&mut self, bus: &mut dyn Cs40l26aBus) -> Result<(), PlayError> {
        match self.state {
            PlayState::Playing { .. } => {
                self.stop_bus(bus)?;
                self.state = PlayState::Idle;
                Ok(())
            }
            PlayState::Delayed { .. } => {
                self.state = PlayState::Idle;
                Ok(())
            }
            _ => Ok(()),
        }
    }

    /// IRQ from the part. The status encoding is unknown, so
    /// any IRQ is treated as a protection fault: stop driving
    /// and latch until bring-up. Decoding a guessed status
    /// bit and continuing to drive would be the failure mode
    /// this refuses.
    pub fn on_irq(&mut self, bus: &mut dyn Cs40l26aBus) {
        let _ = bus.stop();
        self.state = PlayState::Fault;
    }

    fn stop_bus(&mut self, bus: &mut dyn Cs40l26aBus) -> Result<(), PlayError> {
        bus.stop().map_err(|e| PlayError::Bus(self.latch(e)))
    }

    fn latch(&mut self, fault: BusFault) -> BusFault {
        self.state = PlayState::Fault;
        fault
    }
}

/// Maximum queued effects. Policy bound (not a hardware
/// fact): a runaway client cannot grow kernel memory or
/// keep the LRA busy indefinitely through the queue; the
/// per-effect [`MAX_PLAY_MS`] cap still applies to each.
pub const MAX_QUEUED_EFFECTS: usize = 8;

/// One queued effect with its queue id.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QueuedEffect {
    /// Queue id, never reused within a queue's lifetime.
    pub id: u64,
    /// The admitted effect.
    pub effect: AdmittedEffect,
}

/// Why a queue operation was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QueueError {
    /// Queue at [`MAX_QUEUED_EFFECTS`]; nothing was dropped
    /// to make room (backpressure, not silent loss).
    Full,
    /// No queued effect with that id.
    UnknownId,
    /// The effect itself was not admitted.
    Effect(EffectError),
}

/// Bounded FIFO of admitted effects for sequential playback
/// (notification patterns). Admission happens at enqueue, so
/// a queued effect can never become inadmissible later;
/// playback itself still goes through [`Player::play`]-shaped
/// admission at dequeue time in wiring.
#[derive(Debug)]
pub struct EffectQueue {
    queue: Vec<QueuedEffect>,
    next_id: u64,
}

impl EffectQueue {
    /// Empty queue.
    pub fn new() -> Self {
        EffectQueue {
            queue: Vec::new(),
            next_id: 1,
        }
    }

    /// Queued effects, oldest first.
    pub fn queued(&self) -> &[QueuedEffect] {
        &self.queue
    }

    /// Admit and enqueue one effect. Refused whole when the
    /// queue is full or the effect is inadmissible.
    pub fn enqueue(&mut self, effect: &FfEffect) -> Result<u64, QueueError> {
        let admitted = admit_effect(effect).map_err(QueueError::Effect)?;
        if self.queue.len() >= MAX_QUEUED_EFFECTS {
            return Err(QueueError::Full);
        }
        let id = self.next_id;
        self.next_id += 1;
        self.queue.push(QueuedEffect {
            id,
            effect: admitted,
        });
        Ok(id)
    }

    /// Cancel one queued effect by id.
    pub fn cancel(&mut self, id: u64) -> Result<AdmittedEffect, QueueError> {
        let pos = self
            .queue
            .iter()
            .position(|q| q.id == id)
            .ok_or(QueueError::UnknownId)?;
        Ok(self.queue.remove(pos).effect)
    }

    /// Take the oldest queued effect for playback.
    pub fn dequeue(&mut self) -> Option<QueuedEffect> {
        if self.queue.is_empty() {
            None
        } else {
            Some(self.queue.remove(0))
        }
    }

    /// Drop every queued effect (client close / suspend).
    /// Returns how many were dropped, for accounting.
    pub fn clear(&mut self) -> usize {
        let n = self.queue.len();
        self.queue.clear();
        n
    }
}

impl Default for EffectQueue {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;
    use narf_input::ff::Envelope;

    fn panther_dt() -> Cs40l26aDt {
        // Stock panther overlay facts (M0 parse); the reset
        // bank phandle is a synthetic stand-in for the merged
        // tree's fixup, pin/flags are the overlay's.
        Cs40l26aDt {
            i2c_addr: Some(PANTHER_I2C_ADDR),
            input_device_name: Some(String::from("cs40l26_input")),
            irq_line: Some(1),
            reset_gpio: Some(GpioSpec {
                phandle: 0xaa,
                pin: 3,
                flags: 1,
            }),
            vpbr_enable: true,
            vpbr_thld_uv: Some(3_000_000),
            bst_ipk_microamp: Some(2_500_000),
            bst_ctl_microvolt: Some(11_000_000),
            bst_expl_mode_disable: true,
            pwle_zero_cross_en: true,
            bst_dcm_en: Some(0),
            f0_default_raw: Some(0x0024_4000),
            redc_default_raw: Some(0x0006_8000),
            pm_active_timeout_ms: Some(5),
            firmware_name_present: false,
            enabled: true,
        }
    }

    fn config() -> Cs40l26aConfig {
        admit(&panther_dt()).unwrap()
    }

    /// Scripted fake bus recording every operation, with
    /// optional fault injection on the next operation.
    #[derive(Debug, Default)]
    struct FakeBus {
        ops: Vec<Op>,
        fault_next: Option<BusFault>,
    }

    #[derive(Debug, Clone, PartialEq, Eq)]
    enum Op {
        Reset,
        Ceilings(Ceilings),
        Level(u16),
        Stop,
    }

    impl FakeBus {
        fn gate(&mut self) -> Result<(), BusFault> {
            match self.fault_next.take() {
                Some(e) => Err(e),
                None => Ok(()),
            }
        }
    }

    impl Cs40l26aBus for FakeBus {
        fn apply_ceilings(&mut self, ceilings: &Ceilings) -> Result<(), BusFault> {
            self.gate()?;
            self.ops.push(Op::Ceilings(*ceilings));
            Ok(())
        }
        fn set_level(&mut self, level: u16) -> Result<(), BusFault> {
            self.gate()?;
            self.ops.push(Op::Level(level));
            Ok(())
        }
        fn stop(&mut self) -> Result<(), BusFault> {
            self.gate()?;
            self.ops.push(Op::Stop);
            Ok(())
        }
        fn reset_pulse(&mut self) -> Result<(), BusFault> {
            self.gate()?;
            self.ops.push(Op::Reset);
            Ok(())
        }
    }

    fn armed() -> (Player, FakeBus) {
        let mut player = Player::new(config());
        let mut bus = FakeBus::default();
        player.bring_up(&mut bus).unwrap();
        (player, bus)
    }

    #[test]
    fn panther_dt_admits_with_ceilings_unchanged() {
        let cfg = config();
        assert_eq!(cfg.i2c_addr, 0x43);
        assert_eq!(cfg.irq_line, 1);
        assert_eq!(cfg.ceilings.vpbr_thld_uv, 3_000_000);
        assert_eq!(cfg.ceilings.bst_ipk_microamp, 2_500_000);
        assert_eq!(cfg.ceilings.bst_ctl_microvolt, 11_000_000);
        assert_eq!(cfg.ceilings.f0_default_raw, 0x0024_4000);
        assert_eq!(cfg.ceilings.redc_default_raw, 0x0006_8000);
        assert_eq!(cfg.ceilings.bst_dcm_en, Some(0));
    }

    #[test]
    fn admission_refusals_are_fail_closed() {
        let mut dt = panther_dt();
        dt.enabled = false;
        assert_eq!(admit(&dt), Err(ProbeError::Disabled));

        let mut dt = panther_dt();
        dt.firmware_name_present = true;
        assert_eq!(admit(&dt), Err(ProbeError::FirmwareBlobRefused));

        for bad in [None, Some(0), Some(0x80)] {
            let mut dt = panther_dt();
            dt.i2c_addr = bad;
            assert_eq!(admit(&dt), Err(ProbeError::BadI2cAddr { value: bad }));
        }

        let mut dt = panther_dt();
        dt.irq_line = None;
        assert_eq!(admit(&dt), Err(ProbeError::MissingIrq));

        let mut dt = panther_dt();
        dt.reset_gpio = None;
        assert_eq!(admit(&dt), Err(ProbeError::MissingResetGpio));

        // Every ceiling is required; none is substituted.
        let mut dt = panther_dt();
        dt.bst_ipk_microamp = None;
        assert_eq!(
            admit(&dt),
            Err(ProbeError::MissingCeiling {
                property: "cirrus,bst-ipk-microamp"
            })
        );
        let mut dt = panther_dt();
        dt.vpbr_thld_uv = Some(0);
        assert_eq!(
            admit(&dt),
            Err(ProbeError::MissingCeiling {
                property: "cirrus,vpbr-thld-uv"
            })
        );

        // Swapped boost/brownout values are incoherent.
        let mut dt = panther_dt();
        dt.bst_ctl_microvolt = Some(3_000_000);
        dt.vpbr_thld_uv = Some(11_000_000);
        assert_eq!(admit(&dt), Err(ProbeError::IncoherentCeilings));

        let mut dt = panther_dt();
        dt.f0_default_raw = None;
        assert_eq!(
            admit(&dt),
            Err(ProbeError::MissingTuning {
                property: "cirrus,f0-default"
            })
        );
    }

    #[test]
    fn effect_admission_bounds() {
        let rumble = FfEffect::rumble(0x8000, 0x4000, 100, 0);
        assert_eq!(
            admit_effect(&rumble).unwrap(),
            AdmittedEffect {
                level: 0x8000,
                length_ms: 100,
                delay_ms: 0
            }
        );
        let sine = FfEffect::periodic(code::FF_SINE, -0x2000, 50, Envelope::default());
        assert_eq!(admit_effect(&sine).unwrap().level, 0x2000);
        let square = FfEffect::periodic(code::FF_SQUARE, 0x2000, 50, Envelope::default());
        assert_eq!(
            admit_effect(&square),
            Err(EffectError::UnsupportedWaveform {
                waveform: code::FF_SQUARE
            })
        );
        assert_eq!(
            admit_effect(&FfEffect::rumble(0, 0, 100, 0)),
            Err(EffectError::ZeroMagnitude)
        );
        assert_eq!(
            admit_effect(&FfEffect::rumble(1, 0, (MAX_PLAY_MS + 1) as u16, 0)),
            Err(EffectError::TooLong {
                length_ms: (MAX_PLAY_MS + 1) as u16
            })
        );
    }

    #[test]
    fn play_requires_bring_up_and_ceilings_go_first() {
        let mut player = Player::new(config());
        let mut bus = FakeBus::default();
        let effect = FfEffect::rumble(0xffff, 0, 100, 0);
        assert_eq!(player.play(&mut bus, &effect, 0), Err(PlayError::Unarmed));
        assert!(bus.ops.is_empty(), "no bus traffic before bring-up");

        player.bring_up(&mut bus).unwrap();
        assert_eq!(bus.ops[0], Op::Reset);
        assert_eq!(bus.ops[1], Op::Ceilings(config().ceilings));

        player.play(&mut bus, &effect, 1_000).unwrap();
        assert_eq!(bus.ops[2], Op::Level(0xffff));
        // Bounded stop at length expiry, via tick.
        assert_eq!(
            player.tick(&mut bus, 1_099).unwrap(),
            PlayState::Playing {
                level: 0xffff,
                ends_at_ms: 1_100
            }
        );
        assert_eq!(player.tick(&mut bus, 1_100).unwrap(), PlayState::Idle);
        assert_eq!(bus.ops[3], Op::Stop);
    }

    #[test]
    fn gain_only_attenuates_and_delay_is_honoured() {
        let (mut player, mut bus) = armed();
        player.set_gain(0x8000);
        let effect = FfEffect::rumble(0xffff, 0, 100, 50);
        player.play(&mut bus, &effect, 0).unwrap();
        assert!(matches!(player.state(), PlayState::Delayed { .. }));
        assert!(!bus.ops.iter().any(|op| matches!(op, Op::Level(_))));
        player.tick(&mut bus, 50).unwrap();
        // 0xffff * 0x8000 / 0xffff = 0x8000, never above request.
        assert_eq!(bus.ops.last(), Some(&Op::Level(0x8000)));
        player.stop(&mut bus).unwrap();
        assert_eq!(player.state(), PlayState::Idle);
        assert_eq!(bus.ops.last(), Some(&Op::Stop));
    }

    #[test]
    fn zero_length_is_still_bounded_by_policy_cap() {
        let (mut player, mut bus) = armed();
        let effect = FfEffect::rumble(0x4000, 0, 0, 0);
        player.play(&mut bus, &effect, 0).unwrap();
        assert_eq!(
            player.tick(&mut bus, u64::from(MAX_PLAY_MS)).unwrap(),
            PlayState::Idle
        );
    }

    #[test]
    fn irq_and_bus_faults_latch_until_bring_up() {
        let (mut player, mut bus) = armed();
        let effect = FfEffect::rumble(0x4000, 0, 100, 0);
        player.play(&mut bus, &effect, 0).unwrap();
        player.on_irq(&mut bus);
        assert_eq!(player.state(), PlayState::Fault);
        assert_eq!(bus.ops.last(), Some(&Op::Stop));
        assert_eq!(player.play(&mut bus, &effect, 0), Err(PlayError::Faulted));
        player.bring_up(&mut bus).unwrap();
        assert_eq!(player.state(), PlayState::Idle);

        bus.fault_next = Some(BusFault::NoAck);
        assert_eq!(
            player.play(&mut bus, &effect, 0),
            Err(PlayError::Bus(BusFault::NoAck))
        );
        assert_eq!(player.state(), PlayState::Fault);
    }

    #[test]
    fn bring_up_fault_latches() {
        let mut player = Player::new(config());
        let mut bus = FakeBus {
            fault_next: Some(BusFault::Controller),
            ..FakeBus::default()
        };
        assert_eq!(player.bring_up(&mut bus), Err(BusFault::Controller));
        assert_eq!(player.state(), PlayState::Fault);
    }

    #[test]
    fn bring_up_steps_are_ordered() {
        assert_eq!(BRING_UP_STEPS.first(), Some(&BringUpStep::MaskIrq));
        assert_eq!(BRING_UP_STEPS.last(), Some(&BringUpStep::UnmaskIrq));
        let ceilings = BRING_UP_STEPS
            .iter()
            .position(|s| *s == BringUpStep::ApplyCeilings)
            .unwrap();
        let unmask = BRING_UP_STEPS
            .iter()
            .position(|s| *s == BringUpStep::UnmaskIrq)
            .unwrap();
        assert!(ceilings < unmask);
    }

    /// Minimal FDT blob carrying one haptics node with the
    /// panther overlay's properties, so `parse_dt` is tested
    /// against the real wire format, not a struct literal.
    fn fixture_blob() -> Vec<u8> {
        fn cells(v: &[u32]) -> Vec<u8> {
            v.iter().flat_map(|c| c.to_be_bytes()).collect()
        }
        fn strings(v: &[&str]) -> Vec<u8> {
            let mut out = Vec::new();
            for s in v {
                out.extend_from_slice(s.as_bytes());
                out.push(0);
            }
            out
        }
        let props: Vec<(&str, Vec<u8>)> = vec![
            ("compatible", strings(&[COMPATIBLE])),
            ("reg", cells(&[PANTHER_I2C_ADDR])),
            ("input-device-name", strings(&["cs40l26_input"])),
            ("interrupts", cells(&[1, 0, 0])),
            ("reset-gpios", cells(&[0xaa, 3, 1])),
            ("cirrus,vpbr-enable", Vec::new()),
            ("cirrus,vpbr-thld-uv", cells(&[3_000_000])),
            ("cirrus,bst-ipk-microamp", cells(&[2_500_000])),
            ("cirrus,bst-ctl-microvolt", cells(&[11_000_000])),
            ("cirrus,bst-expl-mode-disable", Vec::new()),
            ("cirrus,pwle-zero-cross-en", Vec::new()),
            ("cirrus,bst-dcm-en", cells(&[0])),
            ("cirrus,f0-default", cells(&[0x0024_4000])),
            ("cirrus,redc-default", cells(&[0x0006_8000])),
            ("cirrus,pm-active-timeout-ms", cells(&[5])),
            ("status", strings(&["okay"])),
        ];
        let mut strtab: Vec<u8> = Vec::new();
        let mut s: Vec<u8> = Vec::new();
        for name in ["", "cs40l26a@43"] {
            s.extend_from_slice(&1u32.to_be_bytes());
            s.extend_from_slice(name.as_bytes());
            s.push(0);
            while s.len() % 4 != 0 {
                s.push(0);
            }
        }
        for (name, val) in &props {
            let off = strtab.len() as u32;
            strtab.extend_from_slice(name.as_bytes());
            strtab.push(0);
            s.extend_from_slice(&3u32.to_be_bytes());
            s.extend_from_slice(&(val.len() as u32).to_be_bytes());
            s.extend_from_slice(&off.to_be_bytes());
            s.extend_from_slice(val);
            while s.len() % 4 != 0 {
                s.push(0);
            }
        }
        s.extend_from_slice(&2u32.to_be_bytes());
        s.extend_from_slice(&2u32.to_be_bytes());
        s.extend_from_slice(&9u32.to_be_bytes());
        let off_struct = 56u32;
        let off_strings = off_struct + s.len() as u32;
        let total = off_strings + strtab.len() as u32;
        let mut out = Vec::new();
        for v in [
            0xd00d_feed,
            total,
            off_struct,
            off_strings,
            40,
            17,
            16,
            0,
            strtab.len() as u32,
            s.len() as u32,
        ] {
            out.extend_from_slice(&v.to_be_bytes());
        }
        out.extend_from_slice(&[0u8; 16]);
        out.extend_from_slice(&s);
        out.extend_from_slice(&strtab);
        out
    }

    #[test]
    fn dt_blob_parses_and_admits_generically() {
        let blob = fixture_blob();
        let dt = parse_dt(&blob).expect("haptics node present");
        assert_eq!(dt, panther_dt());
        assert!(admit(&dt).is_ok());
        assert_eq!(parse_dt(&[0u8; 64]), None);
    }

    #[test]
    fn effect_queue_is_bounded_fifo_with_cancel() {
        use narf_input::ff::FfEffect;
        let effect = FfEffect::rumble(0x8000, 0x4000, 100, 0);
        let mut queue = EffectQueue::new();
        let first = queue.enqueue(&effect).unwrap();
        let second = queue.enqueue(&effect).unwrap();
        assert_ne!(first, second);
        assert_eq!(queue.cancel(second).unwrap().length_ms, 100);
        assert_eq!(queue.cancel(second), Err(QueueError::UnknownId));
        assert_eq!(queue.dequeue().unwrap().id, first);
        assert!(queue.dequeue().is_none());
        for _ in 0..MAX_QUEUED_EFFECTS {
            queue.enqueue(&effect).unwrap();
        }
        assert_eq!(queue.enqueue(&effect), Err(QueueError::Full));
        assert_eq!(queue.clear(), MAX_QUEUED_EFFECTS);
        assert!(queue.queued().is_empty());
    }
}
