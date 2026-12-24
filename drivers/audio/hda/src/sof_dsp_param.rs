// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! `dsp_driver` selection parameter (#4130 slice 1 remainder).
//!
//! Linux `sound/hda/intel-dsp-config.c` takes a `dsp_driver`
//! module parameter (`snd_intel_dsp_driver`): 0 auto, 1 legacy HDA,
//! 2 SST, 3 SOF, 4 AVS. A forced value the platform cannot run is
//! an error, never a silent fallback to a different DSP stack;
//! auto picks the platform's preferred stack. This module is that
//! decision as a pure function over the platform capability facts
//! the selection slice already gathers, plus the parameter parser
//! (decimal, optional trailing newline, range-checked). Wiring the
//! parameter through sysfs and the DSP body/IPC slices remain the
//! #4130 remainder; no hardware claim.

/// Which DSP stack drives the codec.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DspDriver {
    /// Legacy HDA (no DSP firmware).
    Legacy,
    /// Intel SST (BayTrail/CherryTrail class).
    Sst,
    /// Sound Open Firmware.
    Sof,
    /// Intel AVS (cAVS IPC4 class).
    Avs,
}

impl DspDriver {
    /// The `dsp_driver` parameter value naming this stack.
    pub const fn param_value(self) -> u8 {
        match self {
            DspDriver::Legacy => 1,
            DspDriver::Sst => 2,
            DspDriver::Sof => 3,
            DspDriver::Avs => 4,
        }
    }

    /// Short name for probe logs.
    pub const fn name(self) -> &'static str {
        match self {
            DspDriver::Legacy => "legacy",
            DspDriver::Sst => "sst",
            DspDriver::Sof => "sof",
            DspDriver::Avs => "avs",
        }
    }
}

/// The parsed `dsp_driver` parameter: auto, or a forced stack.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DspParam {
    /// 0: platform preference decides.
    Auto,
    /// 1..=4: this stack or an error.
    Force(DspDriver),
}

/// Parse a `dsp_driver` value (module parameter or sysfs store).
/// Linux accepts the decimal integer; anything else is `-EINVAL`.
pub fn parse_param(data: &[u8]) -> Option<DspParam> {
    let text = core::str::from_utf8(data).ok()?;
    let text = text.strip_suffix('\n').unwrap_or(text);
    if text.is_empty() || !text.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    match text.parse::<u32>().ok()? {
        0 => Some(DspParam::Auto),
        1 => Some(DspParam::Force(DspDriver::Legacy)),
        2 => Some(DspParam::Force(DspDriver::Sst)),
        3 => Some(DspParam::Force(DspDriver::Sof)),
        4 => Some(DspParam::Force(DspDriver::Avs)),
        _ => None,
    }
}

/// Platform capability facts the selection table provides.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PlatformCaps {
    /// A legacy HDA codec path exists (almost always true).
    pub legacy: bool,
    /// SST firmware interface present.
    pub sst: bool,
    /// SOF firmware/topology available for this platform.
    pub sof: bool,
    /// AVS (IPC4) DSP present.
    pub avs: bool,
    /// SoundWire links present (SOF/AVS territory; legacy cannot
    /// drive them, so auto must not pick legacy when set).
    pub soundwire: bool,
}

impl PlatformCaps {
    /// Can this platform run `driver` at all?
    pub const fn supports(self, driver: DspDriver) -> bool {
        match driver {
            DspDriver::Legacy => self.legacy && !self.soundwire,
            DspDriver::Sst => self.sst,
            DspDriver::Sof => self.sof,
            DspDriver::Avs => self.avs,
        }
    }
}

/// Why selection failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SelectError {
    /// A forced stack the platform cannot run.
    ForcedUnsupported(DspDriver),
    /// Auto, and no stack can run on this platform.
    NoDriver,
}

/// Decide the DSP stack. Auto preference follows Linux: AVS where
/// the DSP is an AVS part, then SOF, then SST, then legacy; a
/// SoundWire platform never falls back to legacy (it would leave
/// the links undriven and silent).
pub fn select(param: DspParam, caps: PlatformCaps) -> Result<DspDriver, SelectError> {
    match param {
        DspParam::Force(driver) => {
            if caps.supports(driver) {
                Ok(driver)
            } else {
                Err(SelectError::ForcedUnsupported(driver))
            }
        }
        DspParam::Auto => {
            for driver in [
                DspDriver::Avs,
                DspDriver::Sof,
                DspDriver::Sst,
                DspDriver::Legacy,
            ] {
                if caps.supports(driver) {
                    return Ok(driver);
                }
            }
            Err(SelectError::NoDriver)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn adl() -> PlatformCaps {
        PlatformCaps {
            legacy: true,
            sst: false,
            sof: true,
            avs: false,
            soundwire: true,
        }
    }

    #[test]
    fn parse_values() {
        assert_eq!(parse_param(b"0"), Some(DspParam::Auto));
        assert_eq!(parse_param(b"3\n"), Some(DspParam::Force(DspDriver::Sof)));
        assert_eq!(parse_param(b"5"), None);
        assert_eq!(parse_param(b"sof"), None);
        assert_eq!(parse_param(b""), None);
        assert_eq!(parse_param(b"-1"), None);
    }

    #[test]
    fn auto_prefers_sof_on_soundwire_platform() {
        assert_eq!(select(DspParam::Auto, adl()), Ok(DspDriver::Sof));
    }

    #[test]
    fn forced_unsupported_is_error_not_fallback() {
        assert_eq!(
            select(DspParam::Force(DspDriver::Avs), adl()),
            Err(SelectError::ForcedUnsupported(DspDriver::Avs))
        );
        // Legacy cannot drive SoundWire links.
        assert_eq!(
            select(DspParam::Force(DspDriver::Legacy), adl()),
            Err(SelectError::ForcedUnsupported(DspDriver::Legacy))
        );
    }

    #[test]
    fn auto_legacy_and_no_driver() {
        let plain = PlatformCaps {
            legacy: true,
            ..PlatformCaps::default()
        };
        assert_eq!(select(DspParam::Auto, plain), Ok(DspDriver::Legacy));
        assert_eq!(
            select(DspParam::Auto, PlatformCaps::default()),
            Err(SelectError::NoDriver)
        );
    }
}

// ── kernel smoke ─────────────────────────────────────────────────
#[cfg(any(test, feature = "kernel-test"))]
mod kernel_smoke {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    fn smoke_sof_dsp_param() -> TestResult {
        let caps = PlatformCaps {
            legacy: true,
            sof: true,
            soundwire: true,
            ..PlatformCaps::default()
        };
        if select(DspParam::Auto, caps) != Ok(DspDriver::Sof) {
            return TestResult::Fail("auto selection wrong");
        }
        if parse_param(b"9").is_some() {
            return TestResult::Fail("out-of-range param accepted");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/audio/hda", smoke_sof_dsp_param);
}
