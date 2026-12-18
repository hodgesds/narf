// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! DCN 3.2 HDMI FRL — Navi31/32/33, phase 1 of the programme in #3426:
//! the HPO FRL owner, its capability advertisement and the link
//! decision. It programs no hardware.
//!
//! Linux's shape, which the later phases follow: `dcn32_resource.c`
//! creates the HPO FRL stream encoder (`hpo_enc3`) and link encoder
//! (`hpo_frl_link_enc3`) beside the HPO DP pair the UHBR owner drives,
//! the dcn32 hwss `setup_hdmi_frl_link` ties encoder, link and PHY
//! together, training is `link/protocols/link_hdmi_frl.c` over SCDC
//! (already ported generic in [`crate::amdgpu_frl_training`]), and a
//! mode is admitted by `hpo_enc3_validate_hdmi_frl_output` over the
//! DML capacity check (already ported in [`crate::amdgpu_frl_cap`],
//! with `hdmi_frl_decide_link_settings` picking the lowest rate that
//! carries the stream). The DCN 4.0.1 FRL stack is the sequencing
//! pattern for those phases, never a register source for 3.2.
//!
//! The gate is Linux's: FRL off by default, opt-in through
//! `amdgpu.dcfeaturemask` DC_FRL_MASK (0x400), as the DCN 4.0.1 owner
//! keeps it. Only then does a sink's Max_FRL_Rate count. This owner's
//! gate is its own static; feeding it from the command line is the
//! platform wiring lane's, beside the Navi48 owner's.
//!
//! Held, with the grounding each still needs (see #3426): the stream
//! encoder's register sequence (3.2 offsets/strides and the HPO
//! VPG/AFMT/DME instance mapping, verified register by register), the
//! link encoder and training-pattern programming, the PHY/transmitter
//! and TxFFE sequence (firmware-owned vs DC-programmed split), and
//! DSC-over-FRL, audio and modeset admission. No register constants
//! are invented here; until those phases land, an FRL mode decided
//! here cannot be driven, and callers must keep the TMDS ceiling.
//!
//! The encoder's own maximum rate is an explicit input, not forced to
//! 4 x 12G as the DCN 4.0.1 owner forces it while its VBIOS cannot
//! say: on 3.2 the VBIOS encoder caps are not read yet, and boards
//! differ, so advertising past them would be a guess. The wiring lane
//! supplies the cap from the encoder caps when it reads them.

use crate::amdgpu_dcn_profile::Profile;
use crate::amdgpu_dml::Timing;
use crate::amdgpu_frl_cap::{FrlAudio, FrlCap};
use crate::amdgpu_navi22_modeset::Error;
use crate::amdgpu_navi48_boot::{frl_carries, frl_dsc_link, frl_link, FrlDscStream};
pub use crate::amdgpu_navi48_boot::{FrlRate, HdmiCaps};

/// Slices one DCN 3.2 DSC engine takes at most
/// (`dsc2_validate_stream`, via [`crate::amdgpu_dcn32_dsc`]).
pub const MAX_DSC_SLICES: u32 = 4;

/// HDMI FRL on DCN 3.2, off by default as amdgpu keeps it
/// (dcfeaturemask's DC_FRL_MASK, 0x400): only then does a sink's
/// Max_FRL_Rate count.
static FRL: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

/// Allow HDMI FRL on DCN 3.2 (`amdgpu.dcfeaturemask` bit 0x400).
pub fn set_frl(enabled: bool) {
    FRL.store(enabled, core::sync::atomic::Ordering::Relaxed);
}

/// Whether DCN 3.2 FRL is allowed (see [`set_frl`]).
pub fn frl_enabled() -> bool {
    FRL.load(core::sync::atomic::Ordering::Relaxed)
}

/// The DCN 3.2 HPO FRL owner: capability and link decision for the
/// single HPO FRL stream/link encoder pair, bound to a 3.2 profile.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Frl32 {
    profile: Profile,
}

impl Frl32 {
    /// Bind the HPO FRL encoders. Refuses any profile that is not
    /// DCN 3.2 — the encoder generation and register map differ on
    /// every other DCN.
    ///
    /// Consumed only by the kernel-test suite below until the wiring
    /// lane lands; do not delete — this is the owner's constructor.
    #[allow(dead_code)]
    pub(crate) fn bind(profile: Profile) -> Result<Self, Error> {
        if !matches!(profile, Profile::Dcn320 | Profile::Dcn321) {
            return Err(Error::Unsupported);
        }
        Ok(Self { profile })
    }

    /// The bound profile (3.2.0 on Navi31/32, 3.2.1 on Navi33).
    /// Crate-visible only: `Profile` itself is `pub(crate)`.
    #[cfg(feature = "kernel-test")]
    pub(crate) fn profile(&self) -> Profile {
        self.profile
    }

    /// `hdmi_frl_retrieve_link_cap` on DCN 3.2: the sink's
    /// Max_FRL_Rate bounded by the encoder's maximum rate code
    /// (`encoder_max`, 1 = 3 x 3G .. 6 = 4 x 12G, from the VBIOS
    /// encoder caps once read); none with FRL gated off, no SCDC, or
    /// either side declaring no FRL.
    pub fn capability(&self, caps: HdmiCaps, encoder_max: u8) -> Option<FrlRate> {
        if !frl_enabled() || !caps.scdc {
            return None;
        }
        FrlRate::new(caps.max_frl_rate.min(encoder_max).min(6))
    }

    /// `hpo_enc3_validate_hdmi_frl_output` for an uncompressed stream
    /// at `rate`: the capacity check's result when the stream fits
    /// the raw link and the check passes, else none.
    pub fn validate(
        &self,
        t: &Timing,
        bpc: u8,
        ycbcr420: bool,
        rate: FrlRate,
        audio: FrlAudio,
    ) -> Option<FrlCap> {
        frl_carries(t, bpc, ycbcr420, rate, audio)
    }

    /// `hdmi_frl_decide_link_settings` for an uncompressed stream:
    /// the lowest rate code from 3 x 3G up that carries the mode,
    /// provided the sink's `cap` does. None keeps the caller on TMDS
    /// (or refuses the mode past the TMDS ceiling).
    pub fn decide(
        &self,
        t: &Timing,
        bpc: u8,
        ycbcr420: bool,
        cap: FrlRate,
        audio: FrlAudio,
    ) -> Option<FrlRate> {
        frl_link(t, bpc, ycbcr420, cap, audio)
    }

    /// `hdmi_frl_decide_link_settings` for a DSC stream, bounded by
    /// the sink's DSC_Max_FRL_Rate inside the compressed capacity
    /// check. A stream wider than one 3.2 DSC engine's slice limit
    /// is refused here rather than decided onto a link no engine can
    /// feed; slice geometry itself is the DSC owner's.
    pub fn decide_dsc(
        &self,
        t: &Timing,
        dsc: FrlDscStream,
        cap: FrlRate,
        audio: FrlAudio,
    ) -> Option<FrlRate> {
        if dsc.cfg.slices_h == 0 || dsc.cfg.slices_h > MAX_DSC_SLICES {
            return None;
        }
        frl_dsc_link(t, dsc, cap, audio)
    }
}

#[cfg(feature = "kernel-test")]
pub(crate) mod tests {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    fn timing(pixel_clock_khz: u32, h: (u32, u32), v: (u32, u32)) -> Timing {
        Timing {
            pixel_clock_khz,
            h_active: h.0,
            h_total: h.1,
            h_front_porch: 88,
            h_sync_width: 44,
            v_active: v.0,
            v_total: v.1,
            v_front_porch: 4,
            v_sync_width: 5,
            h_sync_positive: true,
            v_sync_positive: true,
        }
    }
    /// CTA 3840x2160 at 120 Hz: 1188 MHz, past the TMDS ceiling.
    fn uhd120() -> Timing {
        timing(1_188_000, (3840, 4400), (2160, 2250))
    }
    /// CTA 3840x2160 at 60 Hz: 594 MHz, the TMDS ceiling itself.
    fn uhd60() -> Timing {
        timing(594_000, (3840, 4400), (2160, 2250))
    }
    fn audio() -> FrlAudio {
        FrlAudio {
            packet_type: 2,
            max_rate_hz: 48_000,
            layout: 1,
        }
    }
    fn rate(code: u8) -> FrlRate {
        FrlRate::new(code).unwrap()
    }

    fn dcn32_frl_owner_binds_only_dcn32() -> TestResult {
        for profile in [Profile::Dcn320, Profile::Dcn321] {
            match Frl32::bind(profile) {
                Ok(owner) if owner.profile() == profile => {}
                _ => return TestResult::Fail("DCN 3.2 profile refused"),
            }
        }
        for profile in [Profile::Dcn314, Profile::Dcn35, Profile::Navi22] {
            if !matches!(Frl32::bind(profile), Err(Error::Unsupported)) {
                return TestResult::Fail("non-3.2 DCN admitted by the 3.2 FRL owner");
            }
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/gpu/dcn32-frl", dcn32_frl_owner_binds_only_dcn32);

    fn dcn32_frl_capability_is_gated_and_bounded() -> TestResult {
        let owner = Frl32::bind(Profile::Dcn320).unwrap();
        let sink = HdmiCaps {
            hdmi: true,
            scdc: true,
            max_frl_rate: 6,
            ..HdmiCaps::default()
        };
        let enabled = frl_enabled();
        // Gated off (the Linux 7.2 default): Max_FRL_Rate does not count.
        set_frl(false);
        let off = owner.capability(sink, 6);
        set_frl(true);
        let full = owner.capability(sink, 6);
        // Bounded by the encoder, by the sink, and by 4 x 12G.
        let encoder_bound = owner.capability(sink, 4);
        let sink_bound = owner.capability(
            HdmiCaps {
                max_frl_rate: 3,
                ..sink
            },
            6,
        );
        let over = owner.capability(
            HdmiCaps {
                max_frl_rate: 15,
                ..sink
            },
            15,
        );
        // No SCDC, no sink FRL, or no encoder FRL: no capability.
        let no_scdc = owner.capability(
            HdmiCaps {
                scdc: false,
                ..sink
            },
            6,
        );
        let no_sink = owner.capability(
            HdmiCaps {
                max_frl_rate: 0,
                ..sink
            },
            6,
        );
        let no_encoder = owner.capability(sink, 0);
        set_frl(enabled);
        if off.is_some()
            || full != Some(rate(6))
            || encoder_bound != Some(rate(4))
            || sink_bound != Some(rate(3))
            || over != Some(rate(6))
            || no_scdc.is_some()
            || no_sink.is_some()
            || no_encoder.is_some()
        {
            return TestResult::Fail("capability gate/bounds wrong");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/gpu/dcn32-frl",
        dcn32_frl_capability_is_gated_and_bounded
    );

    fn dcn32_frl_decide_picks_lowest_carrying_rate() -> TestResult {
        let owner = Frl32::bind(Profile::Dcn321).unwrap();
        // 4K120 RGB 8 bpc: 4 x 6G cannot carry it raw, 4 x 8G passes
        // the capacity check borrowing from blank.
        if owner.decide(&uhd120(), 8, false, rate(6), audio()) != Some(rate(4)) {
            return TestResult::Fail("4K120 not decided onto 4 x 8G");
        }
        // A 4 x 6G sink cap refuses 4K120 outright (TMDS ceiling holds).
        if owner
            .decide(&uhd120(), 8, false, rate(3), audio())
            .is_some()
        {
            return TestResult::Fail("4K120 admitted past a 4 x 6G cap");
        }
        // 4K60 decides down to 3 x 6G, not the cap.
        if owner.decide(&uhd60(), 8, false, rate(6), audio()) != Some(rate(2)) {
            return TestResult::Fail("4K60 not decided onto 3 x 6G");
        }
        // Validate agrees at the decided rate and refuses below it.
        if owner
            .validate(&uhd120(), 8, false, rate(4), audio())
            .is_none()
            || owner
                .validate(&uhd120(), 8, false, rate(3), audio())
                .is_some()
        {
            return TestResult::Fail("validate disagrees with decide");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/gpu/dcn32-frl",
        dcn32_frl_decide_picks_lowest_carrying_rate
    );

    fn dcn32_frl_decide_dsc_bounds_slices_and_rate() -> TestResult {
        let owner = Frl32::bind(Profile::Dcn320).unwrap();
        let cfg = crate::amdgpu_dsc::DscConfig {
            slices_h: 4,
            slices_v: 1,
            bpp_x16: 128,
            block_pred: false,
            linebuf_depth: 0,
            version_minor: 2,
            ycbcr422_simple: false,
            frl: Some(crate::amdgpu_dsc::FrlDscLink {
                all_bpp: false,
                max_rate: 6,
            }),
            bpc: 8,
        };
        let dsc = FrlDscStream {
            cfg,
            vic: crate::amdgpu_dsc::Vic { cta: 0, hdmi: 0 },
        };
        // 4K120 at 8 bpp DSC: the compressed check passes from
        // 3 x 6G up, two codes below the uncompressed decision.
        if owner.decide_dsc(&uhd120(), dsc, rate(6), audio()) != Some(rate(2)) {
            return TestResult::Fail("4K120 DSC not decided onto 3 x 6G");
        }
        // Wider than one 3.2 DSC engine: refused, not decided.
        let wide = FrlDscStream {
            cfg: crate::amdgpu_dsc::DscConfig {
                slices_h: MAX_DSC_SLICES + 1,
                ..cfg
            },
            ..dsc
        };
        if owner
            .decide_dsc(&uhd120(), wide, rate(6), audio())
            .is_some()
        {
            return TestResult::Fail("over-wide DSC stream decided");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/gpu/dcn32-frl",
        dcn32_frl_decide_dsc_bounds_slices_and_rate
    );
}

/// FRL phase admission (#3426 phases 2-5): a mode above the TMDS
/// ceiling may be admitted only when every hardware phase is
/// grounded — stream encoder register sequence, link encoder +
/// training wiring, PHY/TxFFE sequence, DSC-over-FRL + audio +
/// modeset. Phase 1 (this owner) deciding a rate is not enough
/// to drive it; until all flags are supplied by verifying lanes,
/// callers keep the TMDS ceiling. No register constants here.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FrlPhaseFacts {
    pub stream_encoder_grounded: bool,
    pub link_encoder_grounded: bool,
    pub phy_grounded: bool,
    pub dsc_audio_modeset_wired: bool,
    pub encoder_caps_read: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FrlAdmission {
    AdmitAboveTmds,
    KeepTmdsCeiling(FrlPhaseFacts),
}

pub const fn frl_admission(f: FrlPhaseFacts) -> FrlAdmission {
    if f.stream_encoder_grounded
        && f.link_encoder_grounded
        && f.phy_grounded
        && f.dsc_audio_modeset_wired
        && f.encoder_caps_read
    {
        FrlAdmission::AdmitAboveTmds
    } else {
        FrlAdmission::KeepTmdsCeiling(FrlPhaseFacts {
            stream_encoder_grounded: !f.stream_encoder_grounded,
            link_encoder_grounded: !f.link_encoder_grounded,
            phy_grounded: !f.phy_grounded,
            dsc_audio_modeset_wired: !f.dsc_audio_modeset_wired,
            encoder_caps_read: !f.encoder_caps_read,
        })
    }
}

/// FRL session sequencing (#3426 phases 2-5): the order a
/// DCN3.2 FRL bring-up must run and unwind, and the rate
/// fallback Linux training follows. Register sequences for
/// the HPO stream/link encoders and PHY are grounded by their
/// own lanes and supplied as facts (`FrlPhaseFacts`); this
/// state machine refuses to start above the TMDS ceiling
/// until `frl_admission` admits, trains at the decided rate,
/// falls back one rate code at a time on training failure
/// (never below the lowest FRL rate), and rolls back in exact
/// reverse order. No register constants here.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FrlStep {
    StreamEncoder,
    LinkEncoder,
    Phy,
    Train,
    VideoAudio,
}

pub const FRL_BRINGUP: [FrlStep; 5] = [
    FrlStep::StreamEncoder,
    FrlStep::LinkEncoder,
    FrlStep::Phy,
    FrlStep::Train,
    FrlStep::VideoAudio,
];

/// Rollback for a failure at `failed`: completed steps in
/// reverse, as a prefix of the returned array plus its length.
pub const fn frl_rollback(failed: FrlStep) -> ([FrlStep; 5], usize) {
    let mut out = [FrlStep::StreamEncoder; 5];
    let mut n = 0;
    let mut i = 0;
    while i < FRL_BRINGUP.len() {
        if FRL_BRINGUP[i] as u8 == failed as u8 {
            break;
        }
        i += 1;
    }
    while i > 0 {
        i -= 1;
        out[n] = FRL_BRINGUP[i];
        n += 1;
    }
    (out, n)
}

/// Next training rate after a failure at SCDC code `rate`
/// (1..=6): one code down, `None` at the floor -- the caller
/// keeps the TMDS ceiling instead of training forever.
pub const fn frl_fallback_rate(rate: u8) -> Option<u8> {
    if rate > 1 && rate <= 6 {
        Some(rate - 1)
    } else {
        None
    }
}

/// A session may start only when admission admits above-TMDS
/// and the decided rate is a real FRL code.
pub const fn frl_session_admissible(facts: FrlPhaseFacts, rate: u8) -> bool {
    matches!(frl_admission(facts), FrlAdmission::AdmitAboveTmds) && rate >= 1 && rate <= 6
}

#[cfg(test)]
mod frl_session_tests {
    use super::*;
    #[test]
    fn rollback_reverse_and_fallback_floor() {
        let (steps, n) = frl_rollback(FrlStep::Train);
        assert_eq!(
            &steps[..n],
            &[FrlStep::Phy, FrlStep::LinkEncoder, FrlStep::StreamEncoder]
        );
        assert_eq!(frl_fallback_rate(6), Some(5));
        assert_eq!(frl_fallback_rate(1), None);
        assert_eq!(frl_fallback_rate(0), None);
        let full = FrlPhaseFacts {
            stream_encoder_grounded: true,
            link_encoder_grounded: true,
            phy_grounded: true,
            dsc_audio_modeset_wired: true,
            encoder_caps_read: true,
        };
        assert!(frl_session_admissible(full, 4));
        assert!(!frl_session_admissible(FrlPhaseFacts::default(), 4));
    }
}
