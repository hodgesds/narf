// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! VC4/HVS/HDMI programme gate (Pi 4, #3681).
//!
//! Census at main 8effb723: no VC4 driver exists — no HVS, no
//! pixelvalve, no BCM2711 HDMI encoder, no V3D, no EDID/DDC, no
//! DRM KMS for the Pi pipeline. Display is firmware framebuffer
//! (mailbox allocation / simple-framebuffer DT consumer) →
//! generic scanout → simpledrm, exactly as `bcm2708_fb` was
//! pre-VC4 on Linux. Landed since the census that VC4 consumes:
//! CPRMAN + firmware clocks, mailbox power domains, DMA, I2S/PWM.
//!
//! This module is the sequencing/admission decision for the
//! programme, in the order the scoping refresh recorded: generic
//! power-domain framework first (HVS/HDMI/V3D are its consumers,
//! never powered ad hoc from a GPU driver), then HVS5 display
//! list + pixelvalve, HDMI encoder/connector + EDID/DDC, DRM KMS
//! with sysfb aperture hand-over, V3D as a separate programme.
//! No register constants are invented; a phase is admitted only
//! when its grounding flag is supplied by the lane that verified
//! it against Linux `drivers/gpu/drm/vc4/` / hardware docs.

/// Programme phases in dependency order.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Vc4Phase {
    GenpdFramework,
    HvsPixelvalve,
    HdmiEdid,
    DrmKmsHandover,
    V3dRender,
}

/// Grounding/completion facts supplied by implementing lanes.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Vc4Facts {
    pub genpd_framework: bool,
    pub hvs_display_list: bool,
    pub pixelvalve: bool,
    pub hdmi_encoder: bool,
    pub edid_ddc: bool,
    pub kms_registration: bool,
    pub sysfb_handover: bool,
    pub v3d_mmu: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Vc4Verdict {
    Admit,
    /// An earlier phase in the order is incomplete.
    RefusePrerequisite(Vc4Phase),
    /// This phase's own grounding is not yet verified.
    RefuseUngrounded(Vc4Phase),
}

const fn phase_done(phase: Vc4Phase, f: Vc4Facts) -> bool {
    match phase {
        Vc4Phase::GenpdFramework => f.genpd_framework,
        Vc4Phase::HvsPixelvalve => f.hvs_display_list && f.pixelvalve,
        Vc4Phase::HdmiEdid => f.hdmi_encoder && f.edid_ddc,
        Vc4Phase::DrmKmsHandover => f.kms_registration && f.sysfb_handover,
        Vc4Phase::V3dRender => f.v3d_mmu,
    }
}

const ORDER: [Vc4Phase; 5] = [
    Vc4Phase::GenpdFramework,
    Vc4Phase::HvsPixelvalve,
    Vc4Phase::HdmiEdid,
    Vc4Phase::DrmKmsHandover,
    Vc4Phase::V3dRender,
];

/// Admit work on `phase` only when every earlier phase is done
/// and the phase's own grounding is verified. V3D additionally
/// requires the KMS phase (its render node shares the display
/// power/clock domains), per the programme sketch.
pub const fn vc4_phase_verdict(phase: Vc4Phase, facts: Vc4Facts) -> Vc4Verdict {
    let mut i = 0;
    while i < ORDER.len() {
        if ORDER[i] as u8 == phase as u8 {
            break;
        }
        if !phase_done(ORDER[i], facts) {
            return Vc4Verdict::RefusePrerequisite(ORDER[i]);
        }
        i += 1;
    }
    if !phase_done(phase, facts) {
        // Work may start only with grounding; report ungrounded
        // rather than admitting a register-inventing lane.
        return Vc4Verdict::RefuseUngrounded(phase);
    }
    Vc4Verdict::Admit
}

/// Which display path owns scanout today: firmware FB until the
/// KMS hand-over phase completes; never both (aperture hand-over
/// removes simpledrm before VC4 KMS registers).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PiDisplayPath {
    FirmwareFramebuffer,
    Vc4Kms,
}

pub const fn pi_display_path(facts: Vc4Facts) -> PiDisplayPath {
    if phase_done(Vc4Phase::DrmKmsHandover, facts)
        && phase_done(Vc4Phase::HvsPixelvalve, facts)
        && phase_done(Vc4Phase::HdmiEdid, facts)
    {
        PiDisplayPath::Vc4Kms
    } else {
        PiDisplayPath::FirmwareFramebuffer
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn order_and_firmware_path() {
        let none = Vc4Facts::default();
        assert_eq!(
            vc4_phase_verdict(Vc4Phase::HvsPixelvalve, none),
            Vc4Verdict::RefusePrerequisite(Vc4Phase::GenpdFramework)
        );
        assert_eq!(pi_display_path(none), PiDisplayPath::FirmwareFramebuffer);
        let genpd = Vc4Facts {
            genpd_framework: true,
            ..none
        };
        assert_eq!(
            vc4_phase_verdict(Vc4Phase::HvsPixelvalve, genpd),
            Vc4Verdict::RefuseUngrounded(Vc4Phase::HvsPixelvalve)
        );
        let full = Vc4Facts {
            genpd_framework: true,
            hvs_display_list: true,
            pixelvalve: true,
            hdmi_encoder: true,
            edid_ddc: true,
            kms_registration: true,
            sysfb_handover: true,
            v3d_mmu: false,
        };
        assert_eq!(pi_display_path(full), PiDisplayPath::Vc4Kms);
        assert_eq!(
            vc4_phase_verdict(Vc4Phase::V3dRender, full),
            Vc4Verdict::RefuseUngrounded(Vc4Phase::V3dRender)
        );
    }
}

/// Display-list budget allocation (#3681 HVS phase): each HVS
/// channel owns a fixed display-list word budget supplied by
/// the grounding lane (the layout itself is not modelled
/// here); plane entries reserve words against it and a commit
/// that overruns is refused whole, never partially written.
/// Freeing a plane returns exactly its reservation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DlistBudget {
    pub total_words: u32,
    pub used_words: u32,
}

impl DlistBudget {
    pub const fn new(total_words: u32) -> Self {
        Self {
            total_words,
            used_words: 0,
        }
    }
    pub fn reserve(&mut self, words: u32) -> bool {
        if words == 0 || self.used_words.saturating_add(words) > self.total_words {
            return false;
        }
        self.used_words += words;
        true
    }
    pub fn release(&mut self, words: u32) {
        self.used_words = self.used_words.saturating_sub(words);
    }
    pub const fn free_words(&self) -> u32 {
        self.total_words - self.used_words
    }
}

/// Sysfb hand-over sequencing (#3681 KMS phase): simpledrm is
/// removed before VC4 KMS registers, and a failed KMS
/// registration restores simpledrm -- scanout is never owned
/// by both and never by neither after a failed hand-over.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HandoverStep {
    RemoveSimpledrm,
    RegisterVc4Kms,
    RestoreSimpledrm,
}

pub const fn handover_plan(kms_registration_succeeds: bool) -> ([HandoverStep; 3], usize) {
    if kms_registration_succeeds {
        (
            [
                HandoverStep::RemoveSimpledrm,
                HandoverStep::RegisterVc4Kms,
                HandoverStep::RestoreSimpledrm,
            ],
            2,
        )
    } else {
        (
            [
                HandoverStep::RemoveSimpledrm,
                HandoverStep::RegisterVc4Kms,
                HandoverStep::RestoreSimpledrm,
            ],
            3,
        )
    }
}

#[cfg(test)]
mod vc4_budget_tests {
    use super::*;
    #[test]
    fn budget_refuses_overrun_whole() {
        let mut b = DlistBudget::new(100);
        assert!(b.reserve(60));
        assert!(!b.reserve(41));
        assert_eq!(b.free_words(), 40);
        b.release(60);
        assert!(b.reserve(100));
        let (_, n) = handover_plan(true);
        assert_eq!(n, 2);
        let (steps, n) = handover_plan(false);
        assert_eq!(steps[n - 1], HandoverStep::RestoreSimpledrm);
    }
}
