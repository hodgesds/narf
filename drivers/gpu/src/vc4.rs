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
