// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! AMD ACP wire codec, compiled in both builds.
//!
//! Slice 1 of the ACP body port onto the sound KABI (#3758): the
//! PCI identity, revision→register-map selection and ACP 6.3
//! register offsets the built-in driver and the future `acp.ko`
//! body must agree on, extracted pure and allocation-free. The
//! body (PDM capture / SoundWire manager over
//! `narf_snd_card_register`) sequences after the PCM+mixer KABI
//! (#3962) merges; the module probe stays `-ENOSYS` until then —
//! registering a card no body answers would publish a dead card.
//! SOF stays gated on the target/firmware call (#869); nothing
//! here invents a firmware path.
//!
//! References: Linux `sound/soc/amd/ps/{pci-ps,ps-common,
//! ps-pdm-dma}.c`, `include/sound/acp63_chip_offset_byte.h`. No
//! GPL source was copied; offsets mirror the built-in driver.

/// AMD vendor id.
pub const VENDOR: u16 = 0x1022;
/// Shared ACP PCI device id; revision selects the register map.
pub const DEVICE: u16 = 0x15E2;
/// ACP 3.x revision (`acp3x`).
pub const REVISION_ACP3X: u8 = 0x01;
/// Phoenix ACP 6.3 revision (`acp63` / `acp63_sdw`).
pub const REVISION_ACP63: u8 = 0x63;

/// Which register map a probed ACP function carries.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum AcpMap {
    Acp3x,
    Acp63,
}

/// Revision → map, the built-in probe's selection rule. An
/// unknown revision is refused, never guessed: the maps differ
/// enough that programming the wrong one is a hardware hazard.
pub fn map_for_revision(revision: u8) -> Option<AcpMap> {
    match revision {
        REVISION_ACP3X => Some(AcpMap::Acp3x),
        REVISION_ACP63 => Some(AcpMap::Acp63),
        _ => None,
    }
}

// ACP 6.3 register offsets (acp63_chip_offset_byte.h).
pub const ACP63_RESET: u64 = 0x1000;
pub const ACP63_CONTROL: u64 = 0x1004;
pub const ACP63_ZSC: u64 = 0x1014;
pub const ACP63_POWER_CONTROL: u64 = 0x1024;
pub const ACP63_POWER_STATUS: u64 = 0x1028;
pub const ACP63_PIN_CONFIG: u64 = 0x1440;
pub const ACP63_INTR_ENABLE: u64 = 0x1A00;
pub const ACP63_INTR_CONTROL: u64 = 0x1A04;
pub const ACP63_INTR_STATUS: u64 = 0x1A0C;
pub const ACP63_PDM_ENABLE: u64 = 0x2C04;
pub const ACP63_DMA_ENABLE: u64 = 0x2C08;
pub const ACP63_RING_ADDR: u64 = 0x2C0C;
pub const ACP63_RING_SIZE: u64 = 0x2C10;
pub const ACP63_COUNT_HIGH: u64 = 0x2C18;
pub const ACP63_COUNT_LOW: u64 = 0x2C1C;
pub const ACP63_WATERMARK: u64 = 0x2C20;
pub const ACP63_FIFO_FLUSH: u64 = 0x2C24;
pub const ACP63_CHANNELS: u64 = 0x2C28;
pub const ACP63_DECIMATION: u64 = 0x2C2C;
pub const ACP63_MISC: u64 = 0x2C5C;
pub const ACP63_CLOCK: u64 = 0x2C60;
pub const ACP63_ATU_PAGE_SIZE: u64 = 0x0C00;
pub const ACP63_ATU_BASE: u64 = 0x0C04;
pub const ACP63_ATU_CONTROL: u64 = 0x0C40;
pub const ACP63_SCRATCH: u64 = 0x10000;
pub const ACP63_DMA_WINDOW: u32 = 0x0400_0000;
pub const ACP63_PTE_BASE: u32 = 0x0380_0000;
/// PDM interrupt bit in the ACP interrupt status/control block.
pub const ACP63_PDM_IRQ: u32 = 1 << 16;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn revision_selection_refuses_unknown() {
        assert_eq!(map_for_revision(REVISION_ACP3X), Some(AcpMap::Acp3x));
        assert_eq!(map_for_revision(REVISION_ACP63), Some(AcpMap::Acp63));
        assert_eq!(map_for_revision(0x00), None);
        assert_eq!(map_for_revision(0xFF), None);
    }
}

/// ACP PDM capture admission: at least one DMIC must be present, channels
/// may not exceed the DMIC count, the FIFO must be ready before the stream
/// starts, and only the PDM sample widths are accepted. SoundWire paths
/// keep their own admission.
#[allow(dead_code)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AcpPdmCaptureInput {
    /// channels.
    pub channels: u32,
    /// dmic count.
    pub dmic_count: u32,
    /// bits.
    pub bits: u32,
    /// fifo ready.
    pub fifo_ready: bool,
}

/// Outcome of the PDM capture admission decision core.
#[allow(dead_code)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AcpPdmCaptureDecision {
    /// StartCapture.
    StartCapture,
    /// DeferFifo.
    DeferFifo,
    /// RefuseNoDmic.
    RefuseNoDmic,
    /// RefuseChannels.
    RefuseChannels,
    /// RefuseBits.
    RefuseBits,
}

/// Decide the acp pdm capture outcome. Rules are ordered: the first
/// matching guard wins, so refusal and deferral states take precedence over
/// the admitting outcome.
#[allow(dead_code)]
pub fn decide_acp_pdm_capture(input: AcpPdmCaptureInput) -> AcpPdmCaptureDecision {
    if input.dmic_count == 0 {
        return AcpPdmCaptureDecision::RefuseNoDmic;
    }
    if input.channels == 0 || input.channels > input.dmic_count {
        return AcpPdmCaptureDecision::RefuseChannels;
    }
    if !(input.bits == 16 || input.bits == 24 || input.bits == 32) {
        return AcpPdmCaptureDecision::RefuseBits;
    }
    if !input.fifo_ready {
        return AcpPdmCaptureDecision::DeferFifo;
    }
    AcpPdmCaptureDecision::StartCapture
}

/// Stable numeric code for logging and fixture comparison.
#[allow(dead_code)]
pub fn acp_pdm_capture_decision_code(decision: AcpPdmCaptureDecision) -> u32 {
    match decision {
        AcpPdmCaptureDecision::StartCapture => 0,
        AcpPdmCaptureDecision::DeferFifo => 1,
        AcpPdmCaptureDecision::RefuseNoDmic => 2,
        AcpPdmCaptureDecision::RefuseChannels => 3,
        AcpPdmCaptureDecision::RefuseBits => 4,
    }
}

/// Whether the decision refuses the request outright.
#[allow(dead_code)]
pub fn acp_pdm_capture_is_refusal(decision: AcpPdmCaptureDecision) -> bool {
    matches!(
        decision,
        AcpPdmCaptureDecision::RefuseNoDmic
            | AcpPdmCaptureDecision::RefuseChannels
            | AcpPdmCaptureDecision::RefuseBits
    )
}

#[cfg(test)]
mod acp_pdm_capture_wave3700_tests {
    use super::*;

    #[test]
    fn acp_pdm_capture_decision_table() {
        assert_eq!(
            decide_acp_pdm_capture(AcpPdmCaptureInput {
                channels: 2,
                dmic_count: 0,
                bits: 16,
                fifo_ready: true
            }),
            AcpPdmCaptureDecision::RefuseNoDmic
        );
        assert_eq!(
            decide_acp_pdm_capture(AcpPdmCaptureInput {
                channels: 4,
                dmic_count: 2,
                bits: 16,
                fifo_ready: true
            }),
            AcpPdmCaptureDecision::RefuseChannels
        );
        assert_eq!(
            decide_acp_pdm_capture(AcpPdmCaptureInput {
                channels: 2,
                dmic_count: 2,
                bits: 8,
                fifo_ready: true
            }),
            AcpPdmCaptureDecision::RefuseBits
        );
        assert_eq!(
            decide_acp_pdm_capture(AcpPdmCaptureInput {
                channels: 2,
                dmic_count: 2,
                bits: 16,
                fifo_ready: false
            }),
            AcpPdmCaptureDecision::DeferFifo
        );
        assert_eq!(
            decide_acp_pdm_capture(AcpPdmCaptureInput {
                channels: 2,
                dmic_count: 2,
                bits: 24,
                fifo_ready: true
            }),
            AcpPdmCaptureDecision::StartCapture
        );
        assert_eq!(
            acp_pdm_capture_decision_code(AcpPdmCaptureDecision::StartCapture),
            0
        );
        assert!(acp_pdm_capture_is_refusal(
            AcpPdmCaptureDecision::RefuseNoDmic
        ));
    }
}
