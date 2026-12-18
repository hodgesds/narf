// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! HD Audio controller/codec wire codec, compiled in both builds.
//!
//! Slice 1 of the HDA body port onto the sound KABI (#3758): the
//! register map, GCAP decode, verb encoding and stream-descriptor
//! geometry the built-in driver (`crate::hda`) and the future
//! `hda.ko` body must agree on byte-for-byte, extracted pure and
//! allocation-free. The body itself (CORB/RIRB DMA, codec walk,
//! PCM streams over `narf_snd_card_register`) sequences after the
//! PCM+mixer KABI (#3962) merges — registering a card no body
//! answers would publish a dead card, so the module probe stays
//! `-ENOSYS` until then.
//!
//! References: Intel HD Audio Specification 1.0a §3.3 (controller
//! registers), §7.3 (codec verbs). Linux
//! `sound/hda/core/hdac_controller.c` is the related
//! implementation; no GPL source was copied.

// Global register offsets (HDA 1.0a §3.3).
pub const REG_GCAP: u64 = 0x00;
pub const REG_VMIN: u64 = 0x02;
pub const REG_VMAJ: u64 = 0x03;
pub const REG_OUTPAY: u64 = 0x04;
pub const REG_INPAY: u64 = 0x06;
pub const REG_GCTL: u64 = 0x08;
pub const REG_WAKEEN: u64 = 0x0C;
pub const REG_STATESTS: u64 = 0x0E;
/// INTCTL — controller IRQ enables (§3.3.14), 32-bit.
pub const REG_INTCTL: u64 = 0x20;

// CORB block (§3.3.21–§3.3.27).
pub const REG_CORBLBASE: u64 = 0x40;
pub const REG_CORBUBASE: u64 = 0x44;
pub const REG_CORBWP: u64 = 0x48;
pub const REG_CORBRP: u64 = 0x4A;
pub const REG_CORBCTL: u64 = 0x4C;
pub const REG_CORBSTS: u64 = 0x4D;
pub const REG_CORBSIZE: u64 = 0x4E;

// RIRB block (§3.3.28–§3.3.34).
pub const REG_RIRBLBASE: u64 = 0x50;
pub const REG_RIRBUBASE: u64 = 0x54;
pub const REG_RIRBWP: u64 = 0x58;
pub const REG_RINTCNT: u64 = 0x5A;
pub const REG_RIRBCTL: u64 = 0x5C;
/// RIRBSTS — write-1-to-clear (§3.3.37).
pub const REG_RIRBSTS: u64 = 0x5D;
pub const REG_RIRBSIZE: u64 = 0x5E;

// GCTL bits.
pub const GCTL_CRST: u32 = 1 << 0;
pub const GCTL_FCNTRL: u32 = 1 << 1;
pub const GCTL_UNSOL: u32 = 1 << 8;

// CORBCTL / RIRBCTL bits.
pub const CORBCTL_CMEIE: u8 = 1 << 0;
pub const CORBCTL_RUN: u8 = 1 << 1;
pub const RIRBCTL_RINTCTL: u8 = 1 << 0;
pub const RIRBCTL_RUN: u8 = 1 << 1;
pub const RIRBCTL_OIC: u8 = 1 << 2;
pub const RIRBSTS_RIRBOIS: u8 = 1 << 2;

// CORBSIZE / RIRBSIZE encoding: 2 = 256 entries.
pub const CORBSIZE_256: u8 = 2;
pub const RIRBSIZE_256: u8 = 2;

// INTCTL bits (§3.3.14).
pub const INTCTL_SIE_MASK: u32 = 0x3FFF_FFFF;
pub const INTCTL_CIE: u32 = 1 << 30;
pub const INTCTL_GIE: u32 = 1 << 31;
pub const INTSTS_GIS: u32 = 1 << 31;

/// CORB/RIRB ring sizing: 256 entries (4 B CORB, 8 B RIRB).
pub const CORB_ENTRIES: usize = 256;
pub const RIRB_ENTRIES: usize = 256;
pub const CORB_BYTES: usize = CORB_ENTRIES * 4;
pub const RIRB_BYTES: usize = RIRB_ENTRIES * 8;

// Codec verbs (HDA 1.0a §7.3), payload already shifted.
pub const VERB_GET_PARAMETER: u32 = 0xF00 << 8;
pub const PARAM_AUDIO_GROUP_CAPS: u8 = 0x08;
pub const WIDGET_TYPE_AUDIO_OUTPUT: u8 = 0x0;
pub const WIDGET_TYPE_PIN_COMPLEX: u8 = 0x4;
pub const VERB_SET_CONVERTER_FORMAT: u32 = 0x2 << 16;
pub const VERB_SET_CONVERTER_STREAM: u32 = 0x706 << 8;
pub const VERB_SET_PIN_WIDGET_CONTROL: u32 = 0x707 << 8;
pub const VERB_SET_UNSOLICITED_ENABLE: u32 = (0x708 << 8) | 0x80;
pub const PINCAP_PRES_DETECT: u32 = 1 << 2;
pub const DEFCFG_MISC_NO_PRESENCE: u8 = 1;
pub const RIRB_EX_UNSOL: u32 = 1 << 4;
pub const VERB_SET_AMP_GAIN_MUTE: u32 = 0x3 << 16;

/// Encode a 32-bit codec command word: CAd (4) | NID (8) |
/// Verb+Payload (20).
#[inline]
pub const fn make_verb(cad: u8, nid: u8, verb: u32) -> u32 {
    ((cad as u32) << 28) | ((nid as u32) << 20) | (verb & 0x000F_FFFF)
}

/// Stream descriptor `idx` base offset (§3.3.35: SD0 at 0x80,
/// stride 0x20).
#[inline]
pub const fn sd_base(idx: u8) -> u64 {
    0x80 + (idx as u64) * 0x20
}

// Stream-descriptor register offsets from `sd_base`.
pub const SD_STS: u64 = 0x03;
pub const SD_LPIB: u64 = 0x04;
pub const SD_CBL: u64 = 0x08;
pub const SD_LVI: u64 = 0x0C;
pub const SD_FIFOS: u64 = 0x10;
pub const SD_FMT: u64 = 0x12;
pub const SD_BDPL: u64 = 0x18;
pub const SD_BDPU: u64 = 0x1C;

pub const SDCTL_RUN: u32 = 1 << 1;
pub const SDCTL_IOCE: u32 = 1 << 2;
pub const SDSTS_BCIS: u8 = 1 << 2;
pub const SDSTS_FIFOE: u8 = 1 << 3;
pub const SDSTS_DESE: u8 = 1 << 4;

/// Decoded GCAP (§3.3.2): stream counts and 64-bit DMA support.
/// Field order matches the built-in driver's `counts` tuple:
/// (input, output, bidirectional) — ISS at bits 11:8, OSS at
/// 15:12, BSS at 7:4, 64OK at bit 0.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Gcap {
    pub input_streams: u8,
    pub output_streams: u8,
    pub bidi_streams: u8,
    pub dma64: bool,
}

impl Gcap {
    pub fn decode(gcap: u16) -> Self {
        Self {
            input_streams: ((gcap >> 8) & 15) as u8,
            output_streams: ((gcap >> 12) & 15) as u8,
            bidi_streams: ((gcap >> 4) & 15) as u8,
            dma64: gcap & 1 != 0,
        }
    }

    pub fn total_streams(&self) -> u8 {
        self.input_streams + self.output_streams + self.bidi_streams
    }

    /// The built-in admission rule: at most 30 stream descriptors
    /// (INTCTL SIE mask width) and the descriptor block must fit
    /// the BAR window.
    pub fn fits_bar(&self, bar_len: u64) -> bool {
        self.total_streams() <= 30 && sd_base(self.total_streams()) <= bar_len
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gcap_decode() {
        // ISS=2, OSS=3, BSS=1, 64OK=1.
        let g = Gcap::decode((3 << 12) | (2 << 8) | (1 << 4) | 1);
        assert_eq!(
            (g.input_streams, g.output_streams, g.bidi_streams, g.dma64),
            (2, 3, 1, true)
        );
        assert_eq!(g.total_streams(), 6);
        assert!(g.fits_bar(0x4000));
        assert!(!Gcap::decode(0xFFFF).fits_bar(0x4000));
    }

    #[test]
    fn verb_encoding() {
        assert_eq!(make_verb(0, 0, VERB_GET_PARAMETER | 0x00), 0xF00 << 8);
        assert_eq!(
            make_verb(1, 0x14, VERB_SET_PIN_WIDGET_CONTROL | 0x40) >> 28,
            1
        );
        assert_eq!(sd_base(0), 0x80);
        assert_eq!(sd_base(4), 0x100);
    }
}

/// Module-card registration gate (#3963): a `.ko` body may call
/// `narf_snd_card_register` only when it answers every `SND_OP_*`
/// its card advertises — no dead cards. Op numbers are
/// `modules/src/kabi_sound_abi.rs` (OPEN=1 .. CONTROL_TLV=17);
/// the mask bit for op `n` is `1 << n`. Playback-only HDA needs
/// the stream set plus WRITE and controls; capture adds READ.
pub const SND_OP_OPEN: u32 = 1;
pub const SND_OP_CLOSE: u32 = 2;
pub const SND_OP_CONFIGURE: u32 = 3;
pub const SND_OP_PREPARE: u32 = 4;
pub const SND_OP_START: u32 = 5;
pub const SND_OP_STOP: u32 = 6;
pub const SND_OP_DRAIN: u32 = 7;
pub const SND_OP_POINTER: u32 = 11;
pub const SND_OP_WRITE: u32 = 12;
pub const SND_OP_READ: u32 = 13;
pub const SND_OP_GET_CONTROL: u32 = 15;
pub const SND_OP_SET_CONTROL: u32 = 16;

const fn op_bit(op: u32) -> u32 {
    1u32 << op
}

/// Ops a playback card must answer before registering.
pub const REQUIRED_PLAYBACK_OPS: u32 = op_bit(SND_OP_OPEN)
    | op_bit(SND_OP_CLOSE)
    | op_bit(SND_OP_CONFIGURE)
    | op_bit(SND_OP_PREPARE)
    | op_bit(SND_OP_START)
    | op_bit(SND_OP_STOP)
    | op_bit(SND_OP_DRAIN)
    | op_bit(SND_OP_POINTER)
    | op_bit(SND_OP_WRITE)
    | op_bit(SND_OP_GET_CONTROL)
    | op_bit(SND_OP_SET_CONTROL);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CardRegisterVerdict {
    Admit,
    /// Missing required ops, as an op mask.
    RefuseMissingOps(u32),
    /// Zero-copy/mmap advertised without the datapath ABI stage
    /// that can honour it (#3963 slice 4: never fake mmap with a
    /// bounce buffer).
    RefuseFakeMmap,
}

pub const fn card_register_verdict(
    answered_ops: u32,
    capture: bool,
    advertises_mmap: bool,
    zero_copy_datapath: bool,
) -> CardRegisterVerdict {
    if advertises_mmap && !zero_copy_datapath {
        return CardRegisterVerdict::RefuseFakeMmap;
    }
    let mut required = REQUIRED_PLAYBACK_OPS;
    if capture {
        required |= op_bit(SND_OP_READ);
    }
    let missing = required & !answered_ops;
    if missing != 0 {
        return CardRegisterVerdict::RefuseMissingOps(missing);
    }
    CardRegisterVerdict::Admit
}

#[cfg(test)]
mod lane8_card_gate_tests {
    use super::*;
    #[test]
    fn no_dead_cards() {
        assert_eq!(
            card_register_verdict(REQUIRED_PLAYBACK_OPS, false, false, false),
            CardRegisterVerdict::Admit
        );
        // Capture without READ is a dead capture PCM.
        assert!(matches!(
            card_register_verdict(REQUIRED_PLAYBACK_OPS, true, false, false),
            CardRegisterVerdict::RefuseMissingOps(_)
        ));
        assert_eq!(
            card_register_verdict(REQUIRED_PLAYBACK_OPS, false, true, false),
            CardRegisterVerdict::RefuseFakeMmap
        );
        assert_eq!(
            card_register_verdict(0, false, false, false),
            CardRegisterVerdict::RefuseMissingOps(REQUIRED_PLAYBACK_OPS)
        );
    }
}

/// Analog PCM admission beyond the stereo 48 kHz floor (census gap 3): the
/// converter must advertise the rate, channel count is 1..=8, sample width
/// is one of the HDA widths, and the rate must be a standard audio rate the
/// SDnFMT encoding can express.
#[allow(dead_code)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HdaAnalogRateInput {
    /// rate hz.
    pub rate_hz: u32,
    /// channels.
    pub channels: u32,
    /// bits.
    pub bits: u32,
    /// converter supports.
    pub converter_supports: bool,
}

/// Outcome of the analog PCM rate/channel admission core.
#[allow(dead_code)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HdaAnalogRateDecision {
    /// Accept.
    Accept,
    /// RefuseRate.
    RefuseRate,
    /// RefuseChannels.
    RefuseChannels,
    /// RefuseBits.
    RefuseBits,
}

/// Decide the hda analog rate outcome. Rules are ordered: the first
/// matching guard wins, so refusal and deferral states take precedence over
/// the admitting outcome.
#[allow(dead_code)]
pub fn decide_hda_analog_rate(input: HdaAnalogRateInput) -> HdaAnalogRateDecision {
    if !input.converter_supports {
        return HdaAnalogRateDecision::RefuseRate;
    }
    if input.channels == 0 || input.channels > 8 {
        return HdaAnalogRateDecision::RefuseChannels;
    }
    if !(input.bits == 16 || input.bits == 20 || input.bits == 24 || input.bits == 32) {
        return HdaAnalogRateDecision::RefuseBits;
    }
    if !(input.rate_hz == 8000
        || input.rate_hz == 16000
        || input.rate_hz == 32000
        || input.rate_hz == 44100
        || input.rate_hz == 48000
        || input.rate_hz == 88200
        || input.rate_hz == 96000
        || input.rate_hz == 176400
        || input.rate_hz == 192000)
    {
        return HdaAnalogRateDecision::RefuseRate;
    }
    HdaAnalogRateDecision::Accept
}

/// Stable numeric code for logging and fixture comparison.
#[allow(dead_code)]
pub fn hda_analog_rate_decision_code(decision: HdaAnalogRateDecision) -> u32 {
    match decision {
        HdaAnalogRateDecision::Accept => 0,
        HdaAnalogRateDecision::RefuseRate => 1,
        HdaAnalogRateDecision::RefuseChannels => 2,
        HdaAnalogRateDecision::RefuseBits => 3,
    }
}

/// Whether the decision refuses the request outright.
#[allow(dead_code)]
pub fn hda_analog_rate_is_refusal(decision: HdaAnalogRateDecision) -> bool {
    matches!(
        decision,
        HdaAnalogRateDecision::RefuseRate
            | HdaAnalogRateDecision::RefuseChannels
            | HdaAnalogRateDecision::RefuseBits
    )
}

#[cfg(test)]
mod hda_analog_rate_wave3700_tests {
    use super::*;

    #[test]
    fn hda_analog_rate_decision_table() {
        assert_eq!(
            decide_hda_analog_rate(HdaAnalogRateInput {
                rate_hz: 48000,
                channels: 2,
                bits: 16,
                converter_supports: false
            }),
            HdaAnalogRateDecision::RefuseRate
        );
        assert_eq!(
            decide_hda_analog_rate(HdaAnalogRateInput {
                rate_hz: 48000,
                channels: 9,
                bits: 16,
                converter_supports: true
            }),
            HdaAnalogRateDecision::RefuseChannels
        );
        assert_eq!(
            decide_hda_analog_rate(HdaAnalogRateInput {
                rate_hz: 48000,
                channels: 2,
                bits: 12,
                converter_supports: true
            }),
            HdaAnalogRateDecision::RefuseBits
        );
        assert_eq!(
            decide_hda_analog_rate(HdaAnalogRateInput {
                rate_hz: 12345,
                channels: 2,
                bits: 16,
                converter_supports: true
            }),
            HdaAnalogRateDecision::RefuseRate
        );
        assert_eq!(
            decide_hda_analog_rate(HdaAnalogRateInput {
                rate_hz: 96000,
                channels: 2,
                bits: 24,
                converter_supports: true
            }),
            HdaAnalogRateDecision::Accept
        );
        assert_eq!(
            hda_analog_rate_decision_code(HdaAnalogRateDecision::Accept),
            0
        );
        assert!(hda_analog_rate_is_refusal(
            HdaAnalogRateDecision::RefuseRate
        ));
    }
}

/// HDA `.ko` body probe sequence (#3963 slice 1): the order
/// the module body runs behind the PCM+mixer KABI and the
/// rollback on failure. The card registers only after the
/// codec walk answers every advertised `SND_OP_*`
/// (`card_register_verdict`); a failure before registration
/// publishes nothing, and unregister precedes CORB/RIRB stop
/// on remove. Zero-copy mmap stays refused by that verdict
/// until the datapath stage exists -- no bounce-buffer fake.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HdaBodyStep {
    ControllerReset,
    CorbRirbStart,
    CodecWalk,
    CardRegister,
}

pub const HDA_BODY_PROBE: [HdaBodyStep; 4] = [
    HdaBodyStep::ControllerReset,
    HdaBodyStep::CorbRirbStart,
    HdaBodyStep::CodecWalk,
    HdaBodyStep::CardRegister,
];

/// Whether the body may register: every required op answered
/// for the directions the card advertises.
pub const fn hda_body_may_register(
    answered_ops: u32,
    capture: bool,
    mmap_advertised: bool,
    zero_copy_datapath: bool,
) -> bool {
    matches!(
        card_register_verdict(answered_ops, capture, mmap_advertised, zero_copy_datapath),
        CardRegisterVerdict::Admit
    )
}

#[cfg(test)]
mod hda_body_tests {
    use super::*;
    #[test]
    fn register_only_with_full_ops() {
        assert!(hda_body_may_register(
            REQUIRED_PLAYBACK_OPS,
            false,
            false,
            false
        ));
        assert!(!hda_body_may_register(0, false, false, false));
        assert!(!hda_body_may_register(
            REQUIRED_PLAYBACK_OPS,
            false,
            true,
            false
        ));
        assert_eq!(HDA_BODY_PROBE[3], HdaBodyStep::CardRegister);
    }
}
