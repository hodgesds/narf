// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! HD Audio controller/codec wire codec, compiled in both builds.
//!
//! Slices 1–2 of the HDA body port onto the sound KABI (#3963):
//! the register map, GCAP decode, verb encoding, stream-descriptor
//! geometry and CORB/RIRB ring cursors the built-in driver
//! (`crate::hda`) and the future `hda.ko` body must agree on
//! byte-for-byte, extracted pure and allocation-free. The PCM+mixer
//! KABI (#3962) has merged; the body itself (BAR map, CORB/RIRB DMA
//! alloc on probe, codec walk, PCM streams over
//! `narf_snd_card_register`) is the remaining slice — registering a
//! card no body answers would publish a dead card, so the module
//! probe stays `-ENOSYS` until it lands.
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

/// Shadow cursors for the 256-entry CORB/RIRB command rings
/// (§3.3.21–§3.3.34), shared by the built-in driver and the future
/// `hda.ko` body so the two cannot drift on ring arithmetic.
///
/// Pure state, no allocation: the DMA buffers are owned by the
/// caller and allocated only on probe/bind, never at init. A ring
/// restart (probe, resume, timeout recovery) resets both cursors
/// with the hardware pointers and bumps a monotonic generation, so
/// a lease minted against the pre-restart rings can be refused
/// instead of walking stale RIRB slots and taking the first reply
/// whose codec address matches — the fleet's generation-identity
/// answer to the flag-only-stop defect class.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct CommandRings {
    corb_wp: u16,
    rirb_rp: u16,
    generation: u64,
}

impl Default for CommandRings {
    fn default() -> Self {
        Self {
            corb_wp: 0,
            rirb_rp: 0,
            generation: 1,
        }
    }
}

/// Ring index mask: 256 entries in both rings.
const RING_MASK: u16 = (CORB_ENTRIES - 1) as u16;

impl CommandRings {
    /// The current ring generation; a command lease captures it and
    /// compares with [`Self::is_current`] before trusting a reply.
    pub fn generation(&self) -> u64 {
        self.generation
    }

    pub fn is_current(&self, generation: u64) -> bool {
        generation == self.generation
    }

    /// Restart both cursors with the hardware pointers and mint a
    /// fresh generation. Returns the new generation.
    pub fn restart(&mut self) -> u64 {
        self.corb_wp = 0;
        self.rirb_rp = 0;
        self.generation = self.generation.wrapping_add(1).max(1);
        self.generation
    }

    /// The next CORB slot to post into, or `None` when the ring is
    /// full (`next == CORBRP`: one slot always stays empty so full
    /// and empty are distinguishable). Does not advance; call
    /// [`Self::commit_corb`] after the slot is written and fenced,
    /// before publishing it in CORBWP.
    pub fn next_corb_slot(&self, corb_rp: u16) -> Option<u16> {
        let next = (self.corb_wp + 1) & RING_MASK;
        (next != corb_rp & RING_MASK).then_some(next)
    }

    pub fn commit_corb(&mut self, slot: u16) {
        self.corb_wp = slot & RING_MASK;
    }

    /// Advance the RIRB read cursor toward the hardware write
    /// pointer `rirb_wp`, returning the slot to consume, or `None`
    /// when caught up. Callers loop until `None` (or a reply).
    pub fn next_rirb_slot(&mut self, rirb_wp: u16) -> Option<u16> {
        if self.rirb_rp == rirb_wp & RING_MASK {
            return None;
        }
        self.rirb_rp = (self.rirb_rp + 1) & RING_MASK;
        Some(self.rirb_rp)
    }
}

/// One consumed RIRB entry, classified for a command waiting on
/// codec address `cad` (§3.3.34: response, then codec address in
/// the low nibble of the extra word, unsolicited flag at bit 4).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum RirbEntry {
    /// Unsolicited response (jack event): never a command reply.
    Unsolicited(u32),
    /// Solicited reply from the awaited codec.
    Reply(u32),
    /// Solicited reply from another codec: consume and keep
    /// scanning; it is not this command's response.
    OtherCodec(u32),
}

pub fn classify_rirb(value: u32, extra: u32, cad: u8) -> RirbEntry {
    if extra & RIRB_EX_UNSOL != 0 {
        RirbEntry::Unsolicited(value)
    } else if extra as u8 & 15 == cad {
        RirbEntry::Reply(value)
    } else {
        RirbEntry::OtherCodec(value)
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

    #[test]
    fn command_rings() {
        let mut rings = CommandRings::default();
        let gen = rings.generation();
        // CORB: posts advance from slot 1; full when next == CORBRP.
        assert_eq!(rings.next_corb_slot(0), Some(1));
        rings.commit_corb(1);
        assert_eq!(rings.next_corb_slot(2), None);
        assert_eq!(rings.next_corb_slot(0), Some(2));
        // Wrap: committing 255 makes the next slot 0.
        rings.commit_corb(255);
        assert_eq!(rings.next_corb_slot(1), Some(0));
        // RIRB: advance toward WP, stop when caught up, wrap too.
        assert_eq!(rings.next_rirb_slot(0), None);
        assert_eq!(rings.next_rirb_slot(2), Some(1));
        assert_eq!(rings.next_rirb_slot(2), Some(2));
        assert_eq!(rings.next_rirb_slot(2), None);
        // Restart resets cursors and stales the old generation.
        let gen2 = rings.restart();
        assert_ne!(gen, gen2);
        assert!(!rings.is_current(gen));
        assert!(rings.is_current(gen2));
        assert_eq!(rings.next_corb_slot(0), Some(1));
        assert_eq!(rings.next_rirb_slot(0), None);
    }

    #[test]
    fn rirb_classify() {
        assert_eq!(classify_rirb(7, 0, 0), RirbEntry::Reply(7));
        assert_eq!(classify_rirb(7, 1, 0), RirbEntry::OtherCodec(7));
        assert_eq!(
            classify_rirb(7, RIRB_EX_UNSOL, 0),
            RirbEntry::Unsolicited(7)
        );
        // Unsolicited wins even when the codec address matches.
        assert_eq!(
            classify_rirb(7, RIRB_EX_UNSOL | 2, 2),
            RirbEntry::Unsolicited(7)
        );
    }
}
