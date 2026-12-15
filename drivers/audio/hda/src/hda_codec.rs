// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! HDA codec / widget enumeration — transport-neutral.
//!
//! ## Sources (public only)
//!
//! - **"High Definition Audio Specification"**, Revision 1.0a, June
//!   17 2010 — Intel. Public document.
//!   <https://www.intel.com/content/dam/www/public/us/en/documents/product-specifications/high-definition-audio-specification.pdf>
//!   - §7.3.3 — Codec Verbs (Get Parameter, Get/Set Connection List
//!     Entry, Get Configuration Default, Get/Set Pin Widget Control,
//!     Get/Set Amplifier Gain/Mute, Get/Set Power State).
//!   - §7.3.4 — Get Parameter responses (Vendor ID, Revision ID,
//!     Subordinate Node Count, Function Group Type, Audio Widget
//!     Capabilities, Pin Capabilities, Input/Output Amp Capabilities,
//!     Connection List Length).
//!
//! Linux behavioral references at b90c984d615e8ce2af96f5b1411a962d83fed2ad:
//! `sound/hda/core/device.c::snd_hdac_device_init` / `setup_fg_nodes`, and
//! `sound/hda/codecs/generic.c::{look_for_dac,try_assign_dacs,fill_and_eval_dacs}`.
//! The generic parser is Copyright (c) 2004 Takashi Iwai <tiwai@suse.de>,
//! GPL-2.0-or-later; the codec core reference is GPL-2.0-only.
//! This Rust implementation uses NARF's owned widget graph and verb transport.
//!
//! ## What this module is
//!
//! The bulk of `hda.rs` is the controller-side bring-up
//! that pumps verbs through CORB / RIRB MMIO. This module is its
//! *transport-neutral* sibling: given any closure that resolves a
//! 32-bit verb to a 32-bit response, [`enumerate`] returns a fully
//! decoded [`Codec`] with the widget graph, pin defaults, and amp
//! capabilities.
//!
//! Why split it out:
//!
//! - **Testability**: the decoder can be exercised against a static
//!   `(verb → response)` table, no MMIO needed.
//! - **Reuse**: a future Bluetooth-A2DP / virtio-snd / cloud-emulator
//!   path can drive the same enumerator without dragging in the
//!   Intel HDA controller.
//! - **Separation of policy**: `find_output_path` /
//!   `find_input_path` are pure functions over the parsed graph,
//!   making them straightforward to fuzz.

extern crate alloc;
use alloc::vec::Vec;

// ── Verb encoding (§7.3.1) ────────────────────────────────────────

/// Encode the 32-bit verb word: CAd[31:28] | NID[27:20] | Verb+Payload[19:0].
pub const fn make_verb(cad: u8, nid: u8, verb: u32) -> u32 {
    ((cad as u32) << 28) | ((nid as u32) << 20) | (verb & 0x000F_FFFF)
}

/// Verb opcodes (§7.3.3). Each constant is already shifted into the
/// 20-bit payload position, ready to be OR'd with payload bits.
pub mod verb {
    pub const GET_PARAMETER: u32 = 0xF00 << 8;
    /// A function-group verb, distinct from root parameter SUBSYSTEM_ID.
    pub const GET_SUBSYSTEM_ID: u32 = 0xF20 << 8;
    pub const GET_CONNECTION_LIST_ENTRY: u32 = 0xF02 << 8;
    pub const GET_PROCESSING_STATE: u32 = 0xF03 << 8;
    pub const GET_AMP_GAIN_MUTE: u32 = 0xB << 16;
    pub const SET_AMP_GAIN_MUTE: u32 = 0x3 << 16;
    pub const SET_CONVERTER_FORMAT: u32 = 0x2 << 16;
    pub const GET_CONVERTER_FORMAT: u32 = 0xA << 16;
    pub const GET_CONFIG_DEFAULT: u32 = 0xF1C << 8;
    pub const GET_PIN_WIDGET_CONTROL: u32 = 0xF07 << 8;
    pub const SET_PIN_WIDGET_CONTROL: u32 = 0x707 << 8;
    pub const GET_POWER_STATE: u32 = 0xF05 << 8;
    pub const SET_POWER_STATE: u32 = 0x705 << 8;
    pub const GET_PIN_SENSE: u32 = 0xF09 << 8;
    pub const EXECUTE_PIN_SENSE: u32 = 0x709 << 8;
    pub const GET_CONVERTER_STREAM_CHANNEL: u32 = 0xF06 << 8;
    pub const SET_CONVERTER_STREAM_CHANNEL: u32 = 0x706 << 8;
    /// Set Coefficient Index (HDA §7.3.3.7). 4-bit verb ID + 16-bit
    /// payload: the coef index lives in the low 16 bits, so the
    /// constant is shifted `<< 16` like the other 16-bit-payload
    /// verbs (SET_AMP_GAIN_MUTE), NOT `<< 8`. Linux's
    /// `AC_VERB_SET_COEF_INDEX` (0x500) is the same encoding.
    /// Realtek coef writes go to the vendor coef node, nid 0x20
    /// (Linux `alc_write_coef_idx`), never the AFG.
    pub const SET_COEF_INDEX: u32 = 0x5 << 16;
    /// Set Processing Coefficient (HDA §7.3.3.8). Same 4-bit verb +
    /// 16-bit payload form as SET_COEF_INDEX; Linux's
    /// `AC_VERB_SET_PROC_COEF` (0x400).
    pub const SET_PROC_COEF: u32 = 0x4 << 16;
    /// Get Processing Coefficient (HDA §7.3.3.8). 12-bit verb ID +
    /// 8-bit payload, like GET_CONFIG_DEFAULT; Linux's
    /// `AC_VERB_GET_PROC_COEF` (0xC00). Reads back the coef value
    /// selected by the preceding SET_COEF_INDEX — the read half of
    /// Linux's `alc_read_coef_idx`, and what makes a masked
    /// read-modify-write coef update possible (#1496).
    pub const GET_PROC_COEF: u32 = 0xC00 << 8;
}

/// Get-Parameter sub-codes (§7.3.4). OR with `verb::GET_PARAMETER`.
pub mod param {
    pub const VENDOR_ID: u32 = 0x00;
    /// Subsystem ID root parameter (`AC_PAR_SUBSYSTEM_ID`). Many codecs
    /// return zero here; Linux then uses GET_SUBSYSTEM_ID (0xF20) on the
    /// audio function group, or the modem function group when no AFG exists.
    pub const SUBSYSTEM_ID: u32 = 0x01;
    pub const REVISION_ID: u32 = 0x02;
    pub const SUBORDINATE_NODE_COUNT: u32 = 0x04;
    pub const FUNCTION_GROUP_TYPE: u32 = 0x05;
    pub const AUDIO_FUNC_GROUP_CAPS: u32 = 0x08;
    pub const AUDIO_WIDGET_CAPS: u32 = 0x09;
    pub const PCM_RATES_FORMATS: u32 = 0x0A;
    pub const STREAM_FORMATS: u32 = 0x0B;
    pub const PIN_CAPS: u32 = 0x0C;
    pub const INPUT_AMP_CAPS: u32 = 0x0D;
    pub const CONNECTION_LIST_LENGTH: u32 = 0x0E;
    pub const SUPPORTED_POWER_STATES: u32 = 0x0F;
    pub const PROCESSING_CAPS: u32 = 0x10;
    pub const GPIO_COUNT: u32 = 0x11;
    pub const OUTPUT_AMP_CAPS: u32 = 0x12;
    pub const VOLUME_KNOB_CAPS: u32 = 0x13;
}

/// Linux `snd_hdac_device_init`: root parameter first, then function-group
/// GET_SUBSYSTEM_ID when it is absent. Never substitute the PCI subsystem ID.
pub(crate) fn read_subsystem_id(addr: u8, mut read: impl FnMut(u32) -> Option<u32>) -> Option<u32> {
    let valid = |value: &u32| *value != 0 && *value != u32::MAX;
    if let Some(id) = read(make_verb(
        addr,
        0,
        verb::GET_PARAMETER | param::SUBSYSTEM_ID,
    ))
    .filter(valid)
    {
        return Some(id);
    }
    let sub = read(make_verb(
        addr,
        0,
        verb::GET_PARAMETER | param::SUBORDINATE_NODE_COUNT,
    ))?;
    let first = ((sub >> 16) & 0xff) as u16;
    let count = (sub & 0xff) as u16;
    if first == 0 || first + count > 256 {
        return None;
    }
    let (mut audio, mut modem) = (None, None);
    for node in first..first + count {
        let nid = node as u8;
        match read(make_verb(
            addr,
            nid,
            verb::GET_PARAMETER | param::FUNCTION_GROUP_TYPE,
        ))
        .map(|value| value & 0xff)
        {
            Some(1) => audio = Some(nid),
            Some(2) => modem = Some(nid),
            _ => {}
        }
    }
    read(make_verb(addr, audio.or(modem)?, verb::GET_SUBSYSTEM_ID)).filter(valid)
}

// ── Decoded widget graph ─────────────────────────────────────────

/// Widget type code (§7.3.4.6 Audio Widget Capabilities, bits[23:20]).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum WidgetType {
    AudioOutput = 0x0,
    AudioInput = 0x1,
    AudioMixer = 0x2,
    AudioSelector = 0x3,
    PinComplex = 0x4,
    PowerWidget = 0x5,
    VolumeKnob = 0x6,
    BeepGenerator = 0x7,
    /// Vendor-defined (0xF) or any other reserved value.
    Vendor = 0xF,
    Reserved = 0xFE,
}

impl WidgetType {
    pub fn from_byte(b: u8) -> Self {
        match b {
            0x0 => Self::AudioOutput,
            0x1 => Self::AudioInput,
            0x2 => Self::AudioMixer,
            0x3 => Self::AudioSelector,
            0x4 => Self::PinComplex,
            0x5 => Self::PowerWidget,
            0x6 => Self::VolumeKnob,
            0x7 => Self::BeepGenerator,
            0xF => Self::Vendor,
            _ => Self::Reserved,
        }
    }
}

/// Audio Widget Capabilities (§7.3.4.6) — decoded into the bits the
/// path builder needs.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct WidgetCaps(pub u32);

impl WidgetCaps {
    pub fn ty(self) -> WidgetType {
        WidgetType::from_byte(((self.0 >> 20) & 0xF) as u8)
    }
    pub fn channels(self) -> u8 {
        // bits[15:13] is "Channel Count Ext", bit 0 is "Stereo".
        // Channel count = (bits[15:13] << 1) | (Stereo bit) + 1.
        let cce = ((self.0 >> 13) & 0x7) as u8;
        let stereo = (self.0 & 1) as u8;
        ((cce << 1) | stereo) + 1
    }
    pub fn in_amp_present(self) -> bool {
        self.0 & (1 << 1) != 0
    }
    pub fn out_amp_present(self) -> bool {
        self.0 & (1 << 2) != 0
    }
    pub fn amp_param_override(self) -> bool {
        self.0 & (1 << 3) != 0
    }
    pub fn format_override(self) -> bool {
        self.0 & (1 << 4) != 0
    }
    pub fn stripe(self) -> bool {
        self.0 & (1 << 5) != 0
    }
    pub fn proc_widget(self) -> bool {
        self.0 & (1 << 6) != 0
    }
    pub fn unsol_capable(self) -> bool {
        self.0 & (1 << 7) != 0
    }
    pub fn conn_list_present(self) -> bool {
        self.0 & (1 << 8) != 0
    }
    pub fn digital(self) -> bool {
        self.0 & (1 << 9) != 0
    }
    pub fn power_ctrl(self) -> bool {
        self.0 & (1 << 10) != 0
    }
    pub fn lr_swap(self) -> bool {
        self.0 & (1 << 11) != 0
    }
    pub fn cp_caps(self) -> bool {
        self.0 & (1 << 12) != 0
    }
}

/// Configuration Default (§7.3.3.31) decoded into device class +
/// connectivity. The runtime driver consults this to pick the
/// "right" pin for a given audio role.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct PinConfigDefault {
    /// Bits[23:20] — see [`default_device`].
    pub default_device: u8,
    /// Bits[31:30] — 0=jack, 1=no physical conn, 2=fixed, 3=both.
    pub port_connectivity: u8,
    /// Bits[27:24] — Connection Type (3.5mm jack, optical, ...).
    pub connection_type: u8,
    /// Bits[19:16] — Color (HID 1.4 / HDA color codes).
    pub color: u8,
    /// Bits[15:12] — Misc (Jack-detect override, etc.).
    pub misc: u8,
    /// Bits[11:8] — Default Association (identifies a paired set,
    /// e.g. a stereo pair of pins forming one logical output).
    pub default_assoc: u8,
    /// Bits[7:4] — Sequence within the association (unique per
    /// association).
    pub sequence: u8,
    pub raw: u32,
}

impl PinConfigDefault {
    pub fn decode(raw: u32) -> Self {
        Self {
            default_device: ((raw >> 20) & 0xF) as u8,
            port_connectivity: ((raw >> 30) & 0x3) as u8,
            connection_type: ((raw >> 24) & 0xF) as u8,
            color: ((raw >> 16) & 0xF) as u8,
            misc: ((raw >> 12) & 0xF) as u8,
            default_assoc: ((raw >> 8) & 0xF) as u8,
            sequence: ((raw >> 4) & 0xF) as u8,
            raw,
        }
    }
    pub fn is_output_role(self) -> bool {
        // Default Device codes (§7.3.3.31): 0=Line Out, 1=Speaker,
        // 2=HP Out, 3=CD, 4=SPDIF Out, 5=Digital Other Out.
        matches!(self.default_device, 0x0..=0x5)
    }
    pub fn is_input_role(self) -> bool {
        // 6=Modem Line Side, 7=Modem Handset, 8=Line In,
        // 9=AUX, 0xA=Mic In, 0xB=Telephony, 0xC=SPDIF In, 0xD=Dig In.
        matches!(self.default_device, 0x8..=0xD)
    }
    /// `true` if this pin can plausibly be picked for normal speaker
    /// playback (laptop boot path).
    pub fn is_speaker(self) -> bool {
        self.default_device == 0x1 && self.port_connectivity != 0x1
    }
    /// `true` if this is a microphone input.
    pub fn is_microphone(self) -> bool {
        self.default_device == 0xA && self.port_connectivity != 0x1
    }
}

/// Amplifier Capabilities (§7.3.4.10/§7.3.4.11). Same shape for both
/// input and output amps; the driver decides which it's reading.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct AmpCaps {
    pub offset: u8,    // bits[6:0]
    pub num_steps: u8, // bits[14:8]
    pub step_size: u8, // bits[22:16] in 0.25 dB units
    pub mute_capable: bool,
    pub raw: u32,
}

impl AmpCaps {
    pub fn decode(raw: u32) -> Self {
        Self {
            offset: (raw & 0x7F) as u8,
            num_steps: ((raw >> 8) & 0x7F) as u8,
            step_size: ((raw >> 16) & 0x7F) as u8,
            mute_capable: raw & (1 << 31) != 0,
            raw,
        }
    }
}

/// One node in the codec graph.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Widget {
    pub nid: u8,
    pub caps: WidgetCaps,
    /// Connection-list entries — only populated when
    /// [`WidgetCaps::conn_list_present`] is set. Encoded NIDs (8-bit
    /// short form). The codec graph reachable via these is what the
    /// path builder walks.
    pub connections: Vec<u8>,
    /// Set on Pin Complex widgets only.
    pub pin_caps: Option<u32>,
    /// Set on Pin Complex widgets only.
    pub pin_config: Option<PinConfigDefault>,
    /// Set if [`WidgetCaps::in_amp_present`] (or amp_param_override
    /// and reading from the AFG default).
    pub in_amp: Option<AmpCaps>,
    pub out_amp: Option<AmpCaps>,
}

impl Widget {
    pub fn ty(&self) -> WidgetType {
        self.caps.ty()
    }
}

/// Decoded codec.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Codec {
    pub addr: u8,
    pub vendor_id: u16,
    pub device_id: u16,
    pub revision: u32,
    pub afg_nid: u8,
    /// The AFG's `AC_PAR_FUNCTION_TYPE` word (Linux `afg_function_id` is
    /// its low byte, `afg_unsol` bit 8); 0 without an AFG.
    pub afg_function: u32,
    pub widgets: Vec<Widget>,
    /// Preferred (pin, DAC) pairs, Linux `spec->gen.preferred_dacs`
    /// (`sound/hda/codecs/generic.c::get_preferred_dac`): when the
    /// output path for `pin` is built, that DAC wins over
    /// connection-list order, and the generic first-match trace is
    /// only the fallback when the preferred DAC is not reachable.
    /// Empty for every codec unless a verified quirk sets it (#1496);
    /// `enumerate` never fills it from the hardware, because the
    /// hardware has no such concept.
    pub preferred_dacs: Vec<(u8, u8)>,
}

impl Codec {
    pub fn widget(&self, nid: u8) -> Option<&Widget> {
        self.widgets.iter().find(|w| w.nid == nid)
    }

    /// Linux `alc_get_hp_pin` (`sound/hda/codecs/realtek/realtek.c`):
    /// the first headphone pin in the parsed pin config — the nid
    /// the per-chip init hooks (`alc282_init`, `alc283_init`, ...)
    /// sense and drive with their HP-pin tails. Linux's pin parser
    /// (`sound/hda/common/auto_parser.c::snd_hda_parse_pin_defcfg`)
    /// skips pins with no physical connection, so those never count;
    /// pins with default device HP Out (0x2) land in `hp_pins`,
    /// except sequence-0x0f ones, which are moved to the line-out
    /// table — and `alc_get_hp_pin` then falls back to
    /// `line_out_pins[0]` when `line_out_type == AC_JACK_HP_OUT`.
    /// That fallback is the first HP-Out pin again on a
    /// single-HP-jack machine (the whole ALC282/283 laptop class),
    /// so this returns the first HP-Out pin of any sequence when no
    /// non-0x0f one exists. Two deliberate deviations from Linux:
    /// pins are scanned in widget (nid) order, not Linux's
    /// (association, sequence) sort — the two agree whenever the
    /// BIOS nids ascend with sequence, as on single-HP-jack
    /// laptops — and when a genuine line-out coexists with a
    /// sequence-0x0f HP pin, Linux's fallback may return the
    /// line-out while this returns the HP pin.
    pub fn hp_pin(&self) -> Option<u8> {
        let hp_pins = self.widgets.iter().filter(|w| {
            matches!(w.ty(), WidgetType::PinComplex)
                && w.pin_config.is_some_and(|c| c.port_connectivity != 0x1)
                && w.pin_config.is_some_and(|c| c.default_device == 0x2)
        });
        hp_pins
            .clone()
            .find(|w| w.pin_config.is_some_and(|c| c.sequence != 0x0f))
            .or_else(|| hp_pins.clone().next())
            .map(|w| w.nid)
    }

    /// Graph-side pin-config override (Linux
    /// `snd_hda_codec_set_pincfg` — the value lives in the driver's
    /// pin cache, higher priority than the hardware's
    /// Get-Config-Default response; no verb is issued). Replaces
    /// the decoded `pin_config` of a Pin Complex widget. Returns
    /// false when the nid is not a pin in this graph, in which case
    /// nothing changes (fail-closed: a quirk naming a pin the codec
    /// does not have is ignored, never applied to another pin).
    pub fn override_pin_config(&mut self, nid: u8, cfg: u32) -> bool {
        let Some(w) = self.widgets.iter_mut().find(|w| w.nid == nid) else {
            return false;
        };
        if !matches!(w.ty(), WidgetType::PinComplex) {
            return false;
        }
        w.pin_config = Some(PinConfigDefault::decode(cfg));
        true
    }

    /// Graph-side connection-list override (Linux
    /// `snd_hda_override_conn_list` — the list lives in the
    /// driver's connection cache; no verb is issued, and the
    /// connection-select index a path later sends is the index into
    /// this overridden list, exactly as Linux's
    /// `snd_hda_get_conn_index` reads it from the cache). Replaces
    /// the decoded `connections` of the named widget. Returns false
    /// when the nid is missing or the list is overlong, in which
    /// case nothing changes.
    pub fn override_conn_list(&mut self, nid: u8, conns: &[u8]) -> bool {
        if conns.len() > 256 {
            return false;
        }
        let Some(w) = self.widgets.iter_mut().find(|w| w.nid == nid) else {
            return false;
        };
        w.connections = conns.to_vec();
        true
    }
}

// ── Enumerator ───────────────────────────────────────────────────

/// Walk the entire codec graph using the supplied verb-execution
/// closure. `verb` takes the encoded 32-bit verb and returns the
/// 32-bit response from RIRB. The walker issues exactly the verbs
/// needed to populate every field of the returned [`Codec`].
pub fn enumerate<F>(addr: u8, mut verb: F) -> Codec
where
    F: FnMut(u32) -> u32,
{
    // Vendor / Device id.
    let vid_did = verb(make_verb(addr, 0, verb::GET_PARAMETER | param::VENDOR_ID));
    let vendor_id = (vid_did >> 16) as u16;
    let device_id = vid_did as u16;
    let revision = verb(make_verb(addr, 0, verb::GET_PARAMETER | param::REVISION_ID));
    let sub_root = verb(make_verb(
        addr,
        0,
        verb::GET_PARAMETER | param::SUBORDINATE_NODE_COUNT,
    ));
    let first_fg = ((sub_root >> 16) & 0xFF) as u8;
    let n_fg = (sub_root & 0xFF) as u8;

    // Find the first Audio Function Group (Function Group Type = 1).
    let mut afg_nid = 0u8;
    let mut afg_function = 0u32;
    for i in 0..n_fg {
        let Some(nid) = first_fg.checked_add(i) else {
            break;
        };
        let fgt = verb(make_verb(
            addr,
            nid,
            verb::GET_PARAMETER | param::FUNCTION_GROUP_TYPE,
        ));
        if (fgt & 0x7F) == 0x01 {
            afg_nid = nid;
            afg_function = fgt;
            break;
        }
    }

    // Walk every widget under the AFG.
    let mut widgets: Vec<Widget> = Vec::new();
    if afg_nid != 0 {
        let sub_afg = verb(make_verb(
            addr,
            afg_nid,
            verb::GET_PARAMETER | param::SUBORDINATE_NODE_COUNT,
        ));
        let first_w = ((sub_afg >> 16) & 0xFF) as u8;
        let n_w = (sub_afg & 0xFF) as u8;
        for i in 0..n_w {
            let Some(nid) = first_w.checked_add(i) else {
                break;
            };
            let caps_raw = verb(make_verb(
                addr,
                nid,
                verb::GET_PARAMETER | param::AUDIO_WIDGET_CAPS,
            ));
            let caps = WidgetCaps(caps_raw);

            // Connection list.
            let mut connections = Vec::new();
            if caps.conn_list_present() {
                let cll = verb(make_verb(
                    addr,
                    nid,
                    verb::GET_PARAMETER | param::CONNECTION_LIST_LENGTH,
                ));
                let n = (cll & 0x7F) as u8;
                let long_form = cll & (1 << 7) != 0;
                let width = if long_form { 16 } else { 8 };
                let per_word = 32 / width;
                let range_bit = 1u32 << (width - 1);
                let mut previous = 0u32;
                'entries: for idx in (0..n as usize).step_by(per_word) {
                    let response = verb(make_verb(
                        addr,
                        nid,
                        verb::GET_CONNECTION_LIST_ENTRY | idx as u32,
                    ));
                    for slot in 0..per_word.min(n as usize - idx) {
                        let raw = (response >> (slot * width)) & ((1 << width) - 1);
                        let node = raw & (range_bit - 1);
                        if node == 0 || node > 255 {
                            continue;
                        }
                        if raw & range_bit != 0 {
                            if previous == 0 || node <= previous {
                                continue;
                            }
                            if connections.len() + (node - previous) as usize > 256 {
                                connections.clear();
                                break 'entries;
                            }
                            for child in previous + 1..=node {
                                connections.push(child as u8);
                            }
                        } else {
                            if connections.len() == 256 {
                                connections.clear();
                                break 'entries;
                            }
                            connections.push(node as u8);
                        }
                        previous = node;
                    }
                }
            }

            let pin_caps = if matches!(caps.ty(), WidgetType::PinComplex) {
                Some(verb(make_verb(
                    addr,
                    nid,
                    verb::GET_PARAMETER | param::PIN_CAPS,
                )))
            } else {
                None
            };
            let pin_config = if matches!(caps.ty(), WidgetType::PinComplex) {
                Some(PinConfigDefault::decode(verb(make_verb(
                    addr,
                    nid,
                    verb::GET_CONFIG_DEFAULT,
                ))))
            } else {
                None
            };

            let in_amp = if caps.in_amp_present() {
                Some(AmpCaps::decode(verb(make_verb(
                    addr,
                    if caps.amp_param_override() {
                        nid
                    } else {
                        afg_nid
                    },
                    verb::GET_PARAMETER | param::INPUT_AMP_CAPS,
                ))))
            } else {
                None
            };
            let out_amp = if caps.out_amp_present() {
                Some(AmpCaps::decode(verb(make_verb(
                    addr,
                    if caps.amp_param_override() {
                        nid
                    } else {
                        afg_nid
                    },
                    verb::GET_PARAMETER | param::OUTPUT_AMP_CAPS,
                ))))
            } else {
                None
            };

            widgets.push(Widget {
                nid,
                caps,
                connections,
                pin_caps,
                pin_config,
                in_amp,
                out_amp,
            });
        }
    }

    Codec {
        addr,
        vendor_id,
        device_id,
        revision,
        afg_nid,
        afg_function,
        widgets,
        preferred_dacs: Vec::new(),
    }
}

// ── Audio path builder ───────────────────────────────────────────

/// A resolved audio path: pin → (mixer/selector chain) → converter.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AudioPath {
    pub pin_nid: u8,
    /// In-order chain of mixer / selector NIDs between the pin and
    /// the converter (may be empty for direct pin-to-converter
    /// paths).
    pub chain: Vec<u8>,
    /// Audio Output (for output paths) or Audio Input (for input
    /// paths) NID.
    pub converter_nid: u8,
}

/// Walk every output Pin Complex (Speaker > Line Out > Headphone),
/// pick the highest-preference one whose connection list reaches an
/// Audio-Output converter, and return the resolved path.
pub fn find_output_path(c: &Codec) -> Option<AudioPath> {
    // Preference: Speaker (1) > Line Out (0) > HP Out (2).
    const PREF: &[u8] = &[0x1, 0x0, 0x2];
    for &want in PREF {
        for w in c
            .widgets
            .iter()
            .filter(|w| matches!(w.ty(), WidgetType::PinComplex))
        {
            let cfg = match w.pin_config {
                Some(c) => c,
                None => continue,
            };
            if cfg.default_device != want {
                continue;
            }
            if cfg.port_connectivity == 0x1 {
                continue;
            }
            if let Some(p) = trace_to_converter(c, w.nid, WidgetType::AudioOutput, 16) {
                return Some(p);
            }
        }
    }
    None
}

/// Allocate analog output DACs as Linux's generic parser does: honor a
/// reachable verified preference, reserve hardwired paths, then prefer an
/// unused reachable DAC before sharing one. Connection-list order alone
/// must not put independent speaker/headphone gain controls on the same DAC.
pub(crate) fn find_analog_output_paths(c: &Codec) -> Vec<AudioPath> {
    let pins: Vec<&Widget> = c
        .widgets
        .iter()
        .filter(|pin| {
            pin.ty() == WidgetType::PinComplex
                && !pin.caps.digital()
                && pin.pin_caps.unwrap_or(0) & 0x10 != 0
                && pin.pin_config.is_some_and(|cfg| {
                    cfg.port_connectivity != 1 && matches!(cfg.default_device, 0..=2)
                })
        })
        .collect();
    let reachable: Vec<Vec<AudioPath>> = pins
        .iter()
        .map(|pin| {
            c.widgets
                .iter()
                .filter(|dac| dac.ty() == WidgetType::AudioOutput && !dac.caps.digital())
                .filter_map(|dac| {
                    let mut chain = Vec::new();
                    trace_step_to(c, pin.nid, dac.nid, 16, &mut chain).map(|converter_nid| {
                        AudioPath {
                            pin_nid: pin.nid,
                            chain,
                            converter_nid,
                        }
                    })
                })
                .collect()
        })
        .collect();
    let mut paths: Vec<Option<AudioPath>> = alloc::vec![None; pins.len()];
    let mut used = Vec::new();
    // Explicit board preferences may deliberately share a converter.
    for (index, pin) in pins.iter().enumerate() {
        if let Some((_, dac)) = c.preferred_dacs.iter().find(|(nid, _)| *nid == pin.nid) {
            if let Some(path) = reachable[index]
                .iter()
                .find(|path| path.converter_nid == *dac)
            {
                used.push(*dac);
                paths[index] = Some(path.clone());
            }
        }
    }
    // Reserve single-DAC pins before a flexible pin can consume that DAC.
    for (index, candidates) in reachable.iter().enumerate() {
        if paths[index].is_none() && candidates.len() == 1 {
            used.push(candidates[0].converter_nid);
            paths[index] = Some(candidates[0].clone());
        }
    }
    for (index, candidates) in reachable.iter().enumerate() {
        if paths[index].is_some() {
            continue;
        }
        if let Some(path) = candidates
            .iter()
            .find(|path| !used.contains(&path.converter_nid))
            .or_else(|| candidates.first())
        {
            used.push(path.converter_nid);
            paths[index] = Some(path.clone());
        }
    }
    paths.into_iter().flatten().collect()
}

/// The AMD/ATI GPU HDMI/DP codec Linux's atihdmi driver binds (`R6xx HDMI`,
/// 0x1002aa01, which every Radeon since R6xx reports).
pub fn is_ati_hdmi(c: &Codec) -> bool {
    c.vendor_id == 0x1002 && c.device_id == 0xaa01
}
/// `is_amdhdmi_rev3_or_later`: per-slot channel remapping and ramp control.
pub fn ati_hdmi_rev3(c: &Codec) -> bool {
    is_ati_hdmi(c) && c.revision & 0xff00 >= 0x0300
}

/// The codec models of Linux `sound/hda/codecs/hdmi/intelhdmi.c`
/// (`snd_hda_id_intelhdmi`): what each Intel HDMI/DP codec id probes as.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum IntelHdmiModel {
    /// `probe_i915_hsw_hdmi`: Haswell to Kaby Lake, Broxton.
    Hsw,
    /// `probe_i915_glk_hdmi`: Gemini Lake, Cannon Lake.
    Glk,
    /// `probe_i915_icl_hdmi`: Ice Lake, Jasper and Elkhart Lake.
    Icl,
    /// `probe_i915_tgl_hdmi`: Tiger, Rocket, Alder (S) and Raptor Lake,
    /// DG1, DG2.
    Tgl,
    /// `probe_i915_adlp_hdmi`: Alder Lake-P, Meteor Lake, Battlemage,
    /// Raptor Lake-P, Lunar, Panther, Wildcat and Nova Lake.
    Adlp,
    /// `probe_i915_byt_hdmi`: Valleyview2, Braswell.
    Byt,
    /// `probe_i915_cpt_hdmi`: Ibex Peak, Cougar and Panther Point.
    Cpt,
}

/// `snd_hda_id_intelhdmi[]`: the model of Intel HDMI codec `vendor:device`.
pub const fn intel_hdmi_model_for(vendor: u16, device: u16) -> Option<IntelHdmiModel> {
    use IntelHdmiModel::*;
    if vendor != 0x8086 {
        return None;
    }
    Some(match device {
        0x0054 | 0x2804..=0x2806 => Cpt,
        0x2807..=0x280b => Hsw,
        0x2800 | 0x280c | 0x280d => Glk,
        0x280f | 0x281a | 0x281b => Icl,
        0x2812 | 0x2814 | 0x2815 | 0x2816 | 0x2818 | 0x2819 => Tgl,
        0x281c | 0x281d | 0x281e | 0x281f | 0x2820 | 0x2822 | 0x2823 | 0x2824 => Adlp,
        0x2882 | 0x2883 => Byt,
        _ => return None,
    })
}

/// [`intel_hdmi_model_for`] of a decoded codec.
pub fn intel_hdmi_model(c: &Codec) -> Option<IntelHdmiModel> {
    intel_hdmi_model_for(c.vendor_id, c.device_id)
}
/// Every digital output pin (HDMI/DP port) with a physical connection and a
/// route to an Audio Output converter. On ATI codecs each port pin has its
/// own converter (pins 3, 5, 7..., converters 2, 4, 6...).
pub fn find_digital_output_paths(c: &Codec) -> Vec<AudioPath> {
    c.widgets
        .iter()
        .filter(|w| {
            matches!(w.ty(), WidgetType::PinComplex)
                && w.caps.digital()
                && w.pin_caps.unwrap_or(0) & 0x10 != 0
                && w.pin_config.is_some_and(|p| p.port_connectivity != 0x1)
        })
        .filter_map(|w| trace_to_converter(c, w.nid, WidgetType::AudioOutput, 16))
        .collect()
}

/// Walk every input Pin Complex (Mic In, Line In, AUX), return every
/// pin whose connection list an Audio-Input converter reaches, in
/// preference order (Mic In > Line In > AUX, discovery order within
/// a class). The live path keeps the whole set so jack state can
/// re-select the capture source without re-enumerating the codec.
pub fn find_input_paths(c: &Codec) -> Vec<AudioPath> {
    // Preference: Mic In (0xA) > Line In (0x8) > AUX (0x9).
    const PREF: &[u8] = &[0xA, 0x8, 0x9];
    let mut out = Vec::new();
    for &want in PREF {
        for w in c
            .widgets
            .iter()
            .filter(|w| matches!(w.ty(), WidgetType::PinComplex))
        {
            let cfg = match w.pin_config {
                Some(c) => c,
                None => continue,
            };
            if cfg.default_device != want {
                continue;
            }
            if cfg.port_connectivity == 0x1 {
                continue;
            }
            if w.caps.digital() || w.pin_caps.unwrap_or(0) & 0x20 == 0 {
                continue;
            }
            for adc in c
                .widgets
                .iter()
                .filter(|n| n.ty() == WidgetType::AudioInput && !n.caps.digital())
            {
                let mut path = Vec::new();
                if trace_to_pin(c, adc.nid, w.nid, &mut path) {
                    out.push(AudioPath {
                        pin_nid: w.nid,
                        converter_nid: adc.nid,
                        chain: path,
                    });
                    break;
                }
            }
        }
    }
    out
}

/// Walk every input Pin Complex (Mic In, Line In, AUX), pick the
/// first one reached by an Audio-Input converter's connection list.
pub fn find_input_path(c: &Codec) -> Option<AudioPath> {
    find_input_paths(c).into_iter().next()
}

/// Depth-limited DFS through connection lists to find a converter of
/// the requested type. `chain` accumulates the mixer/selector path.
///
/// A pin with a preferred DAC (`Codec::preferred_dacs`, Linux
/// `spec->gen.preferred_dacs`) tries that DAC first via a targeted
/// trace; when the preferred DAC is not reachable the generic
/// first-match trace is the fallback, exactly as Linux's
/// `parse_output_paths` falls back to `look_for_dac`.
fn trace_to_converter(c: &Codec, start: u8, want: WidgetType, depth: usize) -> Option<AudioPath> {
    let mut chain = Vec::new();
    if let Some(&(_, dac)) = c.preferred_dacs.iter().find(|(pin, _)| *pin == start) {
        if let Some(found) = trace_step_to(c, start, dac, depth, &mut chain) {
            return Some(AudioPath {
                pin_nid: start,
                chain,
                converter_nid: found,
            });
        }
        chain.clear();
    }
    let cur = trace_step(c, start, want, depth, &mut chain)?;
    Some(AudioPath {
        pin_nid: start,
        chain,
        converter_nid: cur,
    })
}

/// Depth-limited DFS through connection lists to reach one specific
/// converter NID (the preferred DAC). Same walk rules as
/// [`trace_step`]: through mixers, selectors and pins only, no
/// cycles. Returns the target when reached and it is an Audio
/// Output converter.
fn trace_step_to(c: &Codec, nid: u8, target: u8, depth: usize, chain: &mut Vec<u8>) -> Option<u8> {
    if depth == 0 {
        return None;
    }
    let w = c.widget(nid)?;
    for &child in &w.connections {
        if child == nid || chain.contains(&child) {
            continue;
        }
        if let Some(cw) = c.widget(child) {
            if child == target && cw.ty() == WidgetType::AudioOutput {
                return Some(child);
            }
            // Only walk through Mixers / Selectors / Pins.
            match cw.ty() {
                WidgetType::AudioMixer | WidgetType::AudioSelector | WidgetType::PinComplex => {
                    chain.push(child);
                    if let Some(found) = trace_step_to(c, child, target, depth - 1, chain) {
                        return Some(found);
                    }
                    chain.pop();
                }
                _ => {}
            }
        }
    }
    None
}

fn trace_step(
    c: &Codec,
    nid: u8,
    want: WidgetType,
    depth: usize,
    chain: &mut Vec<u8>,
) -> Option<u8> {
    if depth == 0 {
        return None;
    }
    let w = c.widget(nid)?;
    for &child in &w.connections {
        if child == nid || chain.contains(&child) {
            continue;
        }
        if let Some(cw) = c.widget(child) {
            if cw.ty() == want {
                return Some(child);
            }
            // Only walk through Mixers / Selectors / Pins.
            match cw.ty() {
                WidgetType::AudioMixer | WidgetType::AudioSelector | WidgetType::PinComplex => {
                    chain.push(child);
                    if let Some(found) = trace_step(c, child, want, depth - 1, chain) {
                        return Some(found);
                    }
                    chain.pop();
                }
                _ => {}
            }
        }
    }
    None
}

fn trace_to_pin(c: &Codec, from: u8, pin: u8, path: &mut Vec<u8>) -> bool {
    if path.len() >= 16 {
        return false;
    }
    let Some(node) = c.widget(from) else {
        return false;
    };
    for &next in &node.connections {
        if next == from || path.contains(&next) {
            continue;
        }
        if next == pin {
            return true;
        }
        if let Some(w) = c.widget(next) {
            if matches!(w.ty(), WidgetType::AudioMixer | WidgetType::AudioSelector) {
                path.push(next);
                if trace_to_pin(c, next, pin, path) {
                    return true;
                }
                path.pop();
            }
        }
    }
    false
}

/// NVIDIA HDMI/DP codec model (Linux `snd_hda_id_nvhdmi`,
/// sound/hda/codecs/hdmi/nvhdmi.c): the legacy parts take
/// `nvhdmi_probe_legacy`, the generic parts
/// `nvhdmi_probe_generic` (DP MST + the DRM audio component,
/// neither of which NARF has a display driver to bind yet — the
/// codec side, pins/ELD/infoframe/chmap, is shared).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum NvHdmiModel {
    Legacy,
    Generic,
}

/// `snd_hda_id_nvhdmi`: (codec device id, model, chip name as
/// Linux's `HDA_CODEC_ENTRY` names it). The pre-0x0008 MCP
/// chipsets are a different Linux driver (nvhdmi-mcp) and are not
/// claimed here.
const NVHDMI_CODECS: &[(u16, NvHdmiModel, &str)] = &[
    (0x0008, NvHdmiModel::Legacy, "GPU 08 HDMI/DP"),
    (0x0009, NvHdmiModel::Legacy, "GPU 09 HDMI/DP"),
    (0x000a, NvHdmiModel::Legacy, "GPU 0a HDMI/DP"),
    (0x000b, NvHdmiModel::Legacy, "GPU 0b HDMI/DP"),
    (0x000c, NvHdmiModel::Legacy, "MCP89 HDMI"),
    (0x000d, NvHdmiModel::Legacy, "GPU 0d HDMI/DP"),
    (0x0010, NvHdmiModel::Legacy, "GPU 10 HDMI/DP"),
    (0x0011, NvHdmiModel::Legacy, "GPU 11 HDMI/DP"),
    (0x0012, NvHdmiModel::Legacy, "GPU 12 HDMI/DP"),
    (0x0013, NvHdmiModel::Legacy, "GPU 13 HDMI/DP"),
    (0x0014, NvHdmiModel::Legacy, "GPU 14 HDMI/DP"),
    (0x0015, NvHdmiModel::Legacy, "GPU 15 HDMI/DP"),
    (0x0016, NvHdmiModel::Legacy, "GPU 16 HDMI/DP"),
    (0x0018, NvHdmiModel::Legacy, "GPU 18 HDMI/DP"),
    (0x0019, NvHdmiModel::Legacy, "GPU 19 HDMI/DP"),
    (0x001a, NvHdmiModel::Legacy, "GPU 1a HDMI/DP"),
    (0x001b, NvHdmiModel::Legacy, "GPU 1b HDMI/DP"),
    (0x001c, NvHdmiModel::Legacy, "GPU 1c HDMI/DP"),
    (0x0040, NvHdmiModel::Generic, "GPU 40 HDMI/DP"),
    (0x0041, NvHdmiModel::Generic, "GPU 41 HDMI/DP"),
    (0x0042, NvHdmiModel::Generic, "GPU 42 HDMI/DP"),
    (0x0043, NvHdmiModel::Generic, "GPU 43 HDMI/DP"),
    (0x0044, NvHdmiModel::Generic, "GPU 44 HDMI/DP"),
    (0x0045, NvHdmiModel::Generic, "GPU 45 HDMI/DP"),
    (0x0050, NvHdmiModel::Generic, "GPU 50 HDMI/DP"),
    (0x0051, NvHdmiModel::Generic, "GPU 51 HDMI/DP"),
    (0x0052, NvHdmiModel::Generic, "GPU 52 HDMI/DP"),
    (0x0060, NvHdmiModel::Generic, "GPU 60 HDMI/DP"),
    (0x0061, NvHdmiModel::Generic, "GPU 61 HDMI/DP"),
    (0x0062, NvHdmiModel::Generic, "GPU 62 HDMI/DP"),
    (0x0070, NvHdmiModel::Generic, "GPU 70 HDMI/DP"),
    (0x0071, NvHdmiModel::Generic, "GPU 71 HDMI/DP"),
    (0x0072, NvHdmiModel::Generic, "GPU 72 HDMI/DP"),
    (0x0073, NvHdmiModel::Generic, "GPU 73 HDMI/DP"),
    (0x0074, NvHdmiModel::Generic, "GPU 74 HDMI/DP"),
    (0x0076, NvHdmiModel::Generic, "GPU 76 HDMI/DP"),
    (0x007b, NvHdmiModel::Generic, "GPU 7b HDMI/DP"),
    (0x007c, NvHdmiModel::Generic, "GPU 7c HDMI/DP"),
    (0x007d, NvHdmiModel::Generic, "GPU 7d HDMI/DP"),
    (0x007e, NvHdmiModel::Generic, "GPU 7e HDMI/DP"),
    (0x0080, NvHdmiModel::Generic, "GPU 80 HDMI/DP"),
    (0x0081, NvHdmiModel::Generic, "GPU 81 HDMI/DP"),
    (0x0082, NvHdmiModel::Generic, "GPU 82 HDMI/DP"),
    (0x0083, NvHdmiModel::Generic, "GPU 83 HDMI/DP"),
    (0x0084, NvHdmiModel::Generic, "GPU 84 HDMI/DP"),
    (0x0090, NvHdmiModel::Generic, "GPU 90 HDMI/DP"),
    (0x0091, NvHdmiModel::Generic, "GPU 91 HDMI/DP"),
    (0x0092, NvHdmiModel::Generic, "GPU 92 HDMI/DP"),
    (0x0093, NvHdmiModel::Generic, "GPU 93 HDMI/DP"),
    (0x0094, NvHdmiModel::Generic, "GPU 94 HDMI/DP"),
    (0x0095, NvHdmiModel::Generic, "GPU 95 HDMI/DP"),
    (0x0097, NvHdmiModel::Generic, "GPU 97 HDMI/DP"),
    (0x0098, NvHdmiModel::Generic, "GPU 98 HDMI/DP"),
    (0x0099, NvHdmiModel::Generic, "GPU 99 HDMI/DP"),
    (0x009a, NvHdmiModel::Generic, "GPU 9a HDMI/DP"),
    (0x009d, NvHdmiModel::Generic, "GPU 9d HDMI/DP"),
    (0x009e, NvHdmiModel::Generic, "GPU 9e HDMI/DP"),
    (0x009f, NvHdmiModel::Generic, "GPU 9f HDMI/DP"),
    (0x00a0, NvHdmiModel::Generic, "GPU a0 HDMI/DP"),
    (0x00a3, NvHdmiModel::Generic, "GPU a3 HDMI/DP"),
    (0x00a4, NvHdmiModel::Generic, "GPU a4 HDMI/DP"),
    (0x00a5, NvHdmiModel::Generic, "GPU a5 HDMI/DP"),
    (0x00a6, NvHdmiModel::Generic, "GPU a6 HDMI/DP"),
    (0x00a7, NvHdmiModel::Generic, "GPU a7 HDMI/DP"),
];

/// The nvhdmi model for a codec vendor/device id. A future NVIDIA
/// codec id past the table is Generic, as the class-fallback
/// controller bind already assumes the generic programming model
/// for future functions; the digital-pin check in routing keeps
/// an analog MCP codec (no digital pin) on the generic walk.
pub fn nvhdmi_model_for(vendor: u16, device: u16) -> Option<NvHdmiModel> {
    if vendor != 0x10de {
        return None;
    }
    Some(
        NVHDMI_CODECS
            .iter()
            .find(|(id, _, _)| *id == device)
            .map_or(NvHdmiModel::Generic, |(_, model, _)| *model),
    )
}

/// The nvhdmi model of an enumerated codec, if it is one.
pub fn nvhdmi_model(codec: &Codec) -> Option<NvHdmiModel> {
    nvhdmi_model_for(codec.vendor_id, codec.device_id)
}

/// Whether an enumerated codec is an NVIDIA HDMI/DP codec.
pub fn is_nv_hdmi(codec: &Codec) -> bool {
    nvhdmi_model(codec).is_some()
}

/// Linux's chip name for an nvhdmi codec id, `None` past the
/// table (the core then names it "ID %x").
pub fn nvhdmi_chip_name(device: u16) -> Option<&'static str> {
    NVHDMI_CODECS
        .iter()
        .find(|(id, _, _)| *id == device)
        .map(|(_, _, name)| *name)
}
