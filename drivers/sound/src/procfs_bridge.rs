// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! `/proc/asound/*` bridge — ALSA-compatible procfs entries.
//!
//! # Status
//!
//! Exposes ALSA-compatible `/proc/asound/*` entries via `narf-filesystem`'s
//! dynamic procfs registry (`register_proc`).
//!
//! ## What is implemented here
//!
//! This file provides:
//!
//! 1. `render_cards_list()` — the text body for `/proc/asound/cards`.
//!    Format: `" N [id           ]: driver - longname\n"`.
//!    Linux ref: `sound/core/init.c::snd_card_info_read`.
//!
//! 2. `render_version()` — the text body for `/proc/asound/version`.
//!    Always returns `"Advanced Linux Sound Architecture Driver Version k1.0.27.\n"`.
//!    Linux ref: `sound/core/info.c::snd_info_version_read`.
//!
//! 3. `render_codec_dump(card, codec_index)` — text body for
//!    `/proc/asound/card<N>/codec#<C>`.  Returns chip name + AFG widget
//!    count.  Linux ref: `sound/hda/hda_codec.c::hda_codec_info_read`.
//!
//! 4. `render_pcm_info(card, device, is_capture)` — text body for
//!    `/proc/asound/card<N>/pcm<M><P|C>/info`.  Returns basic PCM caps.
//!    Linux ref: `sound/core/pcm_info.c::snd_pcm_stream_proc_info_read`.
//!
//! ## Wiring into procfs
//!
//! `register_procfs_asound()` registers the above generators into `/proc/asound/*`
//! via `narf-filesystem`'s dynamic procfs registry (`register_proc`).

use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;

use narf_filesystem::procfs::{register_proc, ProcFile};

use crate::list_cards;

// ── /proc/asound/cards ────────────────────────────────────────────────

/// Generate the text body for `/proc/asound/cards`.
///
/// One line per card:
/// ```text
///  0 [HDA Intel PCH ]: HDA-Intel - HDA Intel PCH
///  1 [HDA AMD       ]: hda-amd - HDA AMD
/// ```
///
/// Linux ref: `sound/core/init.c::snd_card_info_read` (line ~780 in 6.9).
pub fn render_cards_list() -> String {
    let mut out = String::new();
    for card in list_cards() {
        // `"%2i [%-15s]: %s - %s\n"` then the long name indented 22
        // columns; the card name stands in for a backend without one.
        let long_name = crate::card_hardware(card.index)
            .and_then(|hardware| hardware.long_name())
            .unwrap_or_else(|| String::from(card.name));
        out.push_str(&format!(
            "{:2} [{:<15}]: {} - {}\n{:22}{}\n",
            card.index, card.id, card.driver, card.name, "", long_name
        ));
    }
    if out.is_empty() {
        out.push_str("--- no soundcards ---\n");
    }
    out
}

// ── /proc/asound/version ─────────────────────────────────────────────

/// Generate the text body for `/proc/asound/version`.
///
/// Linux ref: `sound/core/info.c::snd_info_version_read` — returns the
/// ALSA driver version string.  We report the canonical ALSA 1.0.27
/// string so tools that parse it by prefix don't reject the output.
pub fn render_version() -> String {
    "Advanced Linux Sound Architecture Driver Version k1.0.27.\n".into()
}

// ── /proc/asound/card<N>/codec#<C> ───────────────────────────────────

/// Generate the text body for `/proc/asound/card<N>/codec#<C>`.
///
/// Reports the codec chip name and AFG function-group count.
/// The real driver would walk the widget graph; we report what the
/// card registry knows (card name = codec chip string, one AFG).
///
/// Linux ref: `sound/hda/hda_codec.c::hda_codec_info_read`.
pub fn render_codec_dump(card_index: u32, codec_index: u32) -> String {
    // A codec driver renders its own codecs (Linux `print_codec_info`).
    if let Some(text) = crate::card_hardware(card_index).and_then(|hardware| {
        hardware
            .codec_proc()
            .into_iter()
            .find(|(addr, _)| u32::from(*addr) == codec_index)
            .map(|(_, text)| text)
    }) {
        return text;
    }
    let cards = list_cards();
    match cards.iter().find(|c| c.index == card_index) {
        None => format!("card {} not found\n", card_index),
        Some(card) => {
            let mut out = String::new();
            out.push_str(&format!("Codec: {}\n", card.name));
            out.push_str(&format!("Address: {}\n", codec_index));
            out.push_str(&format!("AFG Function Id: 0x1 (unsol {}: yes)\n", 1));
            // Number of sub-nodes in the root node (AFG is the root for HDA).
            // Report one output path + one input path as a proxy for the
            // real widget count — sufficient for tooling that just wants to
            // know the codec is alive.
            let widget_count = card.playback_count + card.capture_count;
            out.push_str("Default PCM:\n");
            out.push_str("  rates [0x0060]: 44100 48000\n");
            out.push_str("  bits [0x0006]: 16 24\n");
            out.push_str("  formats [0x00000001]: PCM\n");
            out.push_str(&format!("Node count: {}\n", widget_count));
            out
        }
    }
}

// ── /proc/asound/card<N>/pcm<M><P|C>/info ────────────────────────────

/// Generate the text body for `/proc/asound/card<N>/pcm<M><P|C>/info`.
///
/// Reports the PCM stream's capabilities: card name, device, sub-class,
/// supported rates and formats.
///
/// Linux ref: `sound/core/pcm_info.c::snd_pcm_stream_proc_info_read`.
pub fn render_pcm_info(card_index: u32, device: u32, is_capture: bool) -> String {
    let cards = list_cards();
    match cards.iter().find(|c| c.index == card_index) {
        None => format!("card {} not found\n", card_index),
        Some(card) => {
            let direction = if is_capture { "Capture" } else { "Playback" };
            let mut out = String::new();
            out.push_str(&format!("card: {}\n", card_index));
            out.push_str(&format!("device: {}\n", device));
            out.push_str("subdevice: 0\n");
            out.push_str(&format!("stream: {}\n", direction));
            let (id, name) = crate::pcm_names(card, device, is_capture);
            out.push_str(&format!("id: {}\n", id));
            out.push_str(&format!("name: {}\n", name));
            out.push_str("subname: \n");
            out.push_str("class: 0\n");
            out.push_str("subclass: 0\n");
            out.push_str("subdevices_count: 1\n");
            out.push_str("subdevices_avail: 1\n");
            out
        }
    }
}

// ── ProcFile adapters ─────────────────────────────────────────────────

#[derive(Debug)]
struct AsoundCardsFile;

impl ProcFile for AsoundCardsFile {
    fn read(&self) -> Vec<u8> {
        render_cards_list().into_bytes()
    }
}

#[derive(Debug)]
struct AsoundVersionFile;

impl ProcFile for AsoundVersionFile {
    fn read(&self) -> Vec<u8> {
        render_version().into_bytes()
    }
}

#[derive(Debug)]
struct AsoundCodecFile {
    card_index: u32,
    codec_index: u32,
}

impl ProcFile for AsoundCodecFile {
    fn read(&self) -> Vec<u8> {
        render_codec_dump(self.card_index, self.codec_index).into_bytes()
    }
}

/// `/proc/asound/card<N>/<name>` — a file the card's driver writes.
#[derive(Debug)]
struct AsoundDriverFile {
    card_index: u32,
    name: String,
}

impl ProcFile for AsoundDriverFile {
    fn read(&self) -> Vec<u8> {
        crate::card_hardware(self.card_index)
            .and_then(|hardware| hardware.proc_text(&self.name))
            .unwrap_or_default()
            .into_bytes()
    }
}

#[derive(Debug)]
struct AsoundPcmInfoFile {
    card_index: u32,
    device: u32,
    is_capture: bool,
}

impl ProcFile for AsoundPcmInfoFile {
    fn read(&self) -> Vec<u8> {
        render_pcm_info(self.card_index, self.device, self.is_capture).into_bytes()
    }
}

/// `/proc/asound/card<N>/id` (Linux `snd_card_id_read`).
#[derive(Debug)]
struct AsoundCardIdFile {
    card_index: u32,
}

impl ProcFile for AsoundCardIdFile {
    fn read(&self) -> Vec<u8> {
        list_cards()
            .iter()
            .find(|c| c.index == self.card_index)
            .map_or_else(Vec::new, |c| format!("{}\n", c.id).into_bytes())
    }
}

/// `/proc/asound/card<N>/pcm<M><p|c>/sub0/{hw_params,sw_params,status}`
/// (Linux `snd_pcm_substream_proc_init`), rendered from the open runtime.
#[derive(Debug)]
struct AsoundSubstreamFile {
    card_index: u32,
    device: u32,
    is_capture: bool,
    file: crate::alsa::SubstreamFile,
}

impl ProcFile for AsoundSubstreamFile {
    fn read(&self) -> Vec<u8> {
        crate::alsa::proc_substream(self.card_index, self.device, self.is_capture, self.file)
            .into_bytes()
    }
}

/// The `sub0` directory of one substream: `info` as the stream's, plus the
/// three runtime files.
fn register_substream_procfs(card_index: u32, device: u32, is_capture: bool) {
    let _shared = narf_lib::shared_alloc::SharedAllocScope::enter();
    let dir = format!(
        "asound/card{}/pcm{}{}/sub0",
        card_index,
        device,
        if is_capture { 'c' } else { 'p' }
    );
    register_proc(
        &format!("{}/info", dir),
        Arc::new(AsoundPcmInfoFile {
            card_index,
            device,
            is_capture,
        }),
    );
    for (name, file) in [
        ("hw_params", crate::alsa::SubstreamFile::HwParams),
        ("sw_params", crate::alsa::SubstreamFile::SwParams),
        ("status", crate::alsa::SubstreamFile::Status),
    ] {
        register_proc(
            &format!("{}/{}", dir, name),
            Arc::new(AsoundSubstreamFile {
                card_index,
                device,
                is_capture,
                file,
            }),
        );
    }
}

// ── Registration entry points ─────────────────────────────────────────

/// Register `/proc/asound/card<N>/*` entries for a single card.
pub fn register_card_procfs(card: &crate::CardInfo) {
    // Read by every task, whichever domain brings the card up.
    let _shared = narf_lib::shared_alloc::SharedAllocScope::enter();
    register_proc(
        &format!("asound/card{}/id", card.index),
        Arc::new(AsoundCardIdFile {
            card_index: card.index,
        }),
    );
    for m in crate::pcm_devices(card, false) {
        register_substream_procfs(card.index, m, false);
    }
    for m in crate::pcm_devices(card, true) {
        register_substream_procfs(card.index, m, true);
    }
    let hardware = crate::card_hardware(card.index);
    let own = hardware.as_ref().map_or(Vec::new(), |h| h.proc_files());
    for name in &own {
        register_proc(
            &format!("asound/card{}/{}", card.index, name),
            Arc::new(AsoundDriverFile {
                card_index: card.index,
                name: name.clone(),
            }),
        );
    }
    // One codec#A per codec the backend reports, codec#0 for a card whose
    // backend reports none and has no files of its own.
    let mut codecs: Vec<u32> = hardware
        .map(|hardware| {
            hardware
                .codec_proc()
                .iter()
                .map(|(addr, _)| u32::from(*addr))
                .collect()
        })
        .unwrap_or_default();
    if codecs.is_empty() && own.is_empty() {
        codecs.push(0);
    }
    for codec in codecs {
        register_proc(
            &format!("asound/card{}/codec#{}", card.index, codec),
            Arc::new(AsoundCodecFile {
                card_index: card.index,
                codec_index: codec,
            }),
        );
    }
    for m in crate::pcm_devices(card, false) {
        register_proc(
            &format!("asound/card{}/pcm{}p/info", card.index, m),
            Arc::new(AsoundPcmInfoFile {
                card_index: card.index,
                device: m,
                is_capture: false,
            }),
        );
    }
    for m in crate::pcm_devices(card, true) {
        register_proc(
            &format!("asound/card{}/pcm{}c/info", card.index, m),
            Arc::new(AsoundPcmInfoFile {
                card_index: card.index,
                device: m,
                is_capture: true,
            }),
        );
    }
}

/// Register `/proc/asound/*` entries.
///
/// Registers `/proc/asound/cards`, `/proc/asound/version`, and any
/// `/proc/asound/card<N>/*` entries for currently probed sound cards.
pub fn register_procfs_asound() {
    register_proc("asound/cards", Arc::new(AsoundCardsFile));
    register_proc("asound/version", Arc::new(AsoundVersionFile));
    for card in list_cards() {
        register_card_procfs(&card);
    }
}

// ── Tests ─────────────────────────────────────────────────────────────

#[cfg(test)]
mod procfs_bridge_tests {
    use super::*;
    use crate::register_card;

    fn setup() {
        crate::__reset_for_test();
        crate::mixer::__reset_for_test();
    }

    // Smoke: /proc/asound/cards format matches ALSA expected shape.
    #[test]
    fn cards_format_single_card() {
        setup();
        register_card("HDA-Intel", "HDA Intel PCH", "HDA Intel PCH", 0, 1, 1);
        let out = render_cards_list();
        // Expected: " 0 [HDA Intel PCH  ]: HDA-Intel - HDA Intel PCH"
        assert!(out.contains(" 0 ["), "cards missing ' 0 [': {:?}", out);
        assert!(
            out.contains("HDA-Intel"),
            "cards missing driver name: {:?}",
            out
        );
        assert!(
            out.contains("HDA Intel PCH"),
            "cards missing card name: {:?}",
            out
        );
    }

    // Smoke: /proc/asound/version returns ALSA-style header.
    #[test]
    fn version_returns_alsa_header() {
        let v = render_version();
        assert!(
            v.starts_with("Advanced Linux Sound Architecture"),
            "version string wrong: {:?}",
            v
        );
        assert!(v.contains("1.0.27"), "version missing 1.0.27: {:?}", v);
    }

    // Smoke: codec dump contains chip name.
    #[test]
    fn codec_dump_contains_chip_name() {
        setup();
        register_card("hda-intel", "HDA Intel PCH", "HDA Intel PCH", 0, 1, 1);
        let out = render_codec_dump(0, 0);
        assert!(
            out.contains("Codec:"),
            "codec dump missing 'Codec:': {:?}",
            out
        );
        assert!(
            out.contains("HDA Intel PCH"),
            "codec dump missing chip name: {:?}",
            out
        );
    }

    // Smoke: pcm info for playback.
    #[test]
    fn pcm_info_playback() {
        setup();
        register_card("hda-intel", "HDA Intel PCH", "HDA Intel PCH", 0, 1, 1);
        let out = render_pcm_info(0, 0, false);
        assert!(
            out.contains("Playback"),
            "pcm info missing 'Playback': {:?}",
            out
        );
        assert!(
            out.contains("card: 0"),
            "pcm info missing 'card: 0': {:?}",
            out
        );
    }

    // Smoke: multi-card cards list contains both entries.
    #[test]
    fn cards_format_two_cards() {
        setup();
        register_card("HDA-Intel", "HDA Intel PCH", "HDA Intel PCH", 0, 1, 1);
        register_card("hda-amd", "HDA AMD", "HDA AMD", 1, 1, 1);
        let out = render_cards_list();
        assert!(out.contains(" 0 ["), "missing card 0: {:?}", out);
        assert!(out.contains(" 1 ["), "missing card 1: {:?}", out);
        assert!(out.contains("HDA-Intel"), "missing Intel driver: {:?}", out);
        assert!(out.contains("hda-amd"), "missing AMD driver: {:?}", out);
    }
}
