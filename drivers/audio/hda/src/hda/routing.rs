// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors

//! BIOS pin defaults and connection-list routing. Linux references:
//! sound/hda/codecs/generic.c::{look_for_dac,try_assign_dacs,fill_and_eval_dacs}
//! at b90c984d615e8ce2af96f5b1411a962d83fed2ad; generic parser Copyright
//! (c) 2004 Takashi Iwai <tiwai@suse.de>, GPL-2.0-or-later. NARF routes
//! through owned widget graphs and its own command transport.
use super::*;
use crate::hda_codec::{self, AudioPath, WidgetType};
use alloc::vec::Vec;
use narf_drivers_sound::format::{pack_sdfmt, HwParams, SampleFormat, SampleRate};

#[derive(Debug, Clone)]
pub(super) struct Path {
    pub codec: usize,
    pub nodes: AudioPath,
}
impl IntelHda {
    pub(super) fn discover_paths(&mut self) {
        for (index, graph) in self.graphs.iter().enumerate() {
            // An Intel HDMI/DP codec bound to the display's audio component:
            // every connected digital port, each with its own converter.
            // Unbound, it keeps the generic walk below, which finds nothing
            // on a digital-only codec.
            if super::intelhdmi::bound_graph_model(graph).is_some() {
                if self.stream_counts().1 != 0 {
                    for nodes in super::intelhdmi::intel_output_paths(graph) {
                        self.outputs.push(Path {
                            codec: index,
                            nodes,
                        });
                    }
                }
                continue;
            }
            // GPU HDMI/DP audio: every connected digital port, no
            // analog. An NVIDIA codec with no digital pin is not an
            // HDMI codec (an MCP board codec) and keeps the generic
            // walk below.
            if hda_codec::is_ati_hdmi(graph) || hda_codec::is_nv_hdmi(graph) {
                let digital = if self.stream_counts().1 != 0 {
                    hda_codec::find_digital_output_paths(graph)
                } else {
                    Vec::new()
                };
                if hda_codec::is_ati_hdmi(graph) || !digital.is_empty() {
                    for nodes in digital {
                        self.outputs.push(Path {
                            codec: index,
                            nodes,
                        });
                    }
                    continue;
                }
            }
            if self.stream_counts().1 != 0 {
                for nodes in hda_codec::find_analog_output_paths(graph) {
                    self.outputs.push(Path {
                        codec: index,
                        nodes,
                    });
                }
            }
            if self.stream_counts().0 != 0 {
                for nodes in hda_codec::find_input_paths(graph) {
                    self.inputs.push(Path {
                        codec: index,
                        nodes,
                    });
                }
            }
        }
        if self.input.lock().is_none() {
            *self.input.lock() = self.inputs.first().cloned();
        }
    }
    /// The `AC_PAR_PCM` rate bit for `rate`. Linux
    /// `snd_hdac_query_supported_pcm` (`sound/hda/core/device.c`)
    /// walks `rate_bits[]` in order — 8k, 11.025k, 16k, 22.05k, 32k,
    /// 44.1k, 48k, 88.2k, 96k, 176.4k, 192k — testing bit `i` of the
    /// parameter word. HDA has no 5.5125 kHz.
    pub(super) fn pcm_rate_bit(rate: SampleRate) -> u32 {
        1 << match rate {
            SampleRate::R5512 => return 0,
            SampleRate::R8000 => 0,
            SampleRate::R11025 => 1,
            SampleRate::R16000 => 2,
            SampleRate::R22050 => 3,
            SampleRate::R32000 => 4,
            SampleRate::R44100 => 5,
            SampleRate::R48000 => 6,
            SampleRate::R88200 => 7,
            SampleRate::R96000 => 8,
            SampleRate::R176400 => 9,
            SampleRate::R192000 => 10,
        }
    }

    /// Rates every routed converter in `capture`'s direction can
    /// configure, from the same `AC_PAR_PCM` word as
    /// [`Self::query_supported_formats`]. Empty when the direction
    /// has no usable path or the query fails; callers fall back to
    /// 48 kHz rather than offering nothing. ATI HDMI converters
    /// under-advertise and are skipped — their rates come from the
    /// sink's ELD, as in Linux.
    pub(super) fn query_supported_rates(&self, capture: bool) -> Vec<SampleRate> {
        let input = self.input.lock().clone();
        let paths: Vec<&Path> = if capture {
            input.iter().collect()
        } else {
            self.outputs.iter().collect()
        };
        if paths.is_empty() {
            return Vec::new();
        }
        let mut supported = alloc::vec![
            SampleRate::R44100,
            SampleRate::R48000,
            SampleRate::R88200,
            SampleRate::R96000,
            SampleRate::R176400,
            SampleRate::R192000,
        ];
        for path in paths {
            let Some(graph) = self.graphs.get(path.codec) else {
                return Vec::new();
            };
            // GPU HDMI rates come from the sink's ELD, not the
            // converter's AC_PAR_PCM word (Linux generic HDMI).
            if hda_codec::is_ati_hdmi(graph) || hda_codec::is_nv_hdmi(graph) {
                continue;
            }
            let Some(converter) = graph.widget(path.nodes.converter_nid) else {
                return Vec::new();
            };
            let caps_nid = if converter.caps.format_override() {
                converter.nid
            } else {
                graph.afg_nid
            };
            let (Ok(pcm), Ok(formats)) = (
                self.verb(graph.addr, caps_nid, VERB_GET_PARAMETER | 0x0a),
                self.verb(graph.addr, caps_nid, VERB_GET_PARAMETER | 0x0b),
            ) else {
                return Vec::new();
            };
            if formats & 1 == 0 {
                return Vec::new();
            }
            supported.retain(|rate| pcm & Self::pcm_rate_bit(*rate) != 0);
        }
        supported
    }

    /// The `AC_PAR_PCM` (parameter 0x0a) size bits for `format`.
    ///
    /// Linux reads the same word in `snd_hdac_query_supported_pcm`
    /// (sound/hda/hdac_device.c) to build a PCM's format constraint:
    /// bit 17 is 16-bit, and S32_LE is offered when any of the
    /// 20/24/32 size bits (18/19/20) is set, with the stream width
    /// capped at the codec's widest (`snd_hdac_calc_stream_format`:
    /// `maxbps` 20/24/32 selects `AC_FMT_BITS_20/24/32`). S20_LE /
    /// S24_LE are not offered: HDA samples are MSB-aligned, so the
    /// 20/24-bit widths ride in the S32_LE container. Shared by the
    /// capability query and by `configure_paths`'s enforcement so
    /// the set a card ADVERTISES and the set it ACCEPTS are the
    /// same set.
    fn pcm_size_bit(format: SampleFormat) -> Option<u32> {
        match format {
            SampleFormat::S16LE => Some(1 << 17),
            SampleFormat::S32LE => Some((1 << 18) | (1 << 19) | (1 << 20)),
            _ => None,
        }
    }

    /// The widest sample width an `AC_PAR_PCM` word advertises
    /// (Linux `snd_hdac_query_supported_pcm`'s `bps`): 32, 24 or 20
    /// from size bits 20/19/18, `None` when it advertises none.
    fn pcm_max_bps(pcm: u32) -> Option<u32> {
        if pcm & (1 << 20) != 0 {
            Some(32)
        } else if pcm & (1 << 19) != 0 {
            Some(24)
        } else if pcm & (1 << 18) != 0 {
            Some(20)
        } else {
            None
        }
    }

    /// The SDnFMT/converter-format bits field for `format` at the
    /// resolved width `bps` (HDA section 3.3.41: 1=16, 2=20, 3=24,
    /// 4=32). Only S32_LE is capped; S16_LE is always 16.
    pub(super) fn fmt_bits_capped(format: SampleFormat, bps: u32) -> u16 {
        match (format, bps) {
            (SampleFormat::S32LE, 20) => 0b010,
            (SampleFormat::S32LE, 24) => 0b011,
            _ => format.fmt_bits(),
        }
    }

    /// The sample width one routed path can take for `params`:
    /// 16 for S16_LE, the codec's `AC_PAR_PCM` maximum for S32_LE
    /// (32 for the ATI HDMI grant, whose converters under-advertise).
    fn path_bps(&self, path: &Path, params: HwParams) -> Result<u32, HdaError> {
        if params.format == SampleFormat::S16LE {
            return Ok(16);
        }
        let graph = &self.graphs[path.codec];
        if hda_codec::is_ati_hdmi(graph) {
            return Ok(32);
        }
        let converter = graph
            .widget(path.nodes.converter_nid)
            .ok_or(HdaError::NoCodecs)?;
        let caps_nid = if converter.caps.format_override() {
            converter.nid
        } else {
            graph.afg_nid
        };
        let pcm = self.verb(graph.addr, caps_nid, VERB_GET_PARAMETER | 0x0a)?;
        Self::pcm_max_bps(pcm).ok_or(HdaError::NoOutputStream)
    }

    /// Formats every routed converter in `capture`'s direction can configure.
    ///
    /// Empty when the direction has no usable path, or when the codec query
    /// itself fails; the caller falls back to the driver's own default format
    /// rather than offering nothing.
    ///
    /// This must be answered from the codec, not from a fixed list. Advertising
    /// S32_LE on a codec whose `AC_PAR_PCM` word lacks bit 20 made `HW_REFINE`
    /// offer a point `HW_PARAMS` then rejected, and alsa-lib cannot recover
    /// from that: PipeWire negotiates the widest format on offer and its ALSA
    /// node dies with `set_hw_params: Invalid argument`, leaving the graph with
    /// a sink that never takes a quantum. QEMU's hda-duplex codec is exactly
    /// such a codec.
    pub(super) fn query_supported_formats(&self, capture: bool) -> Vec<SampleFormat> {
        let input = self.input.lock().clone();
        let paths: Vec<&Path> = if capture {
            input.iter().collect()
        } else {
            self.outputs.iter().collect()
        };
        if paths.is_empty() {
            return Vec::new();
        }
        let mut supported = alloc::vec![SampleFormat::S16LE, SampleFormat::S32LE];
        for path in paths {
            let Some(graph) = self.graphs.get(path.codec) else {
                return Vec::new();
            };
            let Some(converter) = graph.widget(path.nodes.converter_nid) else {
                return Vec::new();
            };
            let caps_nid = if converter.caps.format_override() {
                converter.nid
            } else {
                graph.afg_nid
            };
            // atihdmi_probe: ATI converters under-advertise; Linux grants
            // every rate, S16/S32 and eight channels regardless.
            if hda_codec::is_ati_hdmi(graph) {
                continue;
            }
            let (Ok(pcm), Ok(formats)) = (
                self.verb(graph.addr, caps_nid, VERB_GET_PARAMETER | 0x0a),
                self.verb(graph.addr, caps_nid, VERB_GET_PARAMETER | 0x0b),
            ) else {
                return Vec::new();
            };
            // Bit 0 of the stream-formats word is PCM. Rates are
            // queried separately (`query_supported_rates`); a codec
            // without 48 kHz still has formats worth advertising.
            if formats & 1 == 0 {
                return Vec::new();
            }
            supported
                .retain(|format| Self::pcm_size_bit(*format).is_some_and(|bit| pcm & bit != 0));
        }
        supported
    }

    pub(super) fn verb(&self, cad: u8, nid: u8, verb: u32) -> Result<u32, HdaError> {
        // SAFETY: this object's lifetime owns the controller and command ring.
        unsafe { self.send_verb(make_verb(cad, nid, verb)) }
    }
    /// [`Self::verb`] that sleeps on the response instead of spinning.
    pub(super) async fn verb_async(&self, cad: u8, nid: u8, verb: u32) -> Result<u32, HdaError> {
        // SAFETY: this object's lifetime owns the controller and command ring.
        unsafe { self.send_verb_async(make_verb(cad, nid, verb)) }.await
    }
    pub(super) fn configure_paths(&self, capture: bool, params: HwParams) -> Result<(), HdaError> {
        if capture {
            let path = self.input.lock().clone().ok_or(HdaError::NoOutputStream)?;
            let bps = self.path_bps(&path, params)?;
            self.stream_bps[1].store(bps, core::sync::atomic::Ordering::Release);
            self.configure_path(&path, 0, true, params, bps)?;
            // A jack-driven source switch must not reset the user's
            // capture gain: the stored state is re-applied after
            // every capture configuration, same as playback volume.
            self.apply_capture_gain()?;
            return Ok(());
        }
        if self.outputs.is_empty() {
            return Err(HdaError::NoOutputStream);
        }
        // Route to the HDMI/DP ports a monitor is on; detach the others'
        // converters so a port that lost its sink stops taking the stream.
        self.refresh_hdmi(false)?;
        let routed = self.pcm_outputs();
        // One stream format for every routed converter: the width
        // is the minimum across them, as Linux's per-PCM `bps`.
        let mut bps = 32;
        for (index, path) in self.outputs.iter().enumerate() {
            if routed.contains(&index) {
                bps = bps.min(self.path_bps(path, params)?);
            }
        }
        self.stream_bps[0].store(bps, core::sync::atomic::Ordering::Release);
        for (index, path) in self.outputs.iter().enumerate() {
            if routed.contains(&index) {
                self.configure_path(path, index, false, params, bps)?;
            } else {
                let graph = &self.graphs[path.codec];
                self.verb(
                    graph.addr,
                    path.nodes.converter_nid,
                    VERB_SET_CONVERTER_STREAM,
                )?;
            }
        }
        self.apply_volumes()?;
        self.refresh_jacks()?;
        Ok(())
    }
    /// Power, select, unmute and format one path; `output` indexes
    /// `self.outputs` for playback.
    pub(super) fn configure_path(
        &self,
        path: &Path,
        output: usize,
        capture: bool,
        params: HwParams,
        bps: u32,
    ) -> Result<(), HdaError> {
        let graph = &self.graphs[path.codec];
        let cad = graph.addr;
        let converter = graph
            .widget(path.nodes.converter_nid)
            .ok_or(HdaError::NoCodecs)?;
        let ati = hda_codec::is_ati_hdmi(graph);
        let nv = hda_codec::is_nv_hdmi(graph) && self.hdmi_pcm_of_output(output).is_some();
        let intel = super::intelhdmi::bound_graph_model(graph).is_some()
            && self.hdmi_pcm_of_output(output).is_some();
        // GPU HDMI converters take their channel count from the
        // channel-count verb at prepare, whatever the widget caps
        // advertise (Linux generic HDMI).
        if !ati && !nv && converter.caps.channels() < params.channels.count() {
            return Err(HdaError::NoOutputStream);
        }
        let caps_nid = if converter.caps.format_override() {
            converter.nid
        } else {
            graph.afg_nid
        };
        let Some(bits) = Self::pcm_size_bit(params.format) else {
            return Err(HdaError::NoOutputStream);
        };
        if !ati {
            let pcm = self.verb(cad, caps_nid, VERB_GET_PARAMETER | 0x0a)?;
            let formats = self.verb(cad, caps_nid, VERB_GET_PARAMETER | 0x0b)?;
            if pcm & Self::pcm_rate_bit(params.rate) == 0 || pcm & bits == 0 || formats & 1 == 0 {
                return Err(HdaError::NoOutputStream);
            }
        }
        if intel {
            self.intel_before_d0(graph)?;
        }
        self.verb(cad, graph.afg_nid, 0x705 << 8)?;
        super::runtime::delay_us(1000);
        let mut nodes = Vec::new();
        if capture {
            nodes.push(path.nodes.converter_nid);
            nodes.extend_from_slice(&path.nodes.chain);
            nodes.push(path.nodes.pin_nid);
        } else {
            nodes.push(path.nodes.pin_nid);
            nodes.extend_from_slice(&path.nodes.chain);
            nodes.push(path.nodes.converter_nid);
        }
        for (position, &nid) in nodes.iter().enumerate() {
            let widget = graph.widget(nid).ok_or(HdaError::NoCodecs)?;
            if widget.caps.power_ctrl() {
                self.verb(cad, nid, 0x705 << 8)?;
            }
            let selected = nodes
                .get(position + 1)
                .and_then(|next| widget.connections.iter().position(|n| n == next));
            if let Some(selected) = selected {
                if widget.ty() != WidgetType::AudioMixer {
                    self.verb(cad, nid, (0x701 << 8) | selected as u32)?;
                }
                if let Some(amp) = widget.in_amp {
                    if selected > 15 {
                        return Err(HdaError::NoOutputStream);
                    }
                    // Mute unused mixer inputs to avoid unintended analog loops.
                    for input in 0..widget.connections.len().min(16) {
                        let gain = amp.offset.min(amp.num_steps) as u32;
                        let mute = if input == selected { 0 } else { 0x80 };
                        self.verb(
                            cad,
                            nid,
                            VERB_SET_AMP_GAIN_MUTE | 0x7000 | ((input as u32) << 8) | gain | mute,
                        )?;
                    }
                }
            }
            if let Some(amp) = widget.out_amp {
                self.verb(
                    cad,
                    nid,
                    VERB_SET_AMP_GAIN_MUTE | 0xb000 | amp.offset.min(amp.num_steps) as u32,
                )?;
            }
        }
        let pin = graph.widget(path.nodes.pin_nid).ok_or(HdaError::NoCodecs)?;
        let caps = pin.pin_caps.unwrap_or(0);
        if caps & (1 << 16) != 0 {
            let old = self.verb(cad, pin.nid, 0xf0c << 8)?;
            self.verb(cad, pin.nid, (0x70c << 8) | (old & 7) | 2)?;
        }
        let ctl = if capture {
            // Prefer 80% VREF, then 50%, only when advertised.
            0x20 | if caps & (1 << 12) != 0 {
                4
            } else if caps & (1 << 9) != 0 {
                1
            } else {
                0
            }
        } else if pin.pin_config.is_some_and(|p| p.default_device == 2) {
            0xc0
        } else {
            0x40
        };
        self.verb(cad, pin.nid, VERB_SET_PIN_WIDGET_CONTROL | ctl)?;
        // AC_FMT_TYPE_NON_PCM (snd_hdac_spdif_stream_format). The
        // bits field is capped at the resolved width, matching
        // SDnFMT at stream prepare.
        let mut format = pack_sdfmt(params.format, params.rate, params.channels) as u32;
        format =
            (format & !(0b111 << 4)) | (u32::from(Self::fmt_bits_capped(params.format, bps)) << 4);
        if ati {
            let spk_alloc = self.hdmi_sink(output).map_or(0, |sink| sink.spk_alloc);
            let channels = params.channels.count();
            self.ati_hdmi_prepare(graph, &path.nodes, output, channels, spk_alloc)?;
            if self
                .hdmi_pcm_of_output(output)
                .is_some_and(|pcm| self.hdmi_state(pcm).non_pcm)
            {
                format |= 0x8000;
            }
        } else if intel {
            let channels = params.channels.count();
            self.intel_hdmi_prepare(graph, &path.nodes, output, channels, params.rate.hz())?;
            if self
                .hdmi_pcm_of_output(output)
                .is_some_and(|pcm| self.hdmi_state(pcm).non_pcm)
            {
                format |= 0x8000;
            }
        } else if nv {
            let spk_alloc = self.hdmi_sink(output).map_or(0, |sink| sink.spk_alloc);
            let channels = params.channels.count();
            self.nv_hdmi_prepare(graph, &path.nodes, output, channels, spk_alloc)?;
            if self
                .hdmi_pcm_of_output(output)
                .is_some_and(|pcm| self.hdmi_state(pcm).non_pcm)
            {
                format |= 0x8000;
            }
        }
        self.verb(cad, converter.nid, VERB_SET_CONVERTER_FORMAT | format)?;
        self.verb(
            cad,
            converter.nid,
            VERB_SET_CONVERTER_STREAM | if capture { 0x20 } else { 0x10 },
        )?;
        // Linux `hda_cvt_setup`: remembered for the cleanup at codec suspend.
        self.note_cvt_setup(cad, converter.nid);
        Ok(())
    }
    /// Linux atihdmi_init plus snd_hda_hdmi_generic_pcm_prepare and
    /// atihdmi_setup_stream for one HDMI/DP port: zero downmix, per-channel
    /// remap mode (rev3+), snd_hda_hdmi_setup_audio_infoframe, then the
    /// ramp rate (rev3+; none for non-PCM), HBR for non-PCM 8-channel
    /// streams (atihdmi_pin_hbr_setup) and the converter's DIG1/DIG2
    /// (snd_hda_spdif_ctls_assign; DIGEN follows "IEC958 Playback Switch").
    fn ati_hdmi_prepare(
        &self,
        graph: &hda_codec::Codec,
        nodes: &AudioPath,
        output: usize,
        channels: u8,
        spk_alloc: u16,
    ) -> Result<(), HdaError> {
        const SET_DOWNMIX_INFO: u32 = 0x772;
        const GET_HBR_CONTROL: u32 = 0xf7c;
        const SET_HBR_CONTROL: u32 = 0x77c;
        const HBR_CAPABLE: u32 = 0x01;
        const HBR_ENABLE: u32 = 0x10;
        const SET_MULTICHANNEL_MODE: u32 = 0x789;
        const SET_RAMP_RATE: u32 = 0x770;
        if !(2..=8).contains(&channels) {
            return Err(HdaError::NoOutputStream);
        }
        let (cad, pin, cvt) = (graph.addr, nodes.pin_nid, nodes.converter_nid);
        let rev3 = hda_codec::ati_hdmi_rev3(graph);
        let index = self
            .hdmi_pcm_of_output(output)
            .ok_or(HdaError::NoOutputStream)?;
        let pcm = self.hdmi_state(index);
        self.verb(cad, pin, SET_DOWNMIX_INFO << 8)?;
        if rev3 {
            self.verb(cad, pin, (SET_MULTICHANNEL_MODE << 8) | 1)?;
        }
        let ca = self.ati_hdmi_infoframe(graph, nodes, channels, spk_alloc, &pcm)?;
        // hdmi_setup_fake_chmap: the pin's PCM reports the layout it got.
        self.update_hdmi_state(index, |state| {
            if pcm.non_pcm || !state.chmap_set {
                state.chmap = super::hdmi::default_chmap(ca);
            }
        });
        if rev3 {
            let ramp = if pcm.non_pcm { 0 } else { 180 };
            self.verb(cad, cvt, (SET_RAMP_RATE << 8) | ramp)?;
        }
        // is_hbr_format: non-PCM with eight channels.
        let hbr = pcm.non_pcm && channels == 8;
        let control = self.verb(cad, pin, GET_HBR_CONTROL << 8)?;
        if control & HBR_CAPABLE != 0 {
            let next = if hbr {
                control | HBR_ENABLE
            } else {
                control & !HBR_ENABLE
            };
            if next != control {
                self.verb(cad, pin, (SET_HBR_CONTROL << 8) | (next & 0xff))?;
            }
        } else if hbr {
            return Err(HdaError::NoOutputStream);
        }
        self.verb(cad, cvt, (0x70d << 8) | u32::from(pcm.ctls & 0xff))?;
        self.verb(cad, cvt, (0x70e << 8) | u32::from(pcm.ctls >> 8))?;
        Ok(())
    }
    /// snd_hda_hdmi_setup_audio_infoframe on an ATI port: the CEA channel
    /// allocation (the user map's, or the sink's for its speakers and for
    /// non-PCM), the converter's channel count, the slot map and the CA
    /// the codec puts in the Audio InfoFrame. Returns the CA.
    pub(super) fn ati_hdmi_infoframe(
        &self,
        graph: &hda_codec::Codec,
        nodes: &AudioPath,
        channels: u8,
        spk_alloc: u16,
        pcm: &super::hdmi::Playback,
    ) -> Result<u8, HdaError> {
        const SET_CHANNEL_ALLOCATION: u32 = 0x771;
        let (cad, pin, cvt) = (graph.addr, nodes.pin_nid, nodes.converter_nid);
        let rev3 = hda_codec::ati_hdmi_rev3(graph);
        let ca = super::hdmi::stream_allocation(spk_alloc, channels, pcm);
        let active = super::hdmi::active_channels(ca);
        if self.verb(cad, cvt, 0xf2d << 8)? & 0xf != u32::from(active - 1) {
            self.verb(cad, cvt, (0x72d << 8) | u32::from(active - 1))?;
        }
        for entry in super::hdmi::slot_entries(ca, channels, pcm) {
            if let Some((verb, setup)) = super::hdmi::ati_slot_verb(entry, rev3) {
                self.verb(cad, pin, (verb << 8) | setup)?;
            }
        }
        self.verb(cad, pin, (SET_CHANNEL_ALLOCATION << 8) | u32::from(ca))?;
        Ok(ca)
    }

    /// Linux `snd_hda_hdmi_generic_pcm_prepare` on an NVIDIA port
    /// (nvhdmi.c sets `dyn_pin_out`, the nvhdmi chmap ops,
    /// `nv_dp_workaround` and `link_down_at_suspend`; the generic
    /// HDMI core does the rest): the Audio InfoFrame setup, HBR
    /// pin EPT for an 8-channel non-PCM stream
    /// (`hdmi_pin_hbr_setup`) and the converter's DIG1/DIG2.
    /// `dyn_pin_out` is the pin-out enable `configure_path` just
    /// wrote, plus clearing it on idle pins that share this
    /// converter: every NVIDIA pin lists the same converters, so
    /// an idle pin left enabled on the active converter can steal
    /// the stream. `link_down_at_suspend` is the controller park
    /// at quiesce; `nv_dp_workaround` (re-sensing after a DP
    /// link change) has no display driver to trigger it yet.
    fn nv_hdmi_prepare(
        &self,
        graph: &hda_codec::Codec,
        nodes: &AudioPath,
        output: usize,
        channels: u8,
        spk_alloc: u16,
    ) -> Result<(), HdaError> {
        const AC_PINCAP_HBR: u32 = 1 << 27;
        const AC_PINCTL_EPT: u32 = 0x3;
        const AC_PINCTL_EPT_HBR: u32 = 3;
        if !(2..=8).contains(&channels) {
            return Err(HdaError::NoOutputStream);
        }
        let (cad, pin, cvt) = (graph.addr, nodes.pin_nid, nodes.converter_nid);
        let index = self
            .hdmi_pcm_of_output(output)
            .ok_or(HdaError::NoOutputStream)?;
        let pcm = self.hdmi_state(index);
        // Idle pins sharing this converter lose their out-enable.
        for path in &self.outputs {
            if path.codec == self.outputs[output].codec
                && path.nodes.converter_nid == cvt
                && path.nodes.pin_nid != pin
            {
                self.verb(cad, path.nodes.pin_nid, VERB_SET_PIN_WIDGET_CONTROL)?;
            }
        }
        let ca = self.nv_hdmi_infoframe(graph, nodes, channels, spk_alloc, &pcm)?;
        self.update_hdmi_state(index, |state| {
            if pcm.non_pcm || !state.chmap_set {
                state.chmap = super::hdmi::default_chmap(ca);
            }
        });
        let hbr = pcm.non_pcm && channels == 8;
        let caps = graph.widget(pin).and_then(|w| w.pin_caps).unwrap_or(0);
        if caps & AC_PINCAP_HBR != 0 {
            let ctl = self.verb(cad, pin, 0xf07 << 8)?;
            let next = (ctl & !AC_PINCTL_EPT) | if hbr { AC_PINCTL_EPT_HBR } else { 0 };
            if next != ctl {
                self.verb(cad, pin, VERB_SET_PIN_WIDGET_CONTROL | (next & 0xff))?;
            }
        } else if hbr {
            return Err(HdaError::NoOutputStream);
        }
        self.verb(cad, cvt, (0x70d << 8) | u32::from(pcm.ctls & 0xff))?;
        self.verb(cad, cvt, (0x70e << 8) | u32::from(pcm.ctls >> 8))?;
        Ok(())
    }
    /// `snd_hda_hdmi_setup_audio_infoframe` on an NVIDIA port: the
    /// CEA channel allocation, the converter's channel count, the
    /// ASP slot map on the converter
    /// (`snd_hdac_setup_channel_mapping`) and the CA verb the
    /// codec puts in the Audio InfoFrame. Returns the CA.
    pub(super) fn nv_hdmi_infoframe(
        &self,
        graph: &hda_codec::Codec,
        nodes: &AudioPath,
        channels: u8,
        spk_alloc: u16,
        pcm: &super::hdmi::Playback,
    ) -> Result<u8, HdaError> {
        const SET_CHANNEL_ALLOCATION: u32 = 0x771;
        const SET_HDMI_CHAN_SLOT: u32 = 0x734;
        let (cad, pin, cvt) = (graph.addr, nodes.pin_nid, nodes.converter_nid);
        let ca = super::hdmi::stream_allocation(spk_alloc, channels, pcm);
        let active = super::hdmi::active_channels(ca);
        if self.verb(cad, cvt, 0xf2d << 8)? & 0xf != u32::from(active - 1) {
            self.verb(cad, cvt, (0x72d << 8) | u32::from(active - 1))?;
        }
        for entry in super::hdmi::slot_entries(ca, channels, pcm) {
            self.verb(cad, cvt, (SET_HDMI_CHAN_SLOT << 8) | u32::from(entry))?;
        }
        self.verb(cad, pin, (SET_CHANNEL_ALLOCATION << 8) | u32::from(ca))?;
        Ok(ca)
    }
    pub(super) fn refresh_jacks(&self) -> Result<(), HdaError> {
        // As `refresh_hdmi`: wake a parked controller before the async
        // commands, which refuse one.
        self.ensure_active()?;
        narf_scheduler::block_on_spin(self.refresh_jacks_async())
    }
    /// `snd_hda_jack_report_sync`: re-read every jack and apply it (HDMI
    /// sinks, capture source, headphone automute).
    pub(super) async fn refresh_jacks_async(&self) -> Result<(), HdaError> {
        // HDMI/DP sinks come and go whether or not a stream is prepared.
        self.refresh_hdmi_async(true).await?;
        // Capture-source selection runs on every tick, independent of
        // playback state: a headset mic plugged while nothing plays
        // must already be the selected source when capture opens.
        // A sense failure keeps the current selection (fail-closed);
        // a running capture stream keeps its configured source until
        // its next configure, which reads the new selection.
        self.select_capture_source().await;
        if !self.streams[0]
            .lock()
            .ring
            .as_ref()
            .is_some_and(|r| r.prepared)
        {
            return Ok(());
        }
        let enabled = self.volume.lock().enabled;
        let mut headphones = false;
        for path in &self.outputs {
            let graph = &self.graphs[path.codec];
            let pin = graph.widget(path.nodes.pin_nid).ok_or(HdaError::NoCodecs)?;
            if pin.pin_config.is_some_and(|p| p.default_device == 2)
                && pin.pin_caps.unwrap_or(0) & 4 != 0
            {
                headphones |=
                    self.verb_async(graph.addr, pin.nid, 0xf09 << 8).await? & (1 << 31) != 0;
            }
        }
        for path in &self.outputs {
            let graph = &self.graphs[path.codec];
            let pin = graph.widget(path.nodes.pin_nid).ok_or(HdaError::NoCodecs)?;
            let role = pin.pin_config.map_or(0, |p| p.default_device);
            let ctl = if !enabled || (role == 1 && headphones) {
                0
            } else if role == 2 {
                0xc0
            } else {
                0x40
            };
            self.verb_async(graph.addr, pin.nid, VERB_SET_PIN_WIDGET_CONTROL | ctl)
                .await?;
        }
        Ok(())
    }
    /// Re-select the capture source from jack state. Rule, in order:
    /// a plugged presence-capable pin beats an unplugged one; ties
    /// break by class preference (Mic > Line > AUX) then discovery
    /// order. Pins without presence-detect capability never report
    /// plugged, so they keep their preference position when nothing
    /// is plugged and never displace a plugged pin. A sense failure
    /// keeps the current selection. The selection takes effect at
    /// the next capture configure; a running stream is untouched.
    pub(super) async fn select_capture_source(&self) {
        if self.inputs.is_empty() {
            return;
        }
        // Sense reads first, with no lock held.
        let mut plugged: Vec<bool> = Vec::new();
        for path in &self.inputs {
            let Some(graph) = self.graphs.get(path.codec) else {
                return;
            };
            let Some(pin) = graph.widget(path.nodes.pin_nid) else {
                return;
            };
            // Presence-detect capability, same bit the output
            // automute path uses.
            let senseable = pin.pin_caps.unwrap_or(0) & 4 != 0;
            if !senseable {
                plugged.push(false);
                continue;
            }
            match self.verb_async(graph.addr, pin.nid, 0xf09 << 8).await {
                Ok(reply) => plugged.push(reply & (1 << 31) != 0),
                Err(_) => return,
            }
        }
        let rank = |path: &Path| -> u8 {
            match self.graphs[path.codec]
                .widget(path.nodes.pin_nid)
                .and_then(|p| p.pin_config)
                .map_or(0, |p| p.default_device)
            {
                0xA => 0,
                0x8 => 1,
                0x9 => 2,
                _ => 3,
            }
        };
        let mut best: Option<usize> = None;
        let mut best_key = (true, u8::MAX, usize::MAX);
        for (index, path) in self.inputs.iter().enumerate() {
            let key = (!plugged[index], rank(path), index);
            if key < best_key {
                best_key = key;
                best = Some(index);
            }
        }
        if let Some(index) = best {
            let mut selected = self.input.lock();
            let changed = match selected.as_ref() {
                None => true,
                Some(cur) => {
                    cur.codec != self.inputs[index].codec
                        || cur.nodes.pin_nid != self.inputs[index].nodes.pin_nid
                }
            };
            if changed {
                *selected = Some(self.inputs[index].clone());
            }
        }
    }
    /// Configure the discovered analog output route at the baseline PCM format.
    /// # Safety
    /// Caller owns this controller and has stopped its output stream.
    pub unsafe fn setup_default_output_path(&self) -> Result<(u8, u8), HdaError> {
        self.configure_paths(false, super::stream::default_params())?;
        self.outputs
            .first()
            .map(|p| (p.nodes.converter_nid, p.nodes.pin_nid))
            .ok_or(HdaError::NoOutputStream)
    }
    /// # Safety
    /// Caller owns this controller and has stopped its output stream.
    pub unsafe fn bring_up_all_codecs(&self) -> Result<(), HdaError> {
        // SAFETY: The live controller owns the command rings; its command lease serializes access.
        unsafe { self.setup_default_output_path() }.map(|_| ())
    }
}

#[derive(Debug, Copy, Clone)]
pub(super) struct Volume {
    pub left: u8,
    pub right: u8,
    pub enabled: bool,
}

/// Per-route playback trims. The effective converter gain is
/// master × route / 87 and the path is muted when either mute is
/// set, so a route control left at its 87/87/enabled default changes
/// nothing — the master alone still drives the path.
#[derive(Debug, Copy, Clone)]
pub(super) struct RouteVolumes {
    pub headphone: Volume,
    pub speaker: Volume,
}

/// Capture gain state, in the same 0..87 ALSA-style units as
/// playback volume. `volume` attenuates from the ADC's 0 dB offset
/// down; `boost` lifts the mic pin's input amp from its 0 dB offset
/// up to its maximum step.
#[derive(Debug, Copy, Clone)]
pub(super) struct CaptureGain {
    pub volume: u8,
    pub boost: u8,
}
impl IntelHda {
    pub(super) fn mixer_controls(&self) -> Vec<narf_drivers_sound::mixer::ControlId> {
        use narf_drivers_sound::mixer::{ControlId, ControlKind};
        if self.outputs.is_empty() {
            return Vec::new();
        }
        let mut controls = Vec::new();
        // An HDMI-only codec has no Master controls (Linux patch_hdmi
        // creates none); the analog outputs carry them.
        let analog = self.analog_outputs();
        let analog_amps = analog.iter().all(|&output| {
            let path = &self.outputs[output];
            self.graphs[path.codec]
                .widget(path.nodes.converter_nid)
                .and_then(|w| w.out_amp)
                .is_some()
        });
        if !analog.is_empty() {
            if analog_amps {
                controls.push(ControlId {
                    index: 0,
                    kind: ControlKind::MasterVolume,
                });
            }
            controls.push(ControlId {
                index: 1,
                kind: ControlKind::MasterMute,
            });
        }
        if self.outputs.iter().any(|path| {
            self.graphs[path.codec]
                .widget(path.nodes.pin_nid)
                .is_some_and(|pin| {
                    pin.pin_config.is_some_and(|p| p.default_device == 2)
                        && pin.pin_caps.unwrap_or(0) & 4 != 0
                })
        }) {
            controls.push(ControlId {
                index: 2,
                kind: ControlKind::JackSense,
            });
        }
        // Per-route playback controls, one pair per route class whose
        // converter has an output amp to drive.
        let route_has_amp = |device: u8| {
            self.outputs.iter().any(|path| {
                self.graphs[path.codec]
                    .widget(path.nodes.pin_nid)
                    .is_some_and(|pin| pin.pin_config.is_some_and(|p| p.default_device == device))
                    && self.graphs[path.codec]
                        .widget(path.nodes.converter_nid)
                        .and_then(|w| w.out_amp)
                        .is_some()
            })
        };
        if route_has_amp(2) {
            controls.push(ControlId {
                index: 10,
                kind: ControlKind::HeadphoneVolume,
            });
            controls.push(ControlId {
                index: 11,
                kind: ControlKind::HeadphoneMute,
            });
        }
        if route_has_amp(1) {
            controls.push(ControlId {
                index: 12,
                kind: ControlKind::SpeakerVolume,
            });
            controls.push(ControlId {
                index: 13,
                kind: ControlKind::SpeakerMute,
            });
        }
        // Capture controls follow the currently selected input path,
        // so a jack-driven source switch re-publishes them for the
        // new source's amps.
        let current_path = self.input.lock().clone();
        if let Some(path) = current_path {
            if self.graphs[path.codec]
                .widget(path.nodes.converter_nid)
                .and_then(|w| w.in_amp)
                .is_some()
            {
                controls.push(ControlId {
                    index: 14,
                    kind: ControlKind::CaptureVolume,
                });
            }
            if self.graphs[path.codec]
                .widget(path.nodes.pin_nid)
                .is_some_and(|pin| {
                    pin.pin_config.is_some_and(|p| p.default_device == 0xA) && pin.in_amp.is_some()
                })
            {
                controls.push(ControlId {
                    index: 15,
                    kind: ControlKind::MicBoost,
                });
            }
        }
        // Per HDMI PCM (Linux snd_hda_hdmi_generic_build_controls): jack,
        // ELD, the IEC958 set and the channel map.
        let ports = self.hdmi.lock().len();
        for pcm in 0..ports {
            for kind in [
                ControlKind::HdmiJack,
                ControlKind::Eld,
                ControlKind::Iec958ConMask,
                ControlKind::Iec958ProMask,
                ControlKind::Iec958Default,
                ControlKind::Iec958Switch,
                ControlKind::ChannelMap,
            ] {
                controls.push(super::hdmi::hdmi_pcm_control(pcm, kind));
            }
        }
        controls
    }
    /// Program every routed output converter's output amp from the
    /// master and per-route states: effective gain is master ×
    /// route / 87, muted when either mute is set. Paths of other
    /// classes (line out, digital) use the master alone.
    fn apply_volumes(&self) -> Result<(), HdaError> {
        let master = *self.volume.lock();
        let routes = *self.route_volumes.lock();
        self.apply_volumes_with(&master, &routes)
    }
    /// `apply_volumes` over pending states, so `set_mixer` can
    /// program the hardware before committing the new state (a
    /// failed apply leaves the stored state untouched).
    fn apply_volumes_with(&self, master: &Volume, routes: &RouteVolumes) -> Result<(), HdaError> {
        for path in &self.outputs {
            let graph = &self.graphs[path.codec];
            let converter = graph
                .widget(path.nodes.converter_nid)
                .ok_or(HdaError::NoCodecs)?;
            let Some(amp) = converter.out_amp else {
                continue;
            };
            let pin_device = graph
                .widget(path.nodes.pin_nid)
                .and_then(|pin| pin.pin_config)
                .map_or(0, |p| p.default_device);
            let route = match pin_device {
                2 => Some(routes.headphone),
                1 => Some(routes.speaker),
                _ => None,
            };
            let (left, right, enabled) = match route {
                Some(r) => (
                    master.left as u32 * r.left as u32 / 87,
                    master.right as u32 * r.right as u32 / 87,
                    master.enabled && r.enabled,
                ),
                None => (master.left as u32, master.right as u32, master.enabled),
            };
            for (channel, value) in [(0x2000, left), (0x1000, right)] {
                let gain = amp.offset.min(amp.num_steps) as u32 * value / 87;
                self.verb(
                    graph.addr,
                    converter.nid,
                    VERB_SET_AMP_GAIN_MUTE
                        | 0x8000
                        | channel
                        | gain
                        | if enabled { 0 } else { 0x80 },
                )?;
            }
        }
        Ok(())
    }
    /// Program the selected capture path's amps from the stored
    /// capture gain: the ADC's input amp at the selected input
    /// (attenuation from its 0 dB offset) and, for a mic source,
    /// the mic pin's input amp (boost from its 0 dB offset up to
    /// its maximum step). Called after every capture configuration
    /// so the gain survives re-configuration; a path without the
    /// amp simply has nothing to program.
    fn apply_capture_gain(&self) -> Result<(), HdaError> {
        let gain = *self.capture_gain.lock();
        self.apply_capture_gain_with(&gain)
    }
    /// `apply_capture_gain` over a pending state, so `set_mixer`
    /// can program the hardware before committing the new state.
    fn apply_capture_gain_with(&self, gain: &CaptureGain) -> Result<(), HdaError> {
        let Some(path) = self.input.lock().clone() else {
            return Ok(());
        };
        let graph = &self.graphs[path.codec];
        let converter = graph
            .widget(path.nodes.converter_nid)
            .ok_or(HdaError::NoCodecs)?;
        if let Some(amp) = converter.in_amp {
            // The input index configure_path selected for this
            // converter: the next node on the capture chain, or the
            // pin for a direct path.
            let next = path
                .nodes
                .chain
                .first()
                .copied()
                .unwrap_or(path.nodes.pin_nid);
            if let Some(selected) = converter.connections.iter().position(|n| *n == next) {
                if selected <= 15 {
                    let steps = amp.offset.min(amp.num_steps) as u32 * gain.volume as u32 / 87;
                    self.verb(
                        graph.addr,
                        converter.nid,
                        VERB_SET_AMP_GAIN_MUTE | 0x7000 | ((selected as u32) << 8) | steps,
                    )?;
                }
            }
        }
        let pin = graph.widget(path.nodes.pin_nid).ok_or(HdaError::NoCodecs)?;
        if let Some(amp) = pin
            .in_amp
            .filter(|_| pin.pin_config.is_some_and(|p| p.default_device == 0xA))
        {
            let steps = amp.offset as u32
                + (amp.num_steps.saturating_sub(amp.offset)) as u32 * gain.boost as u32 / 87;
            self.verb(graph.addr, pin.nid, VERB_SET_AMP_GAIN_MUTE | 0x7000 | steps)?;
        }
        Ok(())
    }
    pub(super) fn get_mixer(
        &self,
        id: narf_drivers_sound::mixer::ControlId,
    ) -> Result<narf_drivers_sound::mixer::ControlValue, narf_drivers_sound::SoundError> {
        use narf_drivers_sound::{
            mixer::{ControlKind, ControlValue},
            SoundError,
        };
        if !self.mixer_controls().contains(&id) {
            return Err(SoundError::NoSuchControl);
        }
        match id.kind {
            ControlKind::MasterVolume => {
                let v = self.volume.lock();
                Ok(ControlValue::integer(v.left as i32, v.right as i32))
            }
            ControlKind::MasterMute => Ok(ControlValue::boolean(self.volume.lock().enabled)),
            ControlKind::HeadphoneVolume => {
                let v = self.route_volumes.lock().headphone;
                Ok(ControlValue::integer(v.left as i32, v.right as i32))
            }
            ControlKind::HeadphoneMute => Ok(ControlValue::boolean(
                self.route_volumes.lock().headphone.enabled,
            )),
            ControlKind::SpeakerVolume => {
                let v = self.route_volumes.lock().speaker;
                Ok(ControlValue::integer(v.left as i32, v.right as i32))
            }
            ControlKind::SpeakerMute => Ok(ControlValue::boolean(
                self.route_volumes.lock().speaker.enabled,
            )),
            ControlKind::CaptureVolume => {
                let g = self.capture_gain.lock();
                Ok(ControlValue::integer(g.volume as i32, g.volume as i32))
            }
            ControlKind::MicBoost => {
                let g = self.capture_gain.lock();
                Ok(ControlValue::integer(g.boost as i32, g.boost as i32))
            }
            ControlKind::JackSense => {
                let mut present = false;
                for path in &self.outputs {
                    let graph = &self.graphs[path.codec];
                    let pin = graph
                        .widget(path.nodes.pin_nid)
                        .ok_or(SoundError::BadState)?;
                    if pin.pin_config.is_some_and(|p| p.default_device == 2)
                        && pin.pin_caps.unwrap_or(0) & 4 != 0
                    {
                        present |= self
                            .verb(graph.addr, pin.nid, 0xf09 << 8)
                            .map_err(|_| SoundError::BadState)?
                            & (1 << 31)
                            != 0;
                    }
                }
                Ok(ControlValue::boolean(present))
            }
            ControlKind::HdmiJack => Ok(ControlValue::boolean(
                self.hdmi_port_jack(super::hdmi::hdmi_pcm_of(id.index)).0,
            )),
            ControlKind::Eld => Ok(ControlValue::bytes(
                &self.hdmi_port_jack(super::hdmi::hdmi_pcm_of(id.index)).1,
            )),
            ControlKind::Iec958ConMask => Ok(ControlValue::iec958(&super::hdmi::CON_MASK)),
            ControlKind::Iec958ProMask => Ok(ControlValue::iec958(&super::hdmi::PRO_MASK)),
            ControlKind::Iec958Default => {
                let state = self.hdmi_state(super::hdmi::hdmi_pcm_of(id.index));
                Ok(ControlValue::iec958(&state.status.to_le_bytes()))
            }
            ControlKind::Iec958Switch => {
                let state = self.hdmi_state(super::hdmi::hdmi_pcm_of(id.index));
                Ok(ControlValue::boolean(
                    state.ctls & super::hdmi::DIG1_ENABLE != 0,
                ))
            }
            ControlKind::ChannelMap => {
                let map = self.hdmi_state(super::hdmi::hdmi_pcm_of(id.index)).chmap;
                Ok(ControlValue::integers(&map.map(i32::from)))
            }
            // The HDA backend exposes no mic-mute or headset-button
            // control (the Realtek mixer surface owns
            // `ControlKind::MicMute`, the RT711 SoundWire consumer
            // owns `ControlKind::JackButton`, the AC'97 codecs the named
            // ones); these arms exist only
            // because the match is exhaustive. They are unreachable
            // in practice: `mixer_controls()` never lists either
            // kind, so the `contains` guard above rejects such an
            // id before the match.
            ControlKind::MicMute
            | ControlKind::JackButton
            | ControlKind::NamedInteger
            | ControlKind::NamedSwitch
            | ControlKind::NamedEnum => Err(SoundError::NoSuchControl),
        }
    }
    pub(super) fn set_mixer(
        &self,
        id: narf_drivers_sound::mixer::ControlId,
        value: narf_drivers_sound::mixer::ControlValue,
    ) -> Result<(), narf_drivers_sound::SoundError> {
        use narf_drivers_sound::{
            mixer::{ControlKind, ControlValue},
            SoundError,
        };
        if !self.mixer_controls().contains(&id) {
            return Err(SoundError::NoSuchControl);
        }
        let pcm = super::hdmi::hdmi_pcm_of(id.index);
        match (id.kind, value) {
            (ControlKind::Iec958Default, ControlValue::Iec958(status)) => {
                return self
                    .set_spdif_status(pcm, status)
                    .map_err(|_| SoundError::BadState);
            }
            (ControlKind::Iec958Switch, ControlValue::Boolean(enable)) => {
                return self
                    .set_spdif_enable(pcm, enable)
                    .map_err(|_| SoundError::BadState);
            }
            (ControlKind::ChannelMap, ControlValue::Integers { len, values }) => {
                return self.set_chmap(pcm, &values[..usize::from(len)]);
            }
            _ => {}
        }
        // Playback and capture volume groups: program the hardware
        // from the pending state first, commit only on success.
        // Each set touches only its own group, so a capture-path
        // fault cannot fail a playback control (and vice versa).
        let capture_arm = matches!(id.kind, ControlKind::CaptureVolume | ControlKind::MicBoost);
        let master = *self.volume.lock();
        let routes = *self.route_volumes.lock();
        let capture = *self.capture_gain.lock();
        let mut next_master = master;
        let mut next_routes = routes;
        let mut next_capture = capture;
        match (id.kind, value) {
            (ControlKind::MasterVolume, ControlValue::Integer { left, right })
                if (0..=87).contains(&left) && (0..=87).contains(&right) =>
            {
                next_master.left = left as u8;
                next_master.right = right as u8;
            }
            (ControlKind::MasterMute, ControlValue::Boolean(enabled)) => {
                next_master.enabled = enabled;
            }
            (ControlKind::HeadphoneVolume, ControlValue::Integer { left, right })
                if (0..=87).contains(&left) && (0..=87).contains(&right) =>
            {
                next_routes.headphone.left = left as u8;
                next_routes.headphone.right = right as u8;
            }
            (ControlKind::HeadphoneMute, ControlValue::Boolean(enabled)) => {
                next_routes.headphone.enabled = enabled;
            }
            (ControlKind::SpeakerVolume, ControlValue::Integer { left, right })
                if (0..=87).contains(&left) && (0..=87).contains(&right) =>
            {
                next_routes.speaker.left = left as u8;
                next_routes.speaker.right = right as u8;
            }
            (ControlKind::SpeakerMute, ControlValue::Boolean(enabled)) => {
                next_routes.speaker.enabled = enabled;
            }
            (ControlKind::CaptureVolume, ControlValue::Integer { left, right })
                if (0..=87).contains(&left) && (0..=87).contains(&right) =>
            {
                // The ADC input amp is a single gain stage, so the
                // left channel wins; get reports it on both channels.
                next_capture.volume = left as u8;
            }
            (ControlKind::MicBoost, ControlValue::Integer { left, right })
                if (0..=87).contains(&left) && (0..=87).contains(&right) =>
            {
                next_capture.boost = left as u8;
            }
            _ => return Err(SoundError::OutOfRange),
        }
        if capture_arm {
            self.apply_capture_gain_with(&next_capture)
                .map_err(|_| SoundError::BadState)?;
        } else {
            self.apply_volumes_with(&next_master, &next_routes)
                .map_err(|_| SoundError::BadState)?;
        }
        *self.volume.lock() = next_master;
        *self.route_volumes.lock() = next_routes;
        *self.capture_gain.lock() = next_capture;
        self.refresh_jacks().map_err(|_| SoundError::BadState)?;
        Ok(())
    }
}
