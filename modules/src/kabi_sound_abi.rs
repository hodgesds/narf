// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The sound card's op-channel records (`kabi_ctl_abi.rs` has the channel
//! and its plumbing). Shared source, like `kabi_ptp_abi.rs`: the kernel
//! (`kabi_sound.rs`) and a module's OS layer compile it, its mount point
//! providing `super::abi` (the plumbing). It names no sound-crate type:
//! formats, rates, channel counts and mixer kinds cross as the plain
//! codes below, so a `.ko` needs no kernel crate to encode a card.
//!
//! The split mirrors Linux `sound/core`: the kernel owns the card
//! registry, the ALSA PCM/control surface and stream state
//! (`snd_card_register`, `snd_pcm_new`, `snd_ctl_add`); the module owns
//! the controller/codec and answers one op per `snd_pcm_ops` /
//! `snd_kcontrol` callback (`open`, `hw_params`, `prepare`, `trigger`,
//! `pointer`, copy-mode `copy`, control `get`/`put`). The card's static
//! half — identity, per-direction capabilities (`snd_pcm_hardware`),
//! default params and the control list — crosses once at registration,
//! as Linux copies it into `snd_card` / `snd_pcm_hardware`; everything
//! live is an op call. Sample data is copy-mode (the datapath ABI's
//! stage-0 rule): `SND_OP_WRITE` / `SND_OP_READ` carry the bytes, no
//! DMA buffer is shared with the module.

#![allow(dead_code)]

use alloc::string::String;
use alloc::vec::Vec;
use core::mem::size_of;

use super::abi::{Pod, Reader, Writer};

macro_rules! pod {
    ($($t:ty = $n:expr),* $(,)?) => {
        $(
            // SAFETY: integer / byte-array fields only, and the size assert
            // below proves there is no padding between or after them.
            unsafe impl Pod for $t {}
            const _: () = assert!(size_of::<$t>() == $n);
        )*
    };
}

// ── codes ───────────────────────────────────────────────────────────

/// Sample-format codes (mask bit = code): S16_LE, S20_LE (24-bit
/// container), S24_LE, S32_LE — the sound facade's `SampleFormat` set,
/// in declaration order.
pub const SND_FORMAT_S16LE: u32 = 0;
pub const SND_FORMAT_S20LE: u32 = 1;
pub const SND_FORMAT_S24LE: u32 = 2;
pub const SND_FORMAT_S32LE: u32 = 3;
/// Every format code a registration may name.
pub const SND_FORMAT_MASK_ALL: u32 = 0b1111;

/// Sample rates by mask bit, Hz: the HDA `SDxFMT` table the facade's
/// `SampleRate` carries (44.1 kHz and 48 kHz families).
pub const SND_RATES_HZ: [u32; 6] = [44_100, 48_000, 88_200, 96_000, 176_400, 192_000];

/// Channel counts by mask bit: mono, stereo, quad, 5.1, 7.1.
pub const SND_CHANNELS: [u32; 5] = [1, 2, 4, 6, 8];

/// Mixer control-kind codes, in the facade `ControlKind` declaration
/// order: MasterVolume, MasterMute, HeadphoneVolume, HeadphoneMute,
/// SpeakerVolume, SpeakerMute, MicBoost, MicMute, CaptureVolume,
/// JackSense, HdmiJack, Eld, Iec958ConMask, Iec958ProMask,
/// Iec958Default, Iec958Switch, ChannelMap.
pub const SND_CONTROL_KIND_COUNT: u32 = 17;

/// Control-value tags (`CSndControlValue::tag`).
pub const SND_VALUE_INTEGER: u32 = 0;
pub const SND_VALUE_BOOLEAN: u32 = 1;
pub const SND_VALUE_BYTES: u32 = 2;
pub const SND_VALUE_IEC958: u32 = 3;
pub const SND_VALUE_INTEGERS: u32 = 4;

// ── ops ─────────────────────────────────────────────────────────────

/// `snd_pcm_ops.open` ← [`CSndStream`] (`capture`, `device`) →
/// `CU32` stream id the module mints.
pub const SND_OP_OPEN: u32 = 1;
/// `snd_pcm_ops.close` ← [`CSndStream`].
pub const SND_OP_CLOSE: u32 = 2;
/// `snd_pcm_ops.hw_params` ← [`CSndStream`] + [`CSndParams`].
pub const SND_OP_CONFIGURE: u32 = 3;
/// `snd_pcm_ops.prepare` ← [`CSndStream`].
pub const SND_OP_PREPARE: u32 = 4;
/// `trigger(START)` ← [`CSndStream`].
pub const SND_OP_START: u32 = 5;
/// `trigger(STOP)` ← [`CSndStream`].
pub const SND_OP_STOP: u32 = 6;
/// Drain queued playback, then stop ← [`CSndStream`].
pub const SND_OP_DRAIN: u32 = 7;
/// `trigger(PAUSE_PUSH/RELEASE)` ← [`CSndStream`] (`arg` 1 = pause).
pub const SND_OP_PAUSE: u32 = 8;
/// Discard queued frames, keep position ← [`CSndStream`].
pub const SND_OP_RESET: u32 = 9;
/// Free-running underrun policy ← [`CSndStream`] (`arg` 1 = enable).
pub const SND_OP_FREE_RUNNING: u32 = 10;
/// `snd_pcm_ops.pointer` ← [`CSndStream`] → `CU64` frames.
pub const SND_OP_POINTER: u32 = 11;
/// Copy-mode playback ← [`CSndStream`] + sample bytes → `CU32` taken.
pub const SND_OP_WRITE: u32 = 12;
/// Copy-mode capture ← [`CSndReadReq`] → sample bytes.
pub const SND_OP_READ: u32 = 13;
/// Refresh submitted playback ← [`CSndOverwriteHead`] + sample bytes.
pub const SND_OP_OVERWRITE: u32 = 14;
/// `snd_kcontrol` get ← [`CSndControlReq`] → [`CSndControlValue`].
pub const SND_OP_GET_CONTROL: u32 = 15;
/// `snd_kcontrol` put ← [`CSndControlReq`] + [`CSndControlValue`].
pub const SND_OP_SET_CONTROL: u32 = 16;
/// TLV callback ← [`CSndControlReq`] → `u32` words, little-endian.
pub const SND_OP_CONTROL_TLV: u32 = 17;

// ── records ─────────────────────────────────────────────────────────

/// One direction's `snd_pcm_hardware`: format/rate/channel masks over
/// the code tables above plus DMA geometry ranges.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CSndCaps {
    pub format_mask: u32,
    pub rate_mask: u32,
    pub channel_mask: u32,
    pub period_frames_min: u32,
    pub period_frames_max: u32,
    pub periods_min: u32,
    pub periods_max: u32,
    pub buffer_bytes_min: u32,
    pub buffer_bytes_max: u32,
    pub period_byte_alignment: u32,
    /// `SNDRV_PCM_INFO_BATCH | BLOCK_TRANSFER` (pointer moves in
    /// transfer blocks).
    pub batch: u8,
    pub _pad: [u8; 3],
}

/// One `hw_params` selection.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CSndParams {
    pub format: u32,
    pub rate_hz: u32,
    pub channels: u32,
    pub period_size: u32,
    pub periods: u32,
}

/// The registration head; then `n_controls` × [`CSndControl`], then
/// six NUL-terminated strings: driver, id, name, long name, mixer
/// name, components (an empty long/mixer/components means none).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CSndCardHead {
    pub playback_count: u32,
    pub capture_count: u32,
    pub playback_caps: CSndCaps,
    pub capture_caps: CSndCaps,
    pub playback_default: CSndParams,
    pub capture_default: CSndParams,
    /// HW_REFINE offers non-interleaved access (Linux HDA does not).
    pub noninterleaved: u8,
    pub _pad: [u8; 3],
    pub n_controls: u32,
}

/// One mixer control in the registration list.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CSndControl {
    pub index: u32,
    pub kind: u32,
}

/// A stream op's head. `stream` is the module's id from
/// [`SND_OP_OPEN`] (unused there); `capture`/`device` name the PCM
/// device at open; `arg` carries PAUSE / FREE_RUNNING's flag.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CSndStream {
    pub stream: u32,
    pub capture: u32,
    pub device: u32,
    pub arg: u32,
}

/// [`SND_OP_READ`]'s request: at most `len` capture bytes.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CSndReadReq {
    pub stream: u32,
    pub len: u32,
}

/// [`SND_OP_OVERWRITE`]'s head, then the sample bytes; `frame` is the
/// absolute frame position the bytes refresh.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CSndOverwriteHead {
    pub stream: u32,
    pub _pad: u32,
    pub frame: u64,
}

/// One PCM device's static half (per-PCM caps/numbering/name,
/// #3963 slice 3): `capture` 0/1, the ALSA PCM device number
/// (Linux HDA numbers analog 0, 2, ... and HDMI 3, 7, 8, ...),
/// that device's own `snd_pcm_hardware`, and its `snd_pcm` name
/// (NUL-padded; empty = the card's name stands in). Carried in
/// the additive trailing registration section below.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CSndPcmDevice {
    pub capture: u32,
    pub device: u32,
    pub caps: CSndCaps,
    pub name: [u8; 32],
}

impl Default for CSndPcmDevice {
    fn default() -> Self {
        Self {
            capture: 0,
            device: 0,
            caps: CSndCaps::default(),
            name: [0; 32],
        }
    }
}

/// One control's ALSA id placement (`snd_ctl_elem_id`
/// device/index/name, #3963): `control_index` names the
/// registration control it places, `device`/`index` are the
/// element id's, and `name` (NUL-padded, empty = the kind's
/// own name) overrides the element name — Linux HDA's
/// per-PCM "HDMI/DP,pcm=7 Jack" shape. Carried in the
/// second additive trailing registration section.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CSndControlWire {
    pub control_index: u32,
    pub device: u32,
    pub index: u32,
    pub name: [u8; 44],
}

impl Default for CSndControlWire {
    fn default() -> Self {
        Self {
            control_index: 0,
            device: 0,
            index: 0,
            name: [0; 44],
        }
    }
}

/// A control op's head.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CSndControlReq {
    pub index: u32,
    pub kind: u32,
}

/// A control value. INTEGER uses `left`/`right`; BOOLEAN `left`
/// (0/1); BYTES `len` of `data`; IEC958 the first 24 bytes of `data`
/// (channel status); INTEGERS `len` little-endian `i32`s in `data`.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CSndControlValue {
    pub tag: u32,
    pub len: u32,
    pub left: i32,
    pub right: i32,
    pub data: [u8; 128],
}

impl Default for CSndControlValue {
    fn default() -> Self {
        Self {
            tag: 0,
            len: 0,
            left: 0,
            right: 0,
            data: [0; 128],
        }
    }
}

pod!(
    CSndCaps = 44,
    CSndParams = 20,
    CSndCardHead = 144,
    CSndControl = 8,
    CSndStream = 16,
    CSndReadReq = 8,
    CSndOverwriteHead = 16,
    CSndControlReq = 8,
    CSndControlValue = 144,
    CSndPcmDevice = 84,
    CSndControlWire = 56
);

/// A decoded registration (the card's static half).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SndCardInfo {
    pub driver: String,
    pub id: String,
    pub name: String,
    pub long_name: String,
    pub mixer_name: String,
    pub components: String,
    pub playback_count: u32,
    pub capture_count: u32,
    pub playback_caps: CSndCaps,
    pub capture_caps: CSndCaps,
    pub playback_default: CSndParams,
    pub capture_default: CSndParams,
    pub noninterleaved: bool,
    pub controls: Vec<CSndControl>,
    /// Per-PCM-device static halves; empty for a card whose PCMs
    /// all share the per-direction caps and `0..count` numbering
    /// (every registration encoded before this section existed).
    pub pcm_devices: Vec<CSndPcmDevice>,
    /// Per-control ALSA id placements; empty when every
    /// control sits at device 0, index 0 under its kind's
    /// name (every registration encoded before this section).
    pub control_wires: Vec<CSndControlWire>,
}

/// The registration encoding of `info` (the module side).
pub fn encode_card(info: &SndCardInfo) -> Vec<u8> {
    let mut w = Writer::new();
    w.pod(&CSndCardHead {
        playback_count: info.playback_count,
        capture_count: info.capture_count,
        playback_caps: info.playback_caps,
        capture_caps: info.capture_caps,
        playback_default: info.playback_default,
        capture_default: info.capture_default,
        noninterleaved: u8::from(info.noninterleaved),
        _pad: [0; 3],
        n_controls: info.controls.len() as u32,
    });
    for control in &info.controls {
        w.pod(control);
    }
    for s in [
        &info.driver,
        &info.id,
        &info.name,
        &info.long_name,
        &info.mixer_name,
        &info.components,
    ] {
        w.bytes(s.as_bytes());
        w.bytes(&[0]);
    }
    // Additive trailing section (#3963 slice 3): per-PCM-device
    // records. Omitted entirely when empty, so an encoding
    // without it is byte-identical to the original registration
    // and an older kernel (which ignores trailing bytes) still
    // registers the card with per-direction caps.
    if !info.pcm_devices.is_empty() || !info.control_wires.is_empty() {
        w.pod(&super::abi::CU32 {
            v: info.pcm_devices.len() as u32,
        });
        for device in &info.pcm_devices {
            w.pod(device);
        }
    }
    // Second additive trailing section: per-control id
    // placements, after the per-PCM section (whose count
    // word is present, possibly zero, whenever this section
    // is). Omitted when empty, byte-identical to before.
    if !info.control_wires.is_empty() {
        w.pod(&super::abi::CU32 {
            v: info.control_wires.len() as u32,
        });
        for wire in &info.control_wires {
            w.pod(wire);
        }
    }
    w.finish()
}

/// A registration from its encoding; `None` on any structural defect
/// (short record, control list overrunning the buffer, a missing or
/// non-UTF-8 identity string). Semantic bounds are the kernel's.
pub fn decode_card(b: &[u8]) -> Option<SndCardInfo> {
    let mut r = Reader::new(b);
    let head: CSndCardHead = r.pod()?;
    if head.n_controls > 64 {
        return None;
    }
    let mut controls = Vec::new();
    for _ in 0..head.n_controls {
        controls.push(r.pod::<CSndControl>()?);
    }
    let mut strings = Vec::new();
    let mut rest = r.rest();
    for _ in 0..6 {
        let end = rest.iter().position(|&c| c == 0)?;
        strings.push(String::from(core::str::from_utf8(&rest[..end]).ok()?));
        rest = &rest[end + 1..];
    }
    // Optional trailing per-PCM section; absent in every
    // encoding from before it existed. A present-but-defective
    // section (overrun, implausible count, trailing garbage)
    // refuses the whole registration rather than silently
    // dropping per-device caps the module meant to publish.
    let mut pcm_devices = Vec::new();
    let mut control_wires = Vec::new();
    if !rest.is_empty() {
        if rest.len() < 4 {
            return None;
        }
        let n = u32::from_le_bytes([rest[0], rest[1], rest[2], rest[3]]);
        if n > 16 || rest.len() < 4 + n as usize * size_of::<CSndPcmDevice>() {
            return None;
        }
        let mut r = Reader::new(&rest[4..4 + n as usize * size_of::<CSndPcmDevice>()]);
        for _ in 0..n {
            pcm_devices.push(r.pod::<CSndPcmDevice>()?);
        }
        rest = &rest[4 + n as usize * size_of::<CSndPcmDevice>()..];
        // Optional second trailing section: per-control id
        // placements. Present-but-defective refuses, as above.
        if !rest.is_empty() {
            if rest.len() < 4 {
                return None;
            }
            let n = u32::from_le_bytes([rest[0], rest[1], rest[2], rest[3]]);
            if n > 64 || rest.len() != 4 + n as usize * size_of::<CSndControlWire>() {
                return None;
            }
            let mut r = Reader::new(&rest[4..]);
            for _ in 0..n {
                control_wires.push(r.pod::<CSndControlWire>()?);
            }
        }
    }
    let mut strings = strings.into_iter();
    Some(SndCardInfo {
        driver: strings.next()?,
        id: strings.next()?,
        name: strings.next()?,
        long_name: strings.next()?,
        mixer_name: strings.next()?,
        components: strings.next()?,
        playback_count: head.playback_count,
        capture_count: head.capture_count,
        playback_caps: head.playback_caps,
        capture_caps: head.capture_caps,
        playback_default: head.playback_default,
        capture_default: head.capture_default,
        noninterleaved: head.noninterleaved != 0,
        controls,
        pcm_devices,
        control_wires,
    })
}
