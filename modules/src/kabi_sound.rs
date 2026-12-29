// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Kernel side of the sound exports (`kabi.rs`): a module's sound card
//! (`narf_snd_card_register` / `_unregister`, `narf_snd_control_changed`).
//!
//! The card is the sound facade's own `PcmDevice` over an [`OpChannel`]:
//! identity, per-direction capabilities, default params and the mixer
//! control list are the registration's static half (Linux's
//! `snd_card_register` + `snd_pcm_hardware` copy), each live operation
//! is one call of the module's callback (`snd_pcm_ops` / `snd_kcontrol`
//! get/put, encoded by [`snd_abi`]). The registry entry is the kernel's,
//! so `/dev/snd`, the ALSA PCM/control ioctls, mmap/poll and the
//! procfs/sysfs bridges are exactly a built-in driver's; the module
//! owns only the controller/codec behind the ops. Sample data crosses
//! copy-mode (`SND_OP_WRITE` / `SND_OP_READ`), as the datapath ABI's
//! first stage does for net frames — no DMA buffer is shared.
//!
//! This is the platform split the HDA/ACP `.ko` builds wait on: their
//! probe thunks return `-ENOSYS` today because the PCM datapath ABI
//! did not exist. It does now; porting each controller/codec body onto
//! it (plus the existing PCI/MMIO/DMA/IRQ exports) is the remainder,
//! and a probe must not register a card until its body can answer the
//! ops — no dead card is published here or there.
//!
//! ## Generation identity
//!
//! Every registration is stamped with a monotonic generation. The
//! module unregisters by `(card, generation)`, open streams capture
//! the generation, and retirement (unregister, or the device context's
//! retirement on unload/unbind) flips the card's retired flag before
//! the card leaves the facade registry. A stale generation — an
//! unregister racing a re-probe of the same function, a stream lease
//! outliving its card — is refused (`-ENOENT` / `BadState`) and never
//! reaches a successor card's callback, the fleet's answer to the
//! flag-only stop defect class.

use alloc::boxed::Box;
use alloc::string::String;
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use narf_drivers_sound::format::{ChannelCount, HwParams, SampleFormat, SampleRate};
use narf_drivers_sound::hardware::{ControlWire, PcmCapabilities, PcmDevice, PcmHardware};
use narf_drivers_sound::mixer::{ControlId, ControlKind, ControlValue};
use narf_drivers_sound::{CardInfo, SoundError};
use narf_lib::sync::IrqSafeSpinLock;

use crate::kabi_ctl::{abi, OpChannel};

/// The sound records (`modules/src/kabi_sound_abi.rs`).
#[path = "kabi_sound_abi.rs"]
pub mod snd_abi;

const ENOENT: i32 = -2;
const ENODEV: i32 = -19;
const EINVAL: i32 = -22;

/// Copy-mode chunk: one op call carries at most this many sample
/// bytes, so a period-sized write is a bounded number of calls.
const COPY_CHUNK: usize = 64 * 1024;

fn sound_error(errno: i32) -> SoundError {
    match errno {
        2 | 6 => SoundError::NoSuchControl,
        12 => SoundError::NoMemory,
        16 => SoundError::DeviceBusy,
        22 => SoundError::InvalidParams,
        34 => SoundError::OutOfRange,
        _ => SoundError::BadState,
    }
}

/// `&'static` copies of card identity strings (the facade's
/// `CardInfo` keeps them by reference, as Linux's `snd_card` fields
/// outlive any one registration): each distinct string is leaked once.
fn intern(s: &str) -> &'static str {
    static NAMES: IrqSafeSpinLock<narf_lib::tcb_arena::TcbVec<&'static str>> =
        IrqSafeSpinLock::new(narf_lib::tcb_arena::TcbVec::new());
    let mut g = NAMES.lock();
    if let Some(found) = g.iter().copied().find(|n| *n == s) {
        return found;
    }
    let leaked: &'static str = crate::leak_tcb_str(s);
    g.push(leaked);
    leaked
}

fn format_of(code: u32) -> Option<SampleFormat> {
    Some(match code {
        snd_abi::SND_FORMAT_S16LE => SampleFormat::S16LE,
        snd_abi::SND_FORMAT_S20LE => SampleFormat::S20LE,
        snd_abi::SND_FORMAT_S24LE => SampleFormat::S24LE,
        snd_abi::SND_FORMAT_S32LE => SampleFormat::S32LE,
        snd_abi::SND_FORMAT_U8 => SampleFormat::U8,
        _ => return None,
    })
}

fn format_code(format: SampleFormat) -> u32 {
    match format {
        SampleFormat::U8 => snd_abi::SND_FORMAT_U8,
        SampleFormat::S16LE => snd_abi::SND_FORMAT_S16LE,
        SampleFormat::S20LE => snd_abi::SND_FORMAT_S20LE,
        SampleFormat::S24LE => snd_abi::SND_FORMAT_S24LE,
        SampleFormat::S32LE => snd_abi::SND_FORMAT_S32LE,
    }
}

fn rate_of(hz: u32) -> Option<SampleRate> {
    Some(match hz {
        44_100 => SampleRate::R44100,
        48_000 => SampleRate::R48000,
        88_200 => SampleRate::R88200,
        96_000 => SampleRate::R96000,
        176_400 => SampleRate::R176400,
        192_000 => SampleRate::R192000,
        5_512 => SampleRate::R5512,
        8_000 => SampleRate::R8000,
        11_025 => SampleRate::R11025,
        16_000 => SampleRate::R16000,
        22_050 => SampleRate::R22050,
        32_000 => SampleRate::R32000,
        _ => return None,
    })
}

fn channels_of(count: u32) -> Option<ChannelCount> {
    Some(match count {
        1 => ChannelCount::Mono,
        2 => ChannelCount::Stereo,
        4 => ChannelCount::Quad,
        6 => ChannelCount::Surround51,
        8 => ChannelCount::Surround71,
        _ => return None,
    })
}

/// Mixer kind by code (the ABI file's append-only table: existing
/// codes never move when a kind is added mid-enum). A kind added to
/// the facade without a code here is simply not registrable from a
/// module yet.
fn kind_of(code: u32) -> Option<ControlKind> {
    Some(match code {
        0 => ControlKind::MasterVolume,
        1 => ControlKind::MasterMute,
        2 => ControlKind::HeadphoneVolume,
        3 => ControlKind::HeadphoneMute,
        4 => ControlKind::SpeakerVolume,
        5 => ControlKind::SpeakerMute,
        6 => ControlKind::MicBoost,
        7 => ControlKind::MicMute,
        8 => ControlKind::CaptureVolume,
        9 => ControlKind::JackSense,
        10 => ControlKind::HdmiJack,
        11 => ControlKind::Eld,
        12 => ControlKind::Iec958ConMask,
        13 => ControlKind::Iec958ProMask,
        14 => ControlKind::Iec958Default,
        15 => ControlKind::Iec958Switch,
        16 => ControlKind::ChannelMap,
        17 => ControlKind::JackButton,
        _ => return None,
    })
}

fn kind_code(kind: ControlKind) -> u32 {
    match kind {
        ControlKind::MasterVolume => 0,
        ControlKind::MasterMute => 1,
        ControlKind::HeadphoneVolume => 2,
        ControlKind::HeadphoneMute => 3,
        ControlKind::SpeakerVolume => 4,
        ControlKind::SpeakerMute => 5,
        ControlKind::MicBoost => 6,
        ControlKind::MicMute => 7,
        ControlKind::CaptureVolume => 8,
        ControlKind::JackSense => 9,
        ControlKind::HdmiJack => 10,
        ControlKind::Eld => 11,
        ControlKind::Iec958ConMask => 12,
        ControlKind::Iec958ProMask => 13,
        ControlKind::Iec958Default => 14,
        ControlKind::Iec958Switch => 15,
        ControlKind::ChannelMap => 16,
        ControlKind::JackButton => 17,
        // `kind_of` makes none of these for a module's card.
        ControlKind::NamedInteger | ControlKind::NamedSwitch | ControlKind::NamedEnum => u32::MAX,
    }
}

fn params_of(p: &snd_abi::CSndParams) -> Option<HwParams> {
    if p.period_size == 0 || p.periods == 0 {
        return None;
    }
    Some(HwParams {
        format: format_of(p.format)?,
        rate: rate_of(p.rate_hz)?,
        channels: channels_of(p.channels)?,
        period_size: p.period_size,
        periods: p.periods,
    })
}

fn params_record(p: HwParams) -> snd_abi::CSndParams {
    snd_abi::CSndParams {
        format: format_code(p.format),
        rate_hz: p.rate.hz(),
        channels: u32::from(p.channels.count()),
        period_size: p.period_size,
        periods: p.periods,
    }
}

/// A direction's capabilities, or `None` when the registration names
/// an empty/unknown mask or an inverted geometry range. A direction
/// with no PCMs still registers sane caps (the facade queries them
/// only for a direction that exists, but a zero mask is a defect in
/// the encoding either way).
fn caps_of(c: &snd_abi::CSndCaps) -> Option<PcmCapabilities> {
    if c.format_mask == 0
        || c.format_mask & !snd_abi::SND_FORMAT_MASK_ALL != 0
        || c.rate_mask == 0
        || c.rate_mask >> snd_abi::SND_RATES_HZ.len() != 0
        || c.channel_mask == 0
        || c.channel_mask >> snd_abi::SND_CHANNELS.len() != 0
        || c.period_frames_min == 0
        || c.period_frames_min > c.period_frames_max
        || c.periods_min == 0
        || c.periods_min > c.periods_max
        || c.buffer_bytes_min == 0
        || c.buffer_bytes_min > c.buffer_bytes_max
    {
        return None;
    }
    Some(PcmCapabilities {
        formats: (0..4)
            .filter(|code| c.format_mask & (1 << code) != 0)
            .filter_map(format_of)
            .collect(),
        rates: snd_abi::SND_RATES_HZ
            .iter()
            .enumerate()
            .filter(|(bit, _)| c.rate_mask & (1 << bit) != 0)
            .filter_map(|(_, hz)| rate_of(*hz))
            .collect(),
        channels: snd_abi::SND_CHANNELS
            .iter()
            .enumerate()
            .filter(|(bit, _)| c.channel_mask & (1 << bit) != 0)
            .filter_map(|(_, count)| channels_of(*count))
            .collect(),
        period_frames: (c.period_frames_min, c.period_frames_max),
        period_bytes: PcmCapabilities::ANY_BYTES,
        periods: (c.periods_min, c.periods_max),
        buffer_bytes: (c.buffer_bytes_min, c.buffer_bytes_max),
        period_byte_alignment: c.period_byte_alignment.max(1),
        batch: c.batch != 0,
    })
}

fn value_of(v: &snd_abi::CSndControlValue) -> Option<ControlValue> {
    Some(match v.tag {
        snd_abi::SND_VALUE_INTEGER => ControlValue::integer(v.left, v.right),
        snd_abi::SND_VALUE_BOOLEAN => ControlValue::boolean(v.left != 0),
        snd_abi::SND_VALUE_BYTES => ControlValue::bytes(v.data.get(..v.len as usize)?),
        snd_abi::SND_VALUE_IEC958 => ControlValue::iec958(&v.data[..24]),
        snd_abi::SND_VALUE_INTEGERS => {
            let len = v.len as usize;
            if len > narf_drivers_sound::mixer::INTEGERS_MAX {
                return None;
            }
            let mut values = [0i32; narf_drivers_sound::mixer::INTEGERS_MAX];
            for (i, slot) in values.iter_mut().take(len).enumerate() {
                let at = i * 4;
                *slot = i32::from_le_bytes([
                    v.data[at],
                    v.data[at + 1],
                    v.data[at + 2],
                    v.data[at + 3],
                ]);
            }
            ControlValue::Integers {
                len: len as u8,
                values,
            }
        }
        _ => return None,
    })
}

fn value_record(v: ControlValue) -> snd_abi::CSndControlValue {
    let mut out = snd_abi::CSndControlValue::default();
    match v {
        ControlValue::Integer { left, right } => {
            out.tag = snd_abi::SND_VALUE_INTEGER;
            out.left = left;
            out.right = right;
        }
        ControlValue::Boolean(b) => {
            out.tag = snd_abi::SND_VALUE_BOOLEAN;
            out.left = i32::from(b);
        }
        ControlValue::Bytes { len, data } => {
            out.tag = snd_abi::SND_VALUE_BYTES;
            out.len = u32::from(len);
            out.data = data;
        }
        ControlValue::Iec958(status) => {
            out.tag = snd_abi::SND_VALUE_IEC958;
            out.len = 24;
            out.data[..24].copy_from_slice(&status);
        }
        ControlValue::Integers { len, values } => {
            out.tag = snd_abi::SND_VALUE_INTEGERS;
            out.len = u32::from(len);
            for (i, value) in values.iter().take(len as usize).enumerate() {
                out.data[i * 4..i * 4 + 4].copy_from_slice(&value.to_le_bytes());
            }
        }
    }
    out
}

/// A module's sound card: the facade `PcmDevice` over its op channel.
struct ModuleCard {
    ch: OpChannel,
    generation: u64,
    retired: AtomicBool,
    playback_caps: PcmCapabilities,
    capture_caps: PcmCapabilities,
    playback_default: HwParams,
    capture_default: HwParams,
    noninterleaved: bool,
    controls: narf_lib::tcb_arena::TcbVec<ControlId>,
    /// Per-PCM-device static halves from the registration's
    /// trailing section: (capture, device, caps, name).
    pcm_devices: narf_lib::tcb_arena::TcbVec<(
        bool,
        u32,
        PcmCapabilities,
        Option<narf_lib::tcb_arena::TcbString>,
    )>,
    /// Per-control ALSA id placements from the registration's
    /// second trailing section: (control index, wire).
    control_wires: narf_lib::tcb_arena::TcbVec<(u32, ControlWire)>,
    long_name: Option<narf_lib::tcb_arena::TcbString>,
    mixer_name: Option<narf_lib::tcb_arena::TcbString>,
    components: Option<narf_lib::tcb_arena::TcbString>,
    /// Weak self-reference, set at registration: `PcmDevice::open`
    /// receives only `&self`, and the stream lease must keep the card
    /// (and its generation identity) alive without a cycle.
    self_weak: IrqSafeSpinLock<Option<Weak<ModuleCard>>>,
}

impl core::fmt::Debug for ModuleCard {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ModuleCard")
            .field("generation", &self.generation)
            .field("retired", &self.retired.load(Ordering::Acquire))
            .field("controls", &self.controls)
            .finish_non_exhaustive()
    }
}

impl ModuleCard {
    fn live(&self, generation: u64) -> bool {
        self.generation == generation && !self.retired.load(Ordering::Acquire)
    }

    fn call(&self, op: u32, req: &[u8]) -> Result<Vec<u8>, SoundError> {
        if self.retired.load(Ordering::Acquire) {
            return Err(SoundError::BadState);
        }
        self.ch.call(op, req).map_err(sound_error)
    }

    fn control_req(&self, id: ControlId) -> Result<Vec<u8>, SoundError> {
        if !self.controls.contains(&id) {
            return Err(SoundError::NoSuchControl);
        }
        Ok(abi::bytes_of(&snd_abi::CSndControlReq {
            index: id.index,
            kind: kind_code(id.kind),
        })
        .to_vec())
    }
}

impl PcmDevice for ModuleCard {
    fn capabilities(&self, capture: bool) -> PcmCapabilities {
        if capture {
            self.capture_caps.clone()
        } else {
            self.playback_caps.clone()
        }
    }

    fn device_capabilities(&self, capture: bool, device: u32) -> PcmCapabilities {
        self.pcm_devices
            .iter()
            .find(|(c, d, _, _)| *c == capture && *d == device)
            .map_or_else(
                || self.capabilities(capture),
                |(_, _, caps, _)| caps.clone(),
            )
    }

    fn pcm_devices(&self, capture: bool) -> Option<Vec<u32>> {
        let devices: Vec<u32> = self
            .pcm_devices
            .iter()
            .filter(|(c, _, _, _)| *c == capture)
            .map(|(_, d, _, _)| *d)
            .collect();
        (!devices.is_empty()).then_some(devices)
    }

    fn pcm_name(&self, capture: bool, device: u32) -> Option<String> {
        self.pcm_devices
            .iter()
            .find(|(c, d, _, _)| *c == capture && *d == device)
            .and_then(|(_, _, _, name)| name.as_ref().map(|n| String::from(n.as_str())))
    }

    fn controls(&self) -> Vec<ControlId> {
        self.controls.iter().cloned().collect()
    }

    fn control_wire(&self, id: ControlId) -> Option<ControlWire> {
        self.control_wires
            .iter()
            .find(|(index, _)| *index == id.index)
            .map(|(_, wire)| wire.clone())
    }

    fn long_name(&self) -> Option<String> {
        self.long_name.as_ref().map(|n| String::from(n.as_str()))
    }

    fn mixer_name(&self) -> Option<String> {
        self.mixer_name.as_ref().map(|n| String::from(n.as_str()))
    }

    fn components(&self) -> Option<String> {
        self.components.as_ref().map(|n| String::from(n.as_str()))
    }

    fn noninterleaved(&self) -> bool {
        self.noninterleaved
    }

    fn get_control(&self, id: ControlId) -> Result<ControlValue, SoundError> {
        let req = self.control_req(id)?;
        let reply = self.call(snd_abi::SND_OP_GET_CONTROL, &req)?;
        let record =
            abi::read_pod::<snd_abi::CSndControlValue>(&reply).ok_or(SoundError::BadState)?;
        value_of(&record).ok_or(SoundError::BadState)
    }

    fn set_control(&self, id: ControlId, value: ControlValue) -> Result<(), SoundError> {
        let mut req = self.control_req(id)?;
        req.extend_from_slice(abi::bytes_of(&value_record(value)));
        self.call(snd_abi::SND_OP_SET_CONTROL, &req).map(|_| ())
    }

    fn control_tlv(&self, id: ControlId) -> Result<Vec<u32>, SoundError> {
        let req = self.control_req(id)?;
        let reply = self.call(snd_abi::SND_OP_CONTROL_TLV, &req)?;
        if reply.len() % 4 != 0 {
            return Err(SoundError::BadState);
        }
        Ok(reply
            .chunks_exact(4)
            .map(|w| u32::from_le_bytes([w[0], w[1], w[2], w[3]]))
            .collect())
    }

    fn default_params(&self, capture: bool) -> HwParams {
        if capture {
            self.capture_default
        } else {
            self.playback_default
        }
    }

    fn open(&self, capture: bool, device: u32) -> Result<Box<dyn PcmHardware>, SoundError> {
        // The facade registry holds this card only while it is live,
        // but a lease can race retirement; the generation check is
        // the identity, the retired flag the stop.
        if !self.live(self.generation) {
            return Err(SoundError::BadState);
        }
        let req = snd_abi::CSndStream {
            stream: 0,
            capture: u32::from(capture),
            device,
            arg: 0,
        };
        let reply = self.call(snd_abi::SND_OP_OPEN, abi::bytes_of(&req))?;
        let stream = abi::read_pod::<abi::CU32>(&reply)
            .ok_or(SoundError::BadState)?
            .v;
        Ok(Box::new(ModuleStream {
            card: self.self_arc(),
            generation: self.generation,
            stream,
        }))
    }
}

impl ModuleCard {
    fn self_arc(&self) -> Arc<ModuleCard> {
        self.self_weak
            .lock()
            .as_ref()
            .and_then(Weak::upgrade)
            .unwrap_or_else(|| {
                // Unregistered between the facade lookup and here:
                // a retired stand-in whose ops all refuse, so the
                // stream lease is inert rather than dangling.
                Arc::new(ModuleCard {
                    ch: OpChannel::new(0, 0, inert_callback, 0),
                    generation: self.generation,
                    retired: AtomicBool::new(true),
                    playback_caps: self.playback_caps.clone(),
                    capture_caps: self.capture_caps.clone(),
                    playback_default: self.playback_default,
                    capture_default: self.capture_default,
                    noninterleaved: self.noninterleaved,
                    controls: narf_lib::tcb_arena::TcbVec::new(),
                    control_wires: narf_lib::tcb_arena::TcbVec::new(),
                    pcm_devices: narf_lib::tcb_arena::TcbVec::new(),
                    long_name: None,
                    mixer_name: None,
                    components: None,
                    self_weak: IrqSafeSpinLock::new(None),
                })
            })
    }
}

extern "C" fn inert_callback(
    _cookie: u64,
    _op: u32,
    _req: *const u8,
    _req_len: usize,
    _reply: *mut u8,
    _reply_cap: usize,
    _out_len: *mut usize,
) -> i32 {
    ENODEV
}

/// One open substream lease (`snd_pcm_substream`): captures the
/// card's generation at open; every op re-checks it, so a lease that
/// outlives unregister/unload refuses instead of calling into a
/// successor registration.
#[derive(Debug)]
struct ModuleStream {
    card: Arc<ModuleCard>,
    generation: u64,
    stream: u32,
}

impl ModuleStream {
    fn req(&self, arg: u32) -> snd_abi::CSndStream {
        snd_abi::CSndStream {
            stream: self.stream,
            capture: 0,
            device: 0,
            arg,
        }
    }

    fn op(&self, op: u32, arg: u32) -> Result<(), SoundError> {
        if !self.card.live(self.generation) {
            return Err(SoundError::BadState);
        }
        self.card
            .call(op, abi::bytes_of(&self.req(arg)))
            .map(|_| ())
    }
}

impl PcmHardware for ModuleStream {
    fn configure(&mut self, params: HwParams) -> Result<(), SoundError> {
        if !self.card.live(self.generation) {
            return Err(SoundError::BadState);
        }
        let mut req = abi::bytes_of(&self.req(0)).to_vec();
        req.extend_from_slice(abi::bytes_of(&params_record(params)));
        self.card.call(snd_abi::SND_OP_CONFIGURE, &req).map(|_| ())
    }

    fn prepare(&mut self) -> Result<(), SoundError> {
        self.op(snd_abi::SND_OP_PREPARE, 0)
    }

    fn start(&mut self) -> Result<(), SoundError> {
        self.op(snd_abi::SND_OP_START, 0)
    }

    fn stop(&mut self) -> Result<(), SoundError> {
        self.op(snd_abi::SND_OP_STOP, 0)
    }

    fn pointer(&self) -> u64 {
        if !self.card.live(self.generation) {
            return 0;
        }
        self.card
            .call(snd_abi::SND_OP_POINTER, abi::bytes_of(&self.req(0)))
            .ok()
            .and_then(|reply| abi::read_pod::<abi::CU64>(&reply))
            .map_or(0, |c| c.v)
    }

    fn write(&mut self, samples: &[u8]) -> Result<usize, SoundError> {
        if !self.card.live(self.generation) {
            return Err(SoundError::BadState);
        }
        let mut done = 0;
        while done < samples.len() {
            let chunk = &samples[done..samples.len().min(done + COPY_CHUNK)];
            let mut req = abi::bytes_of(&self.req(0)).to_vec();
            req.extend_from_slice(chunk);
            let reply = self.card.call(snd_abi::SND_OP_WRITE, &req)?;
            let taken = abi::read_pod::<abi::CU32>(&reply)
                .ok_or(SoundError::BadState)?
                .v as usize;
            if taken == 0 || taken > chunk.len() {
                // A module that takes nothing (or lies about it)
                // must not spin the copy loop.
                return if done > 0 {
                    Ok(done)
                } else {
                    Err(SoundError::BadState)
                };
            }
            done += taken;
            if taken < chunk.len() {
                break;
            }
        }
        Ok(done)
    }

    fn read(&mut self, out: &mut [u8]) -> Result<usize, SoundError> {
        if !self.card.live(self.generation) {
            return Err(SoundError::BadState);
        }
        let mut done = 0;
        while done < out.len() {
            let want = (out.len() - done).min(COPY_CHUNK);
            let req = snd_abi::CSndReadReq {
                stream: self.stream,
                len: want as u32,
            };
            let reply = self.card.call(snd_abi::SND_OP_READ, abi::bytes_of(&req))?;
            if reply.is_empty() || reply.len() > want {
                return if done > 0 {
                    Ok(done)
                } else if reply.is_empty() {
                    Ok(0)
                } else {
                    Err(SoundError::BadState)
                };
            }
            out[done..done + reply.len()].copy_from_slice(&reply);
            done += reply.len();
            if reply.len() < want {
                break;
            }
        }
        Ok(done)
    }

    fn drain(&mut self) -> Result<(), SoundError> {
        self.op(snd_abi::SND_OP_DRAIN, 0)
    }

    fn pause(&mut self, paused: bool) -> Result<(), SoundError> {
        self.op(snd_abi::SND_OP_PAUSE, u32::from(paused))
    }

    fn reset(&mut self) -> Result<(), SoundError> {
        self.op(snd_abi::SND_OP_RESET, 0)
    }

    fn free_running(&mut self, enabled: bool) -> Result<(), SoundError> {
        self.op(snd_abi::SND_OP_FREE_RUNNING, u32::from(enabled))
    }

    fn overwrite(&mut self, frame: u64, samples: &[u8]) -> Result<(), SoundError> {
        if !self.card.live(self.generation) {
            return Err(SoundError::BadState);
        }
        let head = snd_abi::CSndOverwriteHead {
            stream: self.stream,
            _pad: 0,
            frame,
        };
        let mut req = abi::bytes_of(&head).to_vec();
        req.extend_from_slice(samples);
        self.card.call(snd_abi::SND_OP_OVERWRITE, &req).map(|_| ())
    }
}

impl Drop for ModuleStream {
    fn drop(&mut self) {
        // Close only a still-live generation; a retired card's module
        // text may already be gone, and its channel refuses anyway.
        if self.card.live(self.generation) {
            let _ = self
                .card
                .call(snd_abi::SND_OP_CLOSE, abi::bytes_of(&self.req(0)));
        }
    }
}

struct SndReg {
    owner: u64,
    dev: u64,
    card_index: u32,
    generation: u64,
    card: Arc<ModuleCard>,
}

static CARDS: IrqSafeSpinLock<narf_lib::tcb_arena::TcbVec<SndReg>> =
    IrqSafeSpinLock::new(narf_lib::tcb_arena::TcbVec::new());
static NEXT_GENERATION: AtomicU64 = AtomicU64::new(1);

/// `snd_card_register`: the module's card in the facade registry;
/// returns its card index and the generation that names this
/// registration for unregister / control-changed.
pub(crate) fn card_register(
    owner: u64,
    dev: u64,
    info: &[u8],
    version: u32,
    callback: abi::CtlFn,
    cookie: u64,
) -> Result<(u32, u64), i32> {
    if version != abi::CTL_ABI_VERSION {
        return Err(abi::EPROTO);
    }
    // The card's capabilities and names are read by the sound core.
    let _shared = narf_lib::shared_alloc::SharedAllocScope::enter();
    let info = snd_abi::decode_card(info).ok_or(EINVAL)?;
    if info.driver.is_empty()
        || info.id.is_empty()
        || info.name.is_empty()
        || info.playback_count > 8
        || info.capture_count > 8
        || (info.playback_count == 0 && info.capture_count == 0)
    {
        return Err(EINVAL);
    }
    let playback_caps = caps_of(&info.playback_caps).ok_or(EINVAL)?;
    let capture_caps = caps_of(&info.capture_caps).ok_or(EINVAL)?;
    let playback_default = params_of(&info.playback_default).ok_or(EINVAL)?;
    let capture_default = params_of(&info.capture_default).ok_or(EINVAL)?;
    let mut controls = narf_lib::tcb_arena::TcbVec::new();
    for control in &info.controls {
        let id = ControlId {
            index: control.index,
            kind: kind_of(control.kind).ok_or(EINVAL)?,
        };
        if controls.contains(&id) {
            return Err(EINVAL);
        }
        controls.push(id);
    }
    let mut pcm_devices = narf_lib::tcb_arena::TcbVec::new();
    for device in &info.pcm_devices {
        if device.capture > 1 {
            return Err(EINVAL);
        }
        let capture = device.capture != 0;
        // ALSA PCM numbering bounds the facade enforces at
        // registration (playback < 16, capture < 14).
        if device.device >= if capture { 14 } else { 16 } {
            return Err(EINVAL);
        }
        if pcm_devices
            .iter()
            .any(|(c, d, _, _)| *c == capture && *d == device.device)
        {
            return Err(EINVAL);
        }
        let name_len = device
            .name
            .iter()
            .position(|&b| b == 0)
            .unwrap_or(device.name.len());
        let name = core::str::from_utf8(&device.name[..name_len]).map_err(|_| EINVAL)?;
        pcm_devices.push((
            capture,
            device.device,
            caps_of(&device.caps).ok_or(EINVAL)?,
            (!name.is_empty()).then(|| narf_lib::tcb_arena::TcbString::copy_from_str(name)),
        ));
    }
    let mut control_wires = narf_lib::tcb_arena::TcbVec::new();
    for wire in &info.control_wires {
        // The placement must name a registered control, sit
        // inside ALSA's device/index space, and be the only
        // placement for that control.
        if !controls.iter().any(|c| c.index == wire.control_index)
            || wire.device >= 16
            || wire.index >= 16
            || control_wires
                .iter()
                .any(|(index, _)| *index == wire.control_index)
        {
            return Err(EINVAL);
        }
        let name_len = wire
            .name
            .iter()
            .position(|&b| b == 0)
            .unwrap_or(wire.name.len());
        let name = core::str::from_utf8(&wire.name[..name_len]).map_err(|_| EINVAL)?;
        control_wires.push((
            wire.control_index,
            ControlWire {
                device: wire.device,
                index: wire.index,
                name: (!name.is_empty()).then(|| String::from(name)),
                iface: None,
            },
        ));
    }
    // `dev == 0` is a virtual card with no bus function (Linux's
    // platform device: snd-dummy), owned by the module execution
    // context itself. It needs no device context, and the owner's
    // unload sweep (`retire_owner`) is its retirement; a nonzero dev
    // must be a live context the caller probed.
    if dev != 0 && !narf_bus::driver_match::module_device_live(owner, dev) {
        return Err(ENODEV);
    }
    let generation = NEXT_GENERATION.fetch_add(1, Ordering::AcqRel);
    let card = narf_lib::sync::shared_arc(ModuleCard {
        ch: if dev == 0 {
            OpChannel::new_virtual(owner, callback, cookie)
        } else {
            OpChannel::new(owner, dev, callback, cookie)
        },
        generation,
        retired: AtomicBool::new(false),
        playback_caps,
        capture_caps,
        playback_default,
        capture_default,
        noninterleaved: info.noninterleaved,
        controls,
        pcm_devices,
        control_wires,
        long_name: (!info.long_name.is_empty())
            .then(|| narf_lib::tcb_arena::TcbString::copy_from_str(&info.long_name)),
        mixer_name: (!info.mixer_name.is_empty())
            .then(|| narf_lib::tcb_arena::TcbString::copy_from_str(&info.mixer_name)),
        components: (!info.components.is_empty())
            .then(|| narf_lib::tcb_arena::TcbString::copy_from_str(&info.components)),
        self_weak: IrqSafeSpinLock::new(None),
    });
    *card.self_weak.lock() = Some(Arc::downgrade(&card));
    // Publish in the registration table first: the facade may serve
    // an open the moment the card is visible there.
    CARDS.lock().push(SndReg {
        owner,
        dev,
        card_index: u32::MAX,
        generation,
        card: card.clone(),
    });
    let card_index = narf_drivers_sound::register_hardware_card(
        CardInfo {
            index: 0,
            driver: intern(&info.driver),
            id: intern(&info.id),
            name: intern(&info.name),
            playback_count: info.playback_count,
            capture_count: info.capture_count,
        },
        card,
    );
    if let Some(reg) = CARDS.lock().iter_mut().find(|r| r.generation == generation) {
        reg.card_index = card_index;
    }
    Ok((card_index, generation))
}

fn take(owner: u64, dev: u64, card: Option<(u32, u64)>) -> Vec<SndReg> {
    let mut g = CARDS.lock();
    let mut out = Vec::new();
    let mut i = 0;
    while i < g.len() {
        let r = &g[i];
        if r.owner == owner
            && r.dev == dev
            && card.is_none_or(|(index, generation)| {
                r.card_index == index && r.generation == generation
            })
        {
            out.push(g.swap_remove(i));
        } else {
            i += 1;
        }
    }
    out
}

fn release(regs: Vec<SndReg>) {
    for r in regs {
        // Retire first: open stream leases refuse from here on, and
        // no new op reaches the module while the card unpublishes.
        r.card.retired.store(true, Ordering::Release);
        if r.card_index != u32::MAX {
            narf_drivers_sound::unregister_hardware_card(r.card_index);
        }
        r.card.ch.retire();
    }
}

/// `snd_card_free` of the caller's `(card, generation)`; a stale
/// generation (already unregistered, or a successor's) is `-ENOENT`
/// and leaves the live card alone.
pub(crate) fn card_unregister(owner: u64, dev: u64, card: u32, generation: u64) -> i32 {
    let regs = take(owner, dev, Some((card, generation)));
    if regs.is_empty() {
        return ENOENT;
    }
    release(regs);
    0
}

/// `snd_ctl_notify` from the card's owner: a control changed on its
/// own (jack sense, ELD), not through a put.
pub(crate) fn control_changed(
    owner: u64,
    dev: u64,
    card: u32,
    generation: u64,
    control: snd_abi::CSndControl,
) -> i32 {
    let Some(kind) = kind_of(control.kind) else {
        return EINVAL;
    };
    let id = ControlId {
        index: control.index,
        kind,
    };
    let owns = CARDS.lock().iter().any(|r| {
        r.owner == owner
            && r.dev == dev
            && r.card_index == card
            && r.generation == generation
            && r.card.controls.contains(&id)
    });
    if !owns {
        return ENOENT;
    }
    narf_drivers_sound::control_changed(card, id);
    0
}

/// A retired device context: its cards leave the facade registry.
pub(crate) fn retire_token(owner: u64, token: u64) {
    release(take(owner, token, None));
}

/// The owner is unloading (or its init failed): every card it still
/// holds leaves the facade registry, virtual (`dev == 0`) cards
/// included — they have no device context whose retirement would
/// withdraw them, so this sweep is their only backstop before the
/// module text unmaps.
pub(crate) fn retire_owner(owner: u64) {
    let regs = {
        let mut g = CARDS.lock();
        let mut out = Vec::new();
        let mut i = 0;
        while i < g.len() {
            if g[i].owner == owner {
                out.push(g.swap_remove(i));
            } else {
                i += 1;
            }
        }
        out
    };
    release(regs);
}

// ── In-kernel smokes ────────────────────────────────────────────────

use narf_kernel_test::{kernel_test_in, TestResult};

static SND_SEEN: IrqSafeSpinLock<
    narf_lib::tcb_arena::TcbVec<(u32, narf_lib::tcb_arena::TcbVec<u8>)>,
> = IrqSafeSpinLock::new(narf_lib::tcb_arena::TcbVec::new());
static SND_VOLUME: IrqSafeSpinLock<(i32, i32)> = IrqSafeSpinLock::new((40, 41));

/// `narf_snd_card_register`: the module's card is a facade card whose
/// static half (identity, caps, controls) is the registration's and
/// whose PCM/mixer ops reach the module; a stale generation cannot
/// unregister it, an open stream refuses after unregister, and a
/// re-registration is a new generation.
fn smoke_kabi_sound_card_through_channel() -> TestResult {
    const OWNER: u64 = crate::symbols::KERNEL_MODULE_ID.0;
    const TOKEN: u64 = 0xffff_ff54;
    extern "C" fn card_ops(
        _cookie: u64,
        op: u32,
        req: *const u8,
        req_len: usize,
        out: *mut u8,
        cap: usize,
        out_len: *mut usize,
    ) -> i32 {
        // SAFETY: the kernel lends `req_len` bytes.
        let req = unsafe { crate::kabi_ctl::arg_bytes(req, req_len) }.unwrap_or(&[]);
        SND_SEEN.lock().push((op, req.iter().copied().collect()));
        match op {
            snd_abi::SND_OP_OPEN => {
                crate::kabi_ctl::test_reply(abi::bytes_of(&abi::CU32 { v: 7 }), out, cap, out_len)
            }
            snd_abi::SND_OP_POINTER => crate::kabi_ctl::test_reply(
                abi::bytes_of(&abi::CU64 { v: 1024 }),
                out,
                cap,
                out_len,
            ),
            snd_abi::SND_OP_WRITE => {
                let taken = req
                    .len()
                    .saturating_sub(core::mem::size_of::<snd_abi::CSndStream>());
                crate::kabi_ctl::test_reply(
                    abi::bytes_of(&abi::CU32 { v: taken as u32 }),
                    out,
                    cap,
                    out_len,
                )
            }
            snd_abi::SND_OP_GET_CONTROL => {
                let (left, right) = *SND_VOLUME.lock();
                crate::kabi_ctl::test_reply(
                    abi::bytes_of(&value_record(ControlValue::integer(left, right))),
                    out,
                    cap,
                    out_len,
                )
            }
            snd_abi::SND_OP_SET_CONTROL => {
                let value = req
                    .get(core::mem::size_of::<snd_abi::CSndControlReq>()..)
                    .and_then(abi::read_pod::<snd_abi::CSndControlValue>)
                    .and_then(|v| value_of(&v));
                match value {
                    Some(ControlValue::Integer { left, right }) => {
                        *SND_VOLUME.lock() = (left, right);
                        crate::kabi_ctl::test_reply(&[], out, cap, out_len)
                    }
                    _ => EINVAL,
                }
            }
            snd_abi::SND_OP_CONFIGURE
            | snd_abi::SND_OP_PREPARE
            | snd_abi::SND_OP_START
            | snd_abi::SND_OP_STOP
            | snd_abi::SND_OP_CLOSE => crate::kabi_ctl::test_reply(&[], out, cap, out_len),
            _ => abi::EOPNOTSUPP,
        }
    }
    if narf_bus::driver_match::__install_module_netif_for_test(OWNER, TOKEN, [2, 0, 0, 0, 0x54, 1])
        .is_none()
    {
        return TestResult::Fail("device fixture unavailable");
    }
    SND_SEEN.lock().clear();
    *SND_VOLUME.lock() = (40, 41);
    let caps = snd_abi::CSndCaps {
        format_mask: 1 << snd_abi::SND_FORMAT_S16LE,
        rate_mask: 0b000010,
        channel_mask: 0b00010,
        period_frames_min: 64,
        period_frames_max: 8192,
        periods_min: 2,
        periods_max: 32,
        buffer_bytes_min: 256,
        buffer_bytes_max: 256 * 1024,
        period_byte_alignment: 1,
        batch: 0,
        _pad: [0; 3],
    };
    let default = snd_abi::CSndParams {
        format: snd_abi::SND_FORMAT_S16LE,
        rate_hz: 48_000,
        channels: 2,
        period_size: 1024,
        periods: 4,
    };
    let info = snd_abi::SndCardInfo {
        driver: String::from("kabi-snd-fixture"),
        id: String::from("KabiSnd"),
        name: String::from("KABI sound fixture"),
        long_name: String::new(),
        mixer_name: String::from("Fixture codec"),
        components: String::new(),
        playback_count: 1,
        capture_count: 1,
        playback_caps: caps,
        capture_caps: caps,
        playback_default: default,
        capture_default: default,
        noninterleaved: false,
        controls: alloc::vec![snd_abi::CSndControl { index: 0, kind: 0 }],
        control_wires: alloc::vec![snd_abi::CSndControlWire {
            control_index: 0,
            device: 3,
            index: 1,
            name: {
                let mut name = [0u8; 44];
                name[..18].copy_from_slice(b"HDMI/DP,pcm=3 Jack");
                name
            },
        }],
        pcm_devices: alloc::vec![snd_abi::CSndPcmDevice {
            capture: 0,
            device: 3,
            caps,
            name: *b"HDMI 0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0",
        }],
    };
    let encoded = snd_abi::encode_card(&info);
    let Ok((card, generation)) =
        card_register(OWNER, TOKEN, &encoded, abi::CTL_ABI_VERSION, card_ops, 7)
    else {
        narf_bus::driver_match::__remove_module_device_for_test(TOKEN);
        return TestResult::Fail("module sound card registration refused");
    };
    let master = ControlId {
        index: 0,
        kind: ControlKind::MasterVolume,
    };
    let mut stream = narf_drivers_sound::open_playback(card, 3).ok();
    let stream_ok = stream.as_mut().is_some_and(|s| {
        s.hw_params(HwParams {
            format: SampleFormat::S16LE,
            rate: SampleRate::R48000,
            channels: ChannelCount::Stereo,
            period_size: 1024,
            periods: 4,
        })
        .is_ok()
            && s.prepare().is_ok()
            && s.start().is_ok()
            && s.write(&[0u8; 4096]) == Ok(4096)
            && s.pointer() == 1024
    });
    let mixer_ok = narf_drivers_sound::mixer(card).is_ok_and(|m| {
        m.list_controls() == alloc::vec![master]
            && m.get_control_value(master) == Ok(ControlValue::integer(40, 41))
            && m.set_control_value(master, ControlValue::integer(50, 51))
                .is_ok()
            && m.get_control_value(master) == Ok(ControlValue::integer(50, 51))
    });
    let checks = [
        card_register(
            OWNER,
            TOKEN,
            &encoded,
            abi::CTL_ABI_VERSION + 1,
            card_ops,
            7,
        ) == Err(abi::EPROTO),
        narf_drivers_sound::list_cards()
            .iter()
            .any(|c| c.index == card && c.driver == "kabi-snd-fixture"),
        narf_drivers_sound::pcm_capabilities(card, false).is_ok_and(|c| {
            c.formats == alloc::vec![SampleFormat::S16LE]
                && c.rates == alloc::vec![SampleRate::R48000]
                && c.channels == alloc::vec![ChannelCount::Stereo]
        }),
        stream_ok,
        mixer_ok,
        // Per-PCM wire: playback numbering is the module's [3],
        // capture keeps 0..count, device caps resolve.
        narf_drivers_sound::list_cards()
            .iter()
            .find(|c| c.index == card)
            .is_some_and(|c| {
                narf_drivers_sound::pcm_devices(c, false) == alloc::vec![3]
                    && narf_drivers_sound::pcm_devices(c, true) == alloc::vec![0]
            }),
        narf_drivers_sound::pcm_device_capabilities(card, 3, false)
            .is_ok_and(|c| c.formats == alloc::vec![SampleFormat::S16LE]),
        // Control-wire placement: master sits at device 3,
        // index 1, under the module's element name.
        narf_drivers_sound::mixer(card).is_ok_and(|m| {
            m.control_wire(master).is_some_and(|wire| {
                wire.device == 3
                    && wire.index == 1
                    && wire.name.as_deref() == Some("HDMI/DP,pcm=3 Jack")
            })
        }),
        control_changed(
            OWNER,
            TOKEN,
            card,
            generation,
            snd_abi::CSndControl { index: 0, kind: 0 },
        ) == 0,
        // A stale generation neither notifies nor unregisters.
        control_changed(
            OWNER,
            TOKEN,
            card,
            generation + 1,
            snd_abi::CSndControl { index: 0, kind: 0 },
        ) == ENOENT,
        card_unregister(OWNER, TOKEN, card, generation + 1) == ENOENT,
        card_unregister(OWNER + 1, TOKEN, card, generation) == ENOENT,
        card_unregister(OWNER, TOKEN, card, generation) == 0,
        // The open lease outlives the card but refuses, and the card
        // is gone from the facade.
        stream
            .as_mut()
            .is_some_and(|s| s.write(&[0u8; 4]) == Err(SoundError::BadState)),
        narf_drivers_sound::open_playback(card, 3).is_err(),
    ];
    drop(stream);
    // Re-registration of the same function is a new generation;
    // device-context retirement (unload) withdraws it.
    let Ok((card2, generation2)) =
        card_register(OWNER, TOKEN, &encoded, abi::CTL_ABI_VERSION, card_ops, 7)
    else {
        narf_bus::driver_match::__remove_module_device_for_test(TOKEN);
        return TestResult::Fail("module sound card re-registration refused");
    };
    retire_token(OWNER, TOKEN);
    let checks2 = [
        generation2 != generation,
        narf_drivers_sound::list_cards()
            .iter()
            .all(|c| c.index != card2),
        card_unregister(OWNER, TOKEN, card2, generation2) == ENOENT,
        SND_SEEN
            .lock()
            .iter()
            .any(|(op, _)| *op == snd_abi::SND_OP_WRITE),
    ];
    // A virtual card (`dev == 0`, snd-dummy's platform device) needs
    // no device context, answers ops, refuses a stale generation, and
    // the owner's unload sweep withdraws it.
    let virtual_ok = match card_register(OWNER, 0, &encoded, abi::CTL_ABI_VERSION, card_ops, 7) {
        Ok((vcard, vgeneration)) => {
            let answers = narf_drivers_sound::open_playback(vcard, 3).is_ok_and(|mut s| {
                s.hw_params(HwParams {
                    format: SampleFormat::S16LE,
                    rate: SampleRate::R48000,
                    channels: ChannelCount::Stereo,
                    period_size: 1024,
                    periods: 4,
                })
                .is_ok()
                    && s.prepare().is_ok()
                    && s.start().is_ok()
                    && s.write(&[0u8; 4096]) == Ok(4096)
            });
            let stale = card_unregister(OWNER, 0, vcard, vgeneration + 1) == ENOENT;
            retire_owner(OWNER);
            answers
                && stale
                && narf_drivers_sound::list_cards()
                    .iter()
                    .all(|c| c.index != vcard)
                && card_unregister(OWNER, 0, vcard, vgeneration) == ENOENT
        }
        Err(_) => false,
    };
    narf_bus::driver_match::__remove_module_device_for_test(TOKEN);
    if !virtual_ok {
        return TestResult::Fail("virtual module sound card did not cross the KABI");
    }
    if let Some(i) = checks.iter().position(|ok| !ok) {
        narf_console::write_str(&alloc::format!("kabi-sound: check {i} failed\n"));
        return TestResult::Fail("module sound card did not cross the KABI");
    }
    if let Some(i) = checks2.iter().position(|ok| !ok) {
        narf_console::write_str(&alloc::format!("kabi-sound: retire check {i} failed\n"));
        return TestResult::Fail("module sound card retirement failed");
    }
    TestResult::Pass
}
kernel_test_in!("modules/kabi", smoke_kabi_sound_card_through_channel);

/// Module sound-card unregister gate: a stale generation never unregisters
/// its successor, a retiring card reports that state, open streams defer
/// unregistration until they close, and a card with no PCM devices was
/// never a real card to unregister.
#[allow(dead_code)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SndModuleCardGateInput {
    /// generation current.
    pub generation_current: bool,
    /// retiring.
    pub retiring: bool,
    /// pcm devices.
    pub pcm_devices: u32,
    /// open streams.
    pub open_streams: u32,
}

/// Outcome of the module card unregister gate core.
#[allow(dead_code)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SndModuleCardGateDecision {
    /// UnregisterReady.
    UnregisterReady,
    /// AlreadyRetiring.
    AlreadyRetiring,
    /// DeferOpenStreams.
    DeferOpenStreams,
    /// RefuseStale.
    RefuseStale,
    /// RefuseNoPcm.
    RefuseNoPcm,
}

/// Decide the snd module card gate outcome. Rules are ordered: the first
/// matching guard wins, so refusal and deferral states take precedence over
/// the admitting outcome.
#[allow(dead_code)]
pub fn decide_snd_module_card_gate(input: SndModuleCardGateInput) -> SndModuleCardGateDecision {
    if !input.generation_current {
        return SndModuleCardGateDecision::RefuseStale;
    }
    if input.retiring {
        return SndModuleCardGateDecision::AlreadyRetiring;
    }
    if input.pcm_devices == 0 {
        return SndModuleCardGateDecision::RefuseNoPcm;
    }
    if input.open_streams > 0 {
        return SndModuleCardGateDecision::DeferOpenStreams;
    }
    SndModuleCardGateDecision::UnregisterReady
}

/// Stable numeric code for logging and fixture comparison.
#[allow(dead_code)]
pub fn snd_module_card_gate_decision_code(decision: SndModuleCardGateDecision) -> u32 {
    match decision {
        SndModuleCardGateDecision::UnregisterReady => 0,
        SndModuleCardGateDecision::AlreadyRetiring => 1,
        SndModuleCardGateDecision::DeferOpenStreams => 2,
        SndModuleCardGateDecision::RefuseStale => 3,
        SndModuleCardGateDecision::RefuseNoPcm => 4,
    }
}

/// Whether the decision refuses the request outright.
#[allow(dead_code)]
pub fn snd_module_card_gate_is_refusal(decision: SndModuleCardGateDecision) -> bool {
    matches!(
        decision,
        SndModuleCardGateDecision::RefuseStale | SndModuleCardGateDecision::RefuseNoPcm
    )
}

#[cfg(feature = "kernel-test")]
mod snd_module_card_gate_wave3700_tests {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    fn smoke_snd_module_card_gate_wave3700() -> TestResult {
        if decide_snd_module_card_gate(SndModuleCardGateInput {
            generation_current: false,
            retiring: false,
            pcm_devices: 1,
            open_streams: 0,
        }) != SndModuleCardGateDecision::RefuseStale
        {
            return TestResult::Fail("snd-module-card-gate decision wrong");
        }
        if decide_snd_module_card_gate(SndModuleCardGateInput {
            generation_current: true,
            retiring: true,
            pcm_devices: 1,
            open_streams: 0,
        }) != SndModuleCardGateDecision::AlreadyRetiring
        {
            return TestResult::Fail("snd-module-card-gate decision wrong");
        }
        if decide_snd_module_card_gate(SndModuleCardGateInput {
            generation_current: true,
            retiring: false,
            pcm_devices: 0,
            open_streams: 0,
        }) != SndModuleCardGateDecision::RefuseNoPcm
        {
            return TestResult::Fail("snd-module-card-gate decision wrong");
        }
        if decide_snd_module_card_gate(SndModuleCardGateInput {
            generation_current: true,
            retiring: false,
            pcm_devices: 2,
            open_streams: 1,
        }) != SndModuleCardGateDecision::DeferOpenStreams
        {
            return TestResult::Fail("snd-module-card-gate decision wrong");
        }
        if decide_snd_module_card_gate(SndModuleCardGateInput {
            generation_current: true,
            retiring: false,
            pcm_devices: 2,
            open_streams: 0,
        }) != SndModuleCardGateDecision::UnregisterReady
        {
            return TestResult::Fail("snd-module-card-gate decision wrong");
        }
        if snd_module_card_gate_decision_code(SndModuleCardGateDecision::UnregisterReady) != 0 {
            return TestResult::Fail("snd-module-card-gate decision code wrong");
        }
        if !snd_module_card_gate_is_refusal(SndModuleCardGateDecision::RefuseStale) {
            return TestResult::Fail("snd-module-card-gate refusal class wrong");
        }
        TestResult::Pass
    }
    kernel_test_in!("modules/src", smoke_snd_module_card_gate_wave3700);
}
