// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors

//! ALSA-style mixer control surface — volume, mute, jack-sense.
//!
//! Linux ALSA defines a small set of `snd_kcontrol`s per card; the
//! HDA codec patches register controls named "Master Playback Volume",
//! "Headphone Playback Volume", "Speaker Playback Switch", etc. Each
//! control has:
//!
//! - an info packet (min, max, step, count, channel layout),
//! - a get fn returning the current value,
//! - a put fn writing a new value, and
//! - optionally a TLV callback returning a dB conversion table.
//!
//! Realtek output amps use a 7-bit attenuator (0..127). The standard
//! Realtek "Master Playback Volume" exposes 0..87 (about 65 dB of
//! useful range — values above 87 wrap to mute on most laptop OEM
//! tunings, so we cap the userspace-visible max at 87 to match
//! `amixer set Master 65%` semantics on Linux).
//!
//! Linux references:
//! - `sound/core/control.c::snd_ctl_register_ioctl`
//! - `sound/hda/codecs/realtek/realtek.c::alc_build_controls`

use alloc::vec::Vec;
use core::sync::atomic::{AtomicI32, Ordering};

use narf_lib::sync::SharedRegistryLock;

/// One control's identity.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct ControlId {
    /// Stable index within the card's control list.
    pub index: u32,
    /// What kind of control this is.
    pub kind: ControlKind,
}

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum ControlKind {
    /// Master Playback Volume — 0..87 attenuator value, ALSA-style.
    MasterVolume,
    /// Master Playback Switch — 1 = unmute, 0 = mute.
    MasterMute,
    /// Headphone Playback Volume.
    HeadphoneVolume,
    /// Headphone Playback Switch — 1 = unmute, 0 = mute (same
    /// convention as MasterMute; the route mute ANDs with the master).
    HeadphoneMute,
    /// Speaker Playback Volume.
    SpeakerVolume,
    /// Speaker Playback Switch — 1 = unmute, 0 = mute.
    SpeakerMute,
    /// Mic Boost (Capture path).
    MicBoost,
    /// Mic Capture Switch — 1 = unmute, 0 = mute (same convention
    /// as MasterMute; Linux `sound/core/control_led.c` watches the
    /// Mic Capture Switch alongside the Master Playback Switch).
    MicMute,
    /// Capture Volume.
    CaptureVolume,
    /// Jack-Sense — read-only, 1 = plugged.
    JackSense,
    /// Headset button — read-only integer carrying the ALSA
    /// `SND_JACK_BTN_0..3` mask currently reported for the jack
    /// (Linux `snd_soc_jack_report`'s button bits; the RT711
    /// consumer reports press then release, so a resting read is
    /// normally 0 and subscribers see the transitions).
    JackButton,
    /// HDMI/DP sink jack — read-only, 1 = a monitor with valid ELD is
    /// attached (Linux `snd_jack_report(SND_JACK_AVOUT)`).
    HdmiJack,
    /// The sink's EDID-Like Data — read-only, volatile bytes on the PCM
    /// interface (Linux `hdmi_create_eld_ctl`). Empty when no sink.
    Eld,
    /// IEC958 channel-status bits the consumer format can carry — read-only
    /// (Linux `snd_hda_spdif_cmask_get`).
    Iec958ConMask,
    /// IEC958 channel-status bits the professional format can carry —
    /// read-only (`snd_hda_spdif_pmask_get`).
    Iec958ProMask,
    /// The digital output's IEC958 channel status. The AES0 non-audio bit
    /// selects compressed (IEC 61937) passthrough at the next prepare
    /// (`snd_hda_spdif_default_put`).
    Iec958Default,
    /// The digital converter's enable (`snd_hda_spdif_out_switch_put`).
    Iec958Switch,
    /// The playback PCM's ALSA channel map, one `SNDRV_CHMAP_*` position
    /// per channel, with the layouts the sink takes as a TLV
    /// (`snd_hdac_add_chmap_ctls`).
    ChannelMap,
    /// An integer control that the card names (`ControlWire::name`) and
    /// describes (`PcmDevice::control_info`). AC'97 mixers differ from chip
    /// to chip, so they have no kinds of their own. One or two channels make
    /// a `ControlValue::Integer`, more a `ControlValue::Integers`.
    NamedInteger,
    /// A switch the card names, with the same values.
    NamedSwitch,
    /// An enumeration the card names. The value is the item's number and
    /// `PcmDevice::control_items` lists the items.
    NamedEnum,
}

impl ControlKind {
    pub const fn name(self) -> &'static str {
        match self {
            ControlKind::MasterVolume => "Master Playback Volume",
            ControlKind::MasterMute => "Master Playback Switch",
            ControlKind::HeadphoneVolume => "Headphone Playback Volume",
            ControlKind::HeadphoneMute => "Headphone Playback Switch",
            ControlKind::SpeakerVolume => "Speaker Playback Volume",
            ControlKind::SpeakerMute => "Speaker Playback Switch",
            ControlKind::MicBoost => "Mic Boost",
            ControlKind::MicMute => "Capture Switch",
            ControlKind::CaptureVolume => "Capture Volume",
            ControlKind::JackSense => "Headphone Jack",
            ControlKind::JackButton => "Headset Button",
            // PCM device 0 is the only playback PCM a native card has.
            ControlKind::HdmiJack => "HDMI/DP,pcm=0 Jack",
            ControlKind::Eld => "ELD",
            ControlKind::Iec958ConMask => "IEC958 Playback Con Mask",
            ControlKind::Iec958ProMask => "IEC958 Playback Pro Mask",
            ControlKind::Iec958Default => "IEC958 Playback Default",
            ControlKind::Iec958Switch => "IEC958 Playback Switch",
            ControlKind::ChannelMap => "Playback Channel Map",
            // Only seen when a card forgets to name one.
            ControlKind::NamedInteger | ControlKind::NamedSwitch | ControlKind::NamedEnum => {
                "Control"
            }
        }
    }

    /// True if the control is an enumeration (`SNDRV_CTL_ELEM_TYPE_ENUMERATED`).
    pub const fn is_enum(self) -> bool {
        matches!(self, ControlKind::NamedEnum)
    }

    /// True if the control is a boolean (mute or sense).
    pub const fn is_boolean(self) -> bool {
        matches!(
            self,
            ControlKind::MasterMute
                | ControlKind::HeadphoneMute
                | ControlKind::SpeakerMute
                | ControlKind::MicMute
                | ControlKind::JackSense
                | ControlKind::HdmiJack
                | ControlKind::Iec958Switch
        )
    }

    /// True if the control is a byte array.
    pub const fn is_bytes(self) -> bool {
        matches!(self, ControlKind::Eld)
    }

    /// True if the control is an IEC958 channel-status value
    /// (`SNDRV_CTL_ELEM_TYPE_IEC958`).
    pub const fn is_iec958(self) -> bool {
        matches!(
            self,
            ControlKind::Iec958ConMask | ControlKind::Iec958ProMask | ControlKind::Iec958Default
        )
    }

    /// True if the control has a TLV the driver computes on read
    /// (`SNDRV_CTL_ELEM_ACCESS_TLV_READ | TLV_CALLBACK`).
    pub const fn has_tlv(self) -> bool {
        matches!(self, ControlKind::ChannelMap)
    }

    /// True if the control is read-only.
    pub const fn is_read_only(self) -> bool {
        matches!(
            self,
            ControlKind::JackSense
                | ControlKind::JackButton
                | ControlKind::HdmiJack
                | ControlKind::Eld
                | ControlKind::Iec958ConMask
                | ControlKind::Iec958ProMask
        )
    }

    /// The ALSA `snd_ctl_elem_iface_t` the control lives on. Linux creates
    /// jack controls on CARD and ELD on PCM; PulseAudio and PipeWire look
    /// them up there. The older headphone sense control stays on MIXER.
    pub const fn iface(self) -> u32 {
        match self {
            // SNDRV_CTL_ELEM_IFACE_CARD (Linux jack_detect_kctl).
            ControlKind::HdmiJack | ControlKind::JackButton => 0,
            ControlKind::Eld | ControlKind::ChannelMap => 3,
            _ => 2,
        }
    }
}

/// Largest byte control payload. ELD is at most 256 bytes in the HDA
/// specification, but every producer narf has (the AMD codec's emulated
/// ELD) stays under 84; 128 keeps the count within a `u8`.
pub const BYTES_MAX: usize = 128;

/// A current control value.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum ControlValue {
    /// Integer value (volume / boost), or a named switch or enumeration.
    Integer { left: i32, right: i32 },
    /// Boolean (mute / jack-sense).
    Boolean(bool),
    /// Byte array (ELD); `len` bytes of `data` are meaningful.
    Bytes { len: u8, data: [u8; BYTES_MAX] },
    /// IEC958 channel status (`snd_aes_iec958.status`); subcode and
    /// subframe bytes are not carried.
    Iec958([u8; 24]),
    /// Integer array (channel map, or a named control of more than two
    /// channels); `len` entries of `values` are meaningful.
    Integers {
        len: u8,
        values: [i32; INTEGERS_MAX],
    },
}

/// Largest integer-array control (the eight HDMI audio slots).
pub const INTEGERS_MAX: usize = 8;

impl ControlValue {
    /// `bytes` truncated to `BYTES_MAX`.
    pub fn bytes(bytes: &[u8]) -> Self {
        let len = bytes.len().min(BYTES_MAX);
        let mut data = [0; BYTES_MAX];
        data[..len].copy_from_slice(&bytes[..len]);
        ControlValue::Bytes {
            len: len as u8,
            data,
        }
    }
    /// `values` truncated to `INTEGERS_MAX`.
    pub fn integers(values: &[i32]) -> Self {
        let len = values.len().min(INTEGERS_MAX);
        let mut out = [0; INTEGERS_MAX];
        out[..len].copy_from_slice(&values[..len]);
        ControlValue::Integers {
            len: len as u8,
            values: out,
        }
    }
    /// Channel status whose first bytes are `status`.
    pub fn iec958(status: &[u8]) -> Self {
        let mut out = [0; 24];
        let len = status.len().min(24);
        out[..len].copy_from_slice(&status[..len]);
        ControlValue::Iec958(out)
    }
    pub const fn integer(left: i32, right: i32) -> Self {
        ControlValue::Integer { left, right }
    }
    pub const fn boolean(b: bool) -> Self {
        ControlValue::Boolean(b)
    }
}

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum MixerError {
    NoSuchControl,
    OutOfRange,
    ReadOnly,
}

/// Control info — bounds + name.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct ControlInfo {
    pub id: ControlId,
    pub name: &'static str,
    pub value_min: i32,
    pub value_max: i32,
    pub step: i32,
    pub channels: u8,
    pub is_boolean: bool,
    pub is_read_only: bool,
}

impl ControlInfo {
    /// Realtek output-volume max (the user-visible range
    /// `amixer` would show).
    pub const REALTEK_VOLUME_MAX: i32 = 87;
}

/// Per-card mixer state — a `Vec<Control>` indexed by `ControlId`.
#[derive(Debug)]
struct CardMixer {
    controller_index: usize,
    controls: Vec<Control>,
}

#[derive(Debug)]
struct Control {
    info: ControlInfo,
    /// Current value, atomically updated so jack-sense can be written
    /// from the unsolicited-response IRQ path while userspace reads.
    /// Encoded as two i16s packed into the low 32 bits.
    value_packed: AtomicI32,
}

impl Control {
    fn read(&self) -> ControlValue {
        let v = self.value_packed.load(Ordering::Acquire);
        if self.info.is_boolean {
            ControlValue::Boolean((v & 1) != 0)
        } else {
            let left = (v >> 16) as i16 as i32;
            let right = (v & 0xFFFF) as i16 as i32;
            ControlValue::Integer { left, right }
        }
    }

    fn write(&self, value: ControlValue) -> Result<(), MixerError> {
        if self.info.is_read_only {
            return Err(MixerError::ReadOnly);
        }
        match value {
            ControlValue::Integer { left, right } => {
                if left < self.info.value_min
                    || left > self.info.value_max
                    || right < self.info.value_min
                    || right > self.info.value_max
                {
                    return Err(MixerError::OutOfRange);
                }
                let packed = ((left as u16 as u32) << 16) | (right as u16 as u32);
                self.value_packed.store(packed as i32, Ordering::Release);
                Ok(())
            }
            ControlValue::Boolean(b) => {
                self.value_packed.store(b as i32, Ordering::Release);
                Ok(())
            }
            ControlValue::Bytes { .. }
            | ControlValue::Iec958(_)
            | ControlValue::Integers { .. } => Err(MixerError::OutOfRange),
        }
    }
}

// ── Registry ────────────────────────────────────────────────────────

static MIXER_REGISTRY: SharedRegistryLock<Vec<CardMixer>> = SharedRegistryLock::new(Vec::new());

/// Reset the mixer registry (test-only).
pub fn __reset_for_test() {
    MIXER_REGISTRY.lock().clear();
}

/// Register a standard Realtek-laptop control set against the
/// controller-index. Called once per card at probe-time after the
/// codec graph walk identifies which paths exist.
pub fn register_standard_realtek(
    controller_index: usize,
    has_speaker: bool,
    has_headphone: bool,
    has_mic: bool,
) {
    let mut mx = MIXER_REGISTRY.lock();
    let mut controls = Vec::new();
    let mut next_idx = 0u32;

    let mut add = |info: ControlInfo, initial: ControlValue| {
        let packed = match initial {
            ControlValue::Integer { left, right } => {
                ((left as u16 as u32) << 16) | (right as u16 as u32)
            }
            ControlValue::Boolean(b) => b as u32,
            ControlValue::Bytes { .. }
            | ControlValue::Iec958(_)
            | ControlValue::Integers { .. } => 0,
        };
        controls.push(Control {
            info,
            value_packed: AtomicI32::new(packed as i32),
        });
    };

    let master = ControlId {
        index: next_idx,
        kind: ControlKind::MasterVolume,
    };
    next_idx += 1;
    add(
        ControlInfo {
            id: master,
            name: ControlKind::MasterVolume.name(),
            value_min: 0,
            value_max: ControlInfo::REALTEK_VOLUME_MAX,
            step: 1,
            channels: 2,
            is_boolean: false,
            is_read_only: false,
        },
        ControlValue::integer(67, 67), // ~75% default
    );

    let master_mute = ControlId {
        index: next_idx,
        kind: ControlKind::MasterMute,
    };
    next_idx += 1;
    add(
        ControlInfo {
            id: master_mute,
            name: ControlKind::MasterMute.name(),
            value_min: 0,
            value_max: 1,
            step: 1,
            channels: 1,
            is_boolean: true,
            is_read_only: false,
        },
        ControlValue::boolean(true), // start unmuted
    );

    if has_speaker {
        let id = ControlId {
            index: next_idx,
            kind: ControlKind::SpeakerVolume,
        };
        next_idx += 1;
        add(
            ControlInfo {
                id,
                name: ControlKind::SpeakerVolume.name(),
                value_min: 0,
                value_max: ControlInfo::REALTEK_VOLUME_MAX,
                step: 1,
                channels: 2,
                is_boolean: false,
                is_read_only: false,
            },
            ControlValue::integer(67, 67),
        );
    }

    if has_headphone {
        let id = ControlId {
            index: next_idx,
            kind: ControlKind::HeadphoneVolume,
        };
        next_idx += 1;
        add(
            ControlInfo {
                id,
                name: ControlKind::HeadphoneVolume.name(),
                value_min: 0,
                value_max: ControlInfo::REALTEK_VOLUME_MAX,
                step: 1,
                channels: 2,
                is_boolean: false,
                is_read_only: false,
            },
            ControlValue::integer(67, 67),
        );
        let jack = ControlId {
            index: next_idx,
            kind: ControlKind::JackSense,
        };
        next_idx += 1;
        add(
            ControlInfo {
                id: jack,
                name: ControlKind::JackSense.name(),
                value_min: 0,
                value_max: 1,
                step: 1,
                channels: 1,
                is_boolean: true,
                is_read_only: true,
            },
            ControlValue::boolean(false), // not plugged
        );
    }

    if has_mic {
        let id = ControlId {
            index: next_idx,
            kind: ControlKind::CaptureVolume,
        };
        next_idx += 1;
        add(
            ControlInfo {
                id,
                name: ControlKind::CaptureVolume.name(),
                value_min: 0,
                value_max: ControlInfo::REALTEK_VOLUME_MAX,
                step: 1,
                channels: 2,
                is_boolean: false,
                is_read_only: false,
            },
            ControlValue::integer(60, 60),
        );
        let id = ControlId {
            index: next_idx,
            kind: ControlKind::MicBoost,
        };
        next_idx += 1;
        add(
            ControlInfo {
                id,
                name: ControlKind::MicBoost.name(),
                value_min: 0,
                value_max: 3,
                step: 1,
                channels: 2,
                is_boolean: false,
                is_read_only: false,
            },
            ControlValue::integer(1, 1),
        );
        let id = ControlId {
            index: next_idx,
            kind: ControlKind::MicMute,
        };
        let _ = next_idx; // last add — keep symmetry, suppress lint
        add(
            ControlInfo {
                id,
                name: ControlKind::MicMute.name(),
                value_min: 0,
                value_max: 1,
                step: 1,
                channels: 1,
                is_boolean: true,
                is_read_only: false,
            },
            ControlValue::boolean(true), // start unmuted
        );
    }

    mx.push(CardMixer {
        controller_index,
        controls,
    });
}

/// List the control identities for a controller.
pub fn list_for_controller(controller_index: usize) -> Vec<ControlId> {
    let mx = MIXER_REGISTRY.lock();
    if let Some(card) = mx.iter().find(|c| c.controller_index == controller_index) {
        card.controls.iter().map(|c| c.info.id).collect()
    } else {
        Vec::new()
    }
}

/// Look up a control's info.
pub fn info(controller_index: usize, id: ControlId) -> Result<ControlInfo, MixerError> {
    let mx = MIXER_REGISTRY.lock();
    let card = mx
        .iter()
        .find(|c| c.controller_index == controller_index)
        .ok_or(MixerError::NoSuchControl)?;
    let ctrl = card
        .controls
        .iter()
        .find(|c| c.info.id == id)
        .ok_or(MixerError::NoSuchControl)?;
    Ok(ctrl.info)
}

/// Get a control's current value.
pub fn get(controller_index: usize, id: ControlId) -> Result<ControlValue, MixerError> {
    let mx = MIXER_REGISTRY.lock();
    let card = mx
        .iter()
        .find(|c| c.controller_index == controller_index)
        .ok_or(MixerError::NoSuchControl)?;
    let ctrl = card
        .controls
        .iter()
        .find(|c| c.info.id == id)
        .ok_or(MixerError::NoSuchControl)?;
    Ok(ctrl.read())
}

/// Set a control's value. Range-checks against the control's info.
///
/// A successful Master Playback Switch write also reports the mute
/// state into the LED trigger engine
/// (`narf_drivers_leds::triggers::set_audio_muted`), so LEDs bound
/// to `Trigger::AudioMute` — e.g. the Elan `elan:red:mute` LED —
/// follow the mixer within one trigger-engine tick. A successful
/// Capture Switch (MicMute) write likewise reports into
/// `set_audio_micmuted`, so the mic-mute state the `audio-micmute`
/// trigger module reads (tracker #2448) follows the mixer. This is
/// the NARF analogue of Linux `sound/core/control_led.c`
/// (`snd_ctl_led_set_state` watches the Master Playback Switch and
/// the Mic Capture Switch and calls `ledtrig_audio_mute()` /
/// `ledtrig_audio_micmute()`); the ALSA value convention is
/// `Boolean(true)` = unmute, so the triggers receive the negation.
///
/// Only the mixer surface feeds the trigger: the USB UAC card
/// (`drivers/usb/src/uac_card.rs`) and virtio-snd
/// (`drivers/virtio/src/snd_pci/sound_card.rs`) report their own
/// mute writes into `set_audio_muted` from their `set_control`
/// paths — the UAC Feature Unit mute bit and the virtio-snd mute
/// element both carry `true` = muted, the opposite polarity from
/// the ALSA switch negated here — so a mute on those cards lights
/// the LED too.
pub fn set(controller_index: usize, id: ControlId, value: ControlValue) -> Result<(), MixerError> {
    let mx = MIXER_REGISTRY.lock();
    let card = mx
        .iter()
        .find(|c| c.controller_index == controller_index)
        .ok_or(MixerError::NoSuchControl)?;
    let ctrl = card
        .controls
        .iter()
        .find(|c| c.info.id == id)
        .ok_or(MixerError::NoSuchControl)?;
    let kind = ctrl.info.id.kind;
    ctrl.write(value)?;
    if let (ControlKind::MasterMute, ControlValue::Boolean(unmuted)) = (kind, value) {
        // `true` = unmute on the ALSA switch; the trigger wants
        // `true` = muted.
        narf_drivers_leds::triggers::set_audio_muted(!unmuted);
    }
    if let (ControlKind::MicMute, ControlValue::Boolean(unmuted)) = (kind, value) {
        // Same convention as MasterMute: `true` = unmute on the
        // ALSA switch; the trigger wants `true` = muted.
        narf_drivers_leds::triggers::set_audio_micmuted(!unmuted);
    }
    Ok(())
}

/// Drive a jack-sense event — called from the unsolicited-response
/// handler on the controller side.
pub fn jack_event(controller_index: usize, plugged: bool) {
    let mx = MIXER_REGISTRY.lock();
    if let Some(card) = mx.iter().find(|c| c.controller_index == controller_index) {
        for ctrl in card.controls.iter() {
            if matches!(ctrl.info.id.kind, ControlKind::JackSense) {
                ctrl.value_packed.store(plugged as i32, Ordering::Release);
            }
        }
    }
}
