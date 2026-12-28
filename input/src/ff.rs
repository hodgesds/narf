// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Force feedback: the effect slots of a device, and playing effects on
//! hardware that has no effect memory of its own.
//!
//! [`FfDevice`] is Linux `drivers/input/ff-core.c`: clients upload effects
//! into numbered slots they own, and `EV_FF` events play them. What a slot
//! means is up to the device's [`FfDriver`].
//!
//! [`Memless`] is `drivers/input/ff-memless.c`: the driver for hardware that
//! only takes "run the motors at these levels". It times, shapes and mixes
//! the effects itself. Linux's version also drives joysticks through
//! `FF_CONSTANT`; NARF has no such device, so this one does motors only.

use alloc::boxed::Box;
use alloc::sync::{Arc, Weak};
use alloc::vec;
use alloc::vec::Vec;
use core::future::Future;
use core::ops::Range;
use core::pin::Pin;

use narf_lib::mutex::Mutex;
use narf_lib::sync::{shared_arc, with_shared_alloc, SharedRegistryLock};
use narf_time::timer::{
    jiffies, jiffies_to_ns, msecs_to_jiffies, timer_reduce, TimerList, TimerRef,
};

use crate::evdev::{CapBitmap, DeviceCaps};

/// `FF_*` codes (`include/uapi/linux/input.h`).
pub mod code {
    pub const FF_RUMBLE: u16 = 0x50;
    pub const FF_PERIODIC: u16 = 0x51;
    pub const FF_CONSTANT: u16 = 0x52;
    pub const FF_SPRING: u16 = 0x53;
    pub const FF_FRICTION: u16 = 0x54;
    pub const FF_DAMPER: u16 = 0x55;
    pub const FF_INERTIA: u16 = 0x56;
    pub const FF_RAMP: u16 = 0x57;
    pub const FF_EFFECT_MIN: u16 = FF_RUMBLE;
    pub const FF_EFFECT_MAX: u16 = FF_RAMP;

    pub const FF_SQUARE: u16 = 0x58;
    pub const FF_TRIANGLE: u16 = 0x59;
    pub const FF_SINE: u16 = 0x5a;
    pub const FF_SAW_UP: u16 = 0x5b;
    pub const FF_SAW_DOWN: u16 = 0x5c;
    pub const FF_CUSTOM: u16 = 0x5d;
    pub const FF_WAVEFORM_MIN: u16 = FF_SQUARE;
    pub const FF_WAVEFORM_MAX: u16 = FF_CUSTOM;

    pub const FF_GAIN: u16 = 0x60;
    pub const FF_AUTOCENTER: u16 = 0x61;
    /// One past the last code (`FF_CNT`).
    pub const FF_CNT: u16 = 0x80;
}

use code::{
    FF_AUTOCENTER, FF_EFFECT_MAX, FF_EFFECT_MIN, FF_GAIN, FF_PERIODIC, FF_RUMBLE, FF_SINE,
    FF_SQUARE, FF_TRIANGLE, FF_WAVEFORM_MAX, FF_WAVEFORM_MIN,
};

/// Most slots a device can have (`FF_MAX_EFFECTS`): their numbers share a
/// code space with [`code::FF_GAIN`].
pub const MAX_EFFECTS: u16 = FF_GAIN;

/// Why an upload or erase failed, as a positive errno. A number rather than
/// an enum because a uinput device hands on what its daemon answered.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct FfError(pub i32);

impl FfError {
    pub const ACCESS: Self = Self(13);
    pub const NO_DEVICE: Self = Self(19);
    pub const INVALID: Self = Self(22);
    pub const NO_SPACE: Self = Self(28);
    pub const NOT_SUPPORTED: Self = Self(38);
    pub const TIMED_OUT: Self = Self(110);
}

/// `struct ff_envelope`: how an effect fades in and out, lengths in ms.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct Envelope {
    pub attack_length: u16,
    pub attack_level: u16,
    pub fade_length: u16,
    pub fade_level: u16,
}

// Field offsets of `struct ff_effect` and of the members of its union.
const TYPE: usize = 0;
const ID: usize = 2;
const REPLAY_LENGTH: usize = 10;
const REPLAY_DELAY: usize = 12;
const UNION: usize = 16;
const PERIODIC_WAVEFORM: usize = UNION;
const PERIODIC_PERIOD: usize = UNION + 2;
const PERIODIC_MAGNITUDE: usize = UNION + 4;
const PERIODIC_ENVELOPE: usize = UNION + 10;
const RUMBLE_STRONG: usize = UNION;
const RUMBLE_WEAK: usize = UNION + 2;

/// A `struct ff_effect`, kept as its 48-byte 64-bit image so that every
/// member of the union passes through to a uinput daemon untouched.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct FfEffect {
    raw: [u8; Self::SIZE],
}

impl FfEffect {
    /// `sizeof(struct ff_effect)`.
    pub const SIZE: usize = 48;
    /// Where its `id` is, which an upload writes back.
    pub const ID_RANGE: Range<usize> = ID..ID + 2;

    pub const fn from_bytes(raw: [u8; Self::SIZE]) -> Self {
        Self { raw }
    }

    pub const fn as_bytes(&self) -> &[u8; Self::SIZE] {
        &self.raw
    }

    /// An `FF_RUMBLE` effect asking for a new slot. Zero `length_ms` plays
    /// until stopped.
    pub fn rumble(strong: u16, weak: u16, length_ms: u16, delay_ms: u16) -> Self {
        let mut effect = Self::from_bytes([0; Self::SIZE]);
        effect.put(TYPE, FF_RUMBLE);
        effect.set_id(-1);
        effect.put(REPLAY_LENGTH, length_ms);
        effect.put(REPLAY_DELAY, delay_ms);
        effect.put(RUMBLE_STRONG, strong);
        effect.put(RUMBLE_WEAK, weak);
        effect
    }

    /// An `FF_PERIODIC` effect asking for a new slot.
    pub fn periodic(waveform: u16, magnitude: i16, length_ms: u16, envelope: Envelope) -> Self {
        let mut effect = Self::from_bytes([0; Self::SIZE]);
        effect.put(TYPE, FF_PERIODIC);
        effect.set_id(-1);
        effect.put(REPLAY_LENGTH, length_ms);
        effect.put(PERIODIC_WAVEFORM, waveform);
        effect.put(PERIODIC_MAGNITUDE, magnitude as u16);
        for (i, field) in [
            envelope.attack_length,
            envelope.attack_level,
            envelope.fade_length,
            envelope.fade_level,
        ]
        .into_iter()
        .enumerate()
        {
            effect.put(PERIODIC_ENVELOPE + 2 * i, field);
        }
        effect
    }

    fn get(&self, at: usize) -> u16 {
        u16::from_ne_bytes([self.raw[at], self.raw[at + 1]])
    }

    fn put(&mut self, at: usize, value: u16) {
        self.raw[at..at + 2].copy_from_slice(&value.to_ne_bytes());
    }

    /// `FF_RUMBLE`, `FF_PERIODIC`, ...
    pub fn kind(&self) -> u16 {
        self.get(TYPE)
    }

    /// Slot number; -1 in an upload asks for a new one.
    pub fn id(&self) -> i16 {
        self.get(ID) as i16
    }

    pub fn set_id(&mut self, id: i16) {
        self.put(ID, id as u16);
    }

    pub fn replay_length_ms(&self) -> u16 {
        self.get(REPLAY_LENGTH)
    }

    pub fn replay_delay_ms(&self) -> u16 {
        self.get(REPLAY_DELAY)
    }

    /// `u.rumble.{strong,weak}_magnitude`.
    pub fn rumble_magnitudes(&self) -> (u16, u16) {
        (self.get(RUMBLE_STRONG), self.get(RUMBLE_WEAK))
    }

    /// `u.periodic.waveform`.
    pub fn waveform(&self) -> u16 {
        self.get(PERIODIC_WAVEFORM)
    }

    /// `u.periodic.magnitude`.
    pub fn periodic_magnitude(&self) -> i16 {
        self.get(PERIODIC_MAGNITUDE) as i16
    }

    /// `u.periodic.envelope`; the other effects NARF plays itself have none.
    fn envelope(&self) -> Envelope {
        if self.kind() != FF_PERIODIC {
            return Envelope::default();
        }
        Envelope {
            attack_length: self.get(PERIODIC_ENVELOPE),
            attack_level: self.get(PERIODIC_ENVELOPE + 2),
            fade_length: self.get(PERIODIC_ENVELOPE + 4),
            fade_level: self.get(PERIODIC_ENVELOPE + 6),
        }
    }

    /// `check_effects_compatible`: may an upload replace `old` with this?
    fn replaces(&self, old: &Self) -> bool {
        self.kind() == old.kind()
            && (self.kind() != FF_PERIODIC || self.waveform() == old.waveform())
    }

    /// `compat_effect`: a rumble as the periodic effect nearest to it.
    fn rumble_as_periodic(&self) -> Self {
        let (strong, weak) = self.rumble_magnitudes();
        let mut effect = *self;
        effect.raw[UNION..].fill(0);
        effect.put(TYPE, FF_PERIODIC);
        effect.put(PERIODIC_WAVEFORM, FF_SINE);
        effect.put(PERIODIC_PERIOD, 50);
        // "calculate magnitude of sine wave as average of rumble's 2/3 of
        // strong magnitude and 1/3 of weak magnitude"
        effect.put(PERIODIC_MAGNITUDE, strong / 3 + weak / 6);
        effect
    }
}

/// What an [`FfDriver`] upload or erase returns.
pub type FfFuture<'a> = Pin<Box<dyn Future<Output = Result<(), FfError>> + Send + 'a>>;

/// The device side of force feedback (the `ff_device` callbacks).
///
/// `upload` and `erase` may wait; the core runs one at a time per device.
/// The others are called with interrupts off and must not.
pub trait FfDriver: Send + Sync {
    /// Store `effect` in the slot its id names; `old` is what it replaces.
    fn upload<'a>(&'a self, effect: FfEffect, old: Option<FfEffect>) -> FfFuture<'a>;

    /// Forget the effect in slot `id`, already stopped.
    fn erase<'a>(&'a self, id: u16) -> FfFuture<'a>;

    /// Whether [`Self::erase`] has anything to do.
    fn keeps_effects(&self) -> bool {
        true
    }

    /// Play slot `id` `value` times over; 0 stops it.
    fn playback(&self, id: u16, value: i32);

    /// `FF_GAIN`.
    fn set_gain(&self, _gain: u16) {}

    /// `FF_AUTOCENTER`.
    fn set_autocenter(&self, _magnitude: u16) {}
}

/// The owner of effects whose client is gone. Clients count from 1.
const CLOSED: u64 = 0;

struct Slot {
    /// The client that uploaded it, or [`CLOSED`].
    owner: u64,
    effect: FfEffect,
}

/// The effect slots of one device (`struct ff_device`).
pub struct FfDevice {
    driver: Arc<dyn FfDriver>,
    /// `dev->ffbit`: what clients may ask for.
    supported: CapBitmap,
    /// `ff->ffbit`: what the driver takes as it is.
    native: CapBitmap,
    /// `ff->mutex`: held for the length of an upload or erase.
    changing: Mutex<()>,
    slots: SharedRegistryLock<Vec<Option<Slot>>>,
}

impl core::fmt::Debug for FfDevice {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("FfDevice")
            .field("max_effects", &self.max_effects())
            .finish_non_exhaustive()
    }
}

impl FfDevice {
    /// `input_ff_create`: `max_effects` slots on `driver`, whose abilities
    /// are the `ffbit` of `caps`. Declares `EV_FF`, and rumble on a device
    /// that can stand a periodic effect in for it.
    pub fn new(caps: &mut DeviceCaps, max_effects: u16, driver: Arc<dyn FfDriver>) -> Self {
        narf_memory::debug_assert_shared(&*driver);
        let native = caps.ffbit.clone();
        caps.declare_ff();
        if native.get(FF_PERIODIC) {
            caps.add_ff(FF_RUMBLE);
        }
        Self {
            driver,
            supported: caps.ffbit.clone(),
            native,
            changing: Mutex::new(()),
            slots: SharedRegistryLock::new(with_shared_alloc(|| {
                (0..max_effects.min(MAX_EFFECTS)).map(|_| None).collect()
            })),
        }
    }

    /// Effects the device can hold at once (`EVIOCGEFFECTS`).
    pub fn max_effects(&self) -> usize {
        self.slots.lock().len()
    }

    /// `input_ff_upload`: store `effect` for `owner`, in a new slot when its
    /// id is -1 and over the one it names otherwise. Returns the slot id.
    pub async fn upload(&self, mut effect: FfEffect, owner: u64) -> Result<i16, FfError> {
        let kind = effect.kind();
        if !(FF_EFFECT_MIN..=FF_EFFECT_MAX).contains(&kind) || !self.supported.get(kind) {
            return Err(FfError::INVALID);
        }
        if kind == FF_PERIODIC {
            let waveform = effect.waveform();
            if !(FF_WAVEFORM_MIN..=FF_WAVEFORM_MAX).contains(&waveform)
                || !self.supported.get(waveform)
            {
                return Err(FfError::INVALID);
            }
        }
        if kind == FF_RUMBLE && !self.native.get(FF_RUMBLE) {
            if !self.native.get(FF_PERIODIC) {
                return Err(FfError::INVALID);
            }
            effect = effect.rumble_as_periodic();
        }

        let _serial = self.changing.lock().await;
        // The close that ended their client may have left these to a task. A
        // program that opens the device again finds room all the same.
        self.erase_closed().await;
        let old = self.claim(&mut effect, owner)?;
        self.driver.upload(effect, old).await?;
        let id = effect.id();
        if let Some(slot) = self.slots.lock().get_mut(id as usize) {
            *slot = Some(Slot { owner, effect });
        }
        Ok(id)
    }

    /// Settle which slot an upload goes to, writing a new one's number into
    /// `effect`. Returns the effect it replaces.
    fn claim(&self, effect: &mut FfEffect, owner: u64) -> Result<Option<FfEffect>, FfError> {
        let slots = self.slots.lock();
        if effect.id() == -1 {
            let free = slots
                .iter()
                .position(Option::is_none)
                .and_then(|id| i16::try_from(id).ok())
                .ok_or(FfError::NO_SPACE)?;
            effect.set_id(free);
            return Ok(None);
        }
        let old = Self::owned(&slots, i32::from(effect.id()), owner)?.effect;
        if !effect.replaces(&old) {
            return Err(FfError::INVALID);
        }
        Ok(Some(old))
    }

    /// `check_effect_access`.
    fn owned(slots: &[Option<Slot>], id: i32, owner: u64) -> Result<&Slot, FfError> {
        let slot = usize::try_from(id)
            .ok()
            .and_then(|id| slots.get(id))
            .and_then(Option::as_ref)
            .ok_or(FfError::INVALID)?;
        if slot.owner != owner {
            return Err(FfError::ACCESS);
        }
        Ok(slot)
    }

    /// `input_ff_erase`: stop and drop an effect `owner` uploaded.
    pub async fn erase(&self, id: i32, owner: u64) -> Result<(), FfError> {
        let _serial = self.changing.lock().await;
        self.erase_locked(id, owner).await
    }

    async fn erase_locked(&self, id: i32, owner: u64) -> Result<(), FfError> {
        let taken = {
            let mut slots = self.slots.lock();
            Self::owned(&slots, id, owner)?;
            // `owned` vouches for the index, and MAX_EFFECTS for its fitting.
            self.driver.playback(id as u16, 0);
            slots[id as usize].take()
        };
        let result = self.driver.erase(id as u16).await;
        if result.is_err() {
            self.slots.lock()[id as usize] = taken;
        }
        result
    }

    /// `input_ff_flush`: erase everything `owner` uploaded.
    pub async fn flush(&self, owner: u64) {
        let _serial = self.changing.lock().await;
        for id in 0..self.max_effects() {
            // Slots of other clients and empty ones answer an error.
            let _ = self.erase_locked(id as i32, owner).await;
        }
    }

    /// The client `owner` goes away. Returns whether it leaves effects the
    /// driver has to be told to erase, with [`Self::flush_closed`].
    pub fn disown(&self, owner: u64) -> bool {
        if !self.driver.keeps_effects() {
            return false;
        }
        let mut left = false;
        for slot in self.slots.lock().iter_mut().flatten() {
            if slot.owner == owner {
                slot.owner = CLOSED;
                left = true;
            }
        }
        left
    }

    /// Erase what clients that are gone have left.
    pub async fn flush_closed(&self) {
        let _serial = self.changing.lock().await;
        self.erase_closed().await;
    }

    async fn erase_closed(&self) {
        for id in 0..self.max_effects() {
            let closed = |slot: &Option<Slot>| slot.as_ref().is_some_and(|s| s.owner == CLOSED);
            if !self.slots.lock().get(id).is_some_and(closed) {
                continue;
            }
            if self.erase_locked(id as i32, CLOSED).await.is_err() {
                // The driver will not, and nobody is left to ask again.
                self.slots.lock()[id] = None;
            }
        }
    }

    /// Stop `owner`'s effects and free their slots without telling the
    /// driver, for a client that went away without a [`Self::flush`].
    pub(crate) fn abandon(&self, owner: u64) {
        let mut slots = self.slots.lock();
        for (id, slot) in slots.iter_mut().enumerate() {
            if slot.as_ref().is_some_and(|s| s.owner == owner) {
                self.driver.playback(id as u16, 0);
                *slot = None;
            }
        }
    }

    /// `input_ff_event`: an `EV_FF` event was sent to the device.
    pub fn event(&self, code: u16, value: i32) {
        match code {
            FF_GAIN | FF_AUTOCENTER => {
                let Ok(value) = u16::try_from(value) else {
                    return;
                };
                if !self.supported.get(code) {
                    return;
                }
                if code == FF_GAIN {
                    self.driver.set_gain(value);
                } else {
                    self.driver.set_autocenter(value);
                }
            }
            id => {
                // Held across the call, so that an erase cannot come between
                // the check and the effect starting.
                let slots = self.slots.lock();
                if slots.get(usize::from(id)).is_some_and(Option::is_some) {
                    self.driver.playback(id, value);
                }
            }
        }
    }
}

// ── Memless devices ───────────────────────────────────────────────────

/// `FF_MEMLESS_EFFECTS`.
pub const MEMLESS_EFFECTS: u16 = 16;
/// `FF_ENVELOPE_INTERVAL`: a level under an envelope is refreshed this often.
const ENVELOPE_INTERVAL_MS: u64 = 50;

/// Hardware with two motors and no effect memory.
pub trait RumbleSink: Send + Sync {
    /// Run the motors at these levels until told otherwise. Called with
    /// interrupts off, from clients and from the timer: queue the packet and
    /// return.
    fn rumble(&self, strong: u16, weak: u16);
}

/// `struct ml_effect_state`; times are in jiffies.
#[derive(Copy, Clone)]
struct EffectState {
    effect: FfEffect,
    /// `FF_EFFECT_STARTED`: played and not finished, though it may still be
    /// waiting out its delay.
    started: bool,
    /// `FF_EFFECT_PLAYING`: part of what the motors are doing now.
    playing: bool,
    /// `FF_EFFECT_ABORTING`: stopped while playing, not yet acted on.
    aborting: bool,
    count: i32,
    play_at: u64,
    stop_at: u64,
    /// When its level was last worked out.
    adj_at: u64,
}

impl EffectState {
    const IDLE: Self = Self {
        effect: FfEffect::from_bytes([0; FfEffect::SIZE]),
        started: false,
        playing: false,
        aborting: false,
        count: 0,
        play_at: 0,
        stop_at: 0,
        adj_at: 0,
    };

    fn begin(&mut self, now: u64) {
        self.play_at = now + msecs_to_jiffies(u64::from(self.effect.replay_delay_ms()));
        self.stop_at = self.play_at + msecs_to_jiffies(u64::from(self.effect.replay_length_ms()));
        self.adj_at = self.play_at;
    }

    /// `calculate_next_time`: when a playing effect's level changes next.
    fn next_change(&self) -> u64 {
        let envelope = self.effect.envelope();
        let interval = msecs_to_jiffies(ENVELOPE_INTERVAL_MS);
        if envelope.attack_length != 0 {
            let attack_stop = self.play_at + msecs_to_jiffies(u64::from(envelope.attack_length));
            if self.adj_at < attack_stop {
                return self.adj_at + interval;
            }
        }
        if self.effect.replay_length_ms() == 0 {
            return self.play_at;
        }
        if envelope.fade_length != 0 {
            let fade_start = self.fade_start(&envelope);
            if self.adj_at < fade_start {
                return fade_start;
            }
            let next_fade = self.adj_at + interval;
            if next_fade < self.stop_at {
                return next_fade;
            }
        }
        self.stop_at
    }

    fn fade_start(&self, envelope: &Envelope) -> u64 {
        self.stop_at
            .saturating_sub(msecs_to_jiffies(u64::from(envelope.fade_length)))
    }

    /// `apply_envelope` on a level of either sign's absolute value.
    fn shaped(&self, level: u32, now: u64) -> u32 {
        let envelope = self.effect.envelope();
        let attack = msecs_to_jiffies(u64::from(envelope.attack_length));
        let (from, elapsed, length) = if envelope.attack_length != 0 && now < self.play_at + attack
        {
            (
                envelope.attack_level,
                now.saturating_sub(self.play_at),
                envelope.attack_length,
            )
        } else if envelope.fade_length != 0
            && self.effect.replay_length_ms() != 0
            && now > self.fade_start(&envelope)
            && now < self.stop_at
        {
            (
                envelope.fade_level,
                self.stop_at - now,
                envelope.fade_length,
            )
        } else {
            return level;
        };
        // "clamp envelope levels to 0x7fff"
        let from = i64::from(from.min(0x7fff));
        let elapsed_ms = (jiffies_to_ns(elapsed) / 1_000_000) as i64;
        let shaped = (i64::from(level) - from) * elapsed_ms / i64::from(length) + from;
        shaped.max(0) as u32
    }

    /// `ml_combine_effects`: this effect's share of the motor levels.
    fn levels(&self, gain: u16, now: u64) -> (u32, u32) {
        let gain = u32::from(gain);
        if self.effect.kind() == FF_PERIODIC {
            let magnitude = u32::from(self.effect.periodic_magnitude().unsigned_abs());
            // "here we also scale it 0x7fff => 0xffff"
            let level = self.shaped(magnitude, now) * gain / 0x7fff;
            return (level, level);
        }
        let (strong, weak) = self.effect.rumble_magnitudes();
        (
            u32::from(strong) * gain / 0xffff,
            u32::from(weak) * gain / 0xffff,
        )
    }
}

/// The mixer behind [`Memless`], with the time passed in.
struct Mixer {
    states: Vec<EffectState>,
    gain: u16,
    /// The levels the motors were last given.
    sent: (u16, u16),
    /// When the timer has to run it next.
    next_at: Option<u64>,
}

impl Mixer {
    fn new() -> Self {
        Self {
            states: vec![EffectState::IDLE; usize::from(MEMLESS_EFFECTS)],
            gain: 0xffff,
            sent: (0, 0),
            next_at: None,
        }
    }

    /// `ml_ff_upload`. An effect that is playing starts over with its new
    /// parameters. (Linux takes the start and end from the old ones, so that
    /// a longer effect is cut short until it is played again.)
    fn upload(&mut self, id: u16, effect: FfEffect, now: u64) {
        let Some(state) = self.states.get_mut(usize::from(id)) else {
            return;
        };
        state.effect = effect;
        if state.started {
            state.playing = false;
            state.begin(now);
            self.schedule(now);
        }
    }

    /// `ml_ff_playback`. Like the two below, returns new motor levels if
    /// there is anything to tell the hardware.
    fn playback(&mut self, id: u16, value: i32, now: u64) -> Option<(u16, u16)> {
        let state = self.states.get_mut(usize::from(id))?;
        if value > 0 {
            state.started = true;
            state.count = value;
            // Not in Linux, where one played again through a delay counts as
            // playing all the while, and its new start is missed.
            state.playing = false;
            state.begin(now);
        } else if state.playing {
            state.aborting = true;
        } else {
            state.started = false;
        }
        let levels = self.play(now);
        // Not in Linux: an effect that was replaced or played again, and then
        // stopped before it started over, left the motors running.
        if value <= 0
            && levels.is_none()
            && self.sent != (0, 0)
            && !self.states.iter().any(|state| state.playing)
        {
            self.sent = (0, 0);
            return Some(self.sent);
        }
        levels
    }

    /// `ml_ff_set_gain`.
    fn set_gain(&mut self, gain: u16, now: u64) -> Option<(u16, u16)> {
        self.gain = gain;
        for state in &mut self.states {
            state.playing = false;
        }
        self.play(now)
    }

    /// `ml_play_effects`: with motors for the only output, every effect
    /// that is due mixes into the one pair of levels.
    fn play(&mut self, now: u64) -> Option<(u16, u16)> {
        let gain = self.gain;
        let (mut strong, mut weak) = (0u32, 0u32);
        let mut due = false;
        for state in &mut self.states {
            if !state.started || now < state.play_at {
                continue;
            }
            due = true;
            if core::mem::take(&mut state.aborting) {
                state.playing = false;
                state.started = false;
            } else if state.effect.replay_length_ms() != 0 && now >= state.stop_at {
                state.playing = false;
                state.count -= 1;
                if state.count <= 0 {
                    state.started = false;
                } else {
                    state.begin(now);
                }
            } else {
                state.playing = true;
                state.adj_at = now;
                let (s, w) = state.levels(gain, now);
                strong = (strong + s).min(0xffff);
                weak = (weak + w).min(0xffff);
            }
        }
        self.schedule(now);
        if !due {
            return None;
        }
        self.sent = (strong as u16, weak as u16);
        Some(self.sent)
    }

    /// `ml_schedule_timer`.
    fn schedule(&mut self, now: u64) {
        self.next_at = self
            .states
            .iter()
            .filter(|state| state.started)
            .map(|state| {
                if state.playing {
                    state.next_change()
                } else {
                    state.play_at
                }
            })
            .filter(|at| *at >= now)
            .min();
    }
}

/// Force feedback for hardware without effect memory.
pub struct Memless {
    sink: Arc<dyn RumbleSink>,
    mixer: SharedRegistryLock<Mixer>,
}

impl core::fmt::Debug for Memless {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Memless").finish_non_exhaustive()
    }
}

/// Every memless device, for the timer they share.
static MEMLESS: SharedRegistryLock<Vec<Weak<Memless>>> = SharedRegistryLock::new(Vec::new());
static MEMLESS_TIMER: TimerList = TimerList::new(memless_timer, 0);

/// `ml_effect_timer`, for whichever devices are due.
fn memless_timer(_: TimerRef) {
    let devices: Vec<Arc<Memless>> = {
        let mut devices = MEMLESS.lock();
        devices.retain(|device| device.strong_count() != 0);
        devices.iter().filter_map(Weak::upgrade).collect()
    };
    for device in devices {
        let due = device.mixer.lock().next_at;
        match due {
            Some(at) if at <= jiffies() => device.run(Mixer::play),
            Some(at) => arm_memless_timer(at),
            None => {}
        }
    }
}

fn arm_memless_timer(at: u64) {
    // SAFETY: a static, so it never moves and is never freed.
    unsafe { timer_reduce(&MEMLESS_TIMER, at) };
}

impl Memless {
    /// `input_ff_create_memless` for a device that rumbles: declares the
    /// effects this can play on it and returns its slots.
    pub fn attach(caps: &mut DeviceCaps, sink: Arc<dyn RumbleSink>) -> FfDevice {
        narf_memory::debug_assert_shared(&*sink);
        let device = shared_arc(Self {
            sink,
            mixer: SharedRegistryLock::new(Mixer::new()),
        });
        {
            let mut devices = MEMLESS.lock();
            devices.retain(|device| device.strong_count() != 0);
            devices.push(Arc::downgrade(&device));
        }
        for code in [
            FF_RUMBLE,
            FF_GAIN,
            FF_PERIODIC,
            FF_SINE,
            FF_TRIANGLE,
            FF_SQUARE,
        ] {
            caps.add_ff(code);
        }
        FfDevice::new(caps, MEMLESS_EFFECTS, device)
    }

    /// Step the mixer, hand the hardware its new levels in the order they
    /// were worked out, and see to the next step.
    fn run(&self, step: impl FnOnce(&mut Mixer, u64) -> Option<(u16, u16)>) {
        let next_at = {
            let mut mixer = self.mixer.lock();
            if let Some((strong, weak)) = step(&mut mixer, jiffies()) {
                self.sink.rumble(strong, weak);
            }
            mixer.next_at
        };
        if let Some(at) = next_at {
            arm_memless_timer(at);
        }
    }
}

impl FfDriver for Memless {
    fn keeps_effects(&self) -> bool {
        false
    }

    fn upload<'a>(&'a self, effect: FfEffect, _old: Option<FfEffect>) -> FfFuture<'a> {
        self.run(|mixer, now| {
            mixer.upload(effect.id() as u16, effect, now);
            None
        });
        Box::pin(core::future::ready(Ok(())))
    }

    fn erase<'a>(&'a self, _id: u16) -> FfFuture<'a> {
        Box::pin(core::future::ready(Ok(())))
    }

    fn playback(&self, id: u16, value: i32) {
        self.run(|mixer, now| mixer.playback(id, value, now));
    }

    fn set_gain(&self, gain: u16) {
        self.run(|mixer, now| mixer.set_gain(gain, now));
    }
}

mod tests;
