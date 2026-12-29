// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Multicolor LED class — the NARF analogue of Linux's
//! `led-class-multicolor` (`drivers/leds/led-class-multicolor.c`,
//! `Documentation/leds/leds-class-multicolor.rst`).
//!
//! A multicolor LED is one LED-class device made of several colored
//! channels (sub-LEDs). It is published at `/sys/class/leds/<name>/`
//! like any other LED — `brightness`, `max_brightness`, `trigger` all
//! work — plus two attributes of its own:
//!
//! | file              | access | semantics                                   |
//! |-------------------|--------|---------------------------------------------|
//! | `multi_index`     | ro     | the channel colors, e.g. `red green blue`    |
//! | `multi_intensity` | rw     | one intensity per channel, `0..=max_brightness` |
//!
//! The intensities pick the color; `brightness` scales it. Each
//! channel is driven to `brightness * intensity / max_brightness`
//! (Linux `led_mc_calc_color_components`), so a trigger that blinks
//! the LED blinks it in the chosen color, and dimming keeps the hue.
//!
//! Hardware implements [`MulticolorLed`]: it receives the computed
//! per-channel levels. [`register_multicolor_led`] wraps it in a
//! [`McClassDev`] — the [`LedDevice`] the class, the trigger engine and
//! sysfs see.
//!
//! The older three-channel [`RgbLed`] surface (the BPF `narf_led_submit`
//! `ACTION_SET_COLOR` path) stays: [`register_rgb_led`] now also
//! publishes the device as a `red green blue` multicolor LED, so RGB
//! LEDs appear in sysfs and take triggers.
//!
//! `set_channels` may touch a slow transport (I²C / SMBus on real RGB
//! controllers), so it is a *sleepable* operation. The BPF path reaches it
//! only through the [`crate::worker`] drain — never from a program's atomic
//! context (`bpf/specification/spec.md` §4.6).

use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU32, Ordering};

use narf_lib::sync::{with_shared_alloc, IrqSafeSpinLock, SharedRegistryLock};

use crate::class::LedDevice;
use crate::triggers::Trigger;

// ── Colors ──────────────────────────────────────────────────────────

/// Channel colors, numbered as Linux's `LED_COLOR_ID_*`
/// (`include/dt-bindings/leds/common.h`), so a Devicetree `color`
/// property or a module's channel table means the same thing here.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum LedColor {
    White = 0,
    Red = 1,
    Green = 2,
    Blue = 3,
    Amber = 4,
    Violet = 5,
    Yellow = 6,
    Ir = 7,
    Multi = 8,
    Rgb = 9,
    Purple = 10,
    Orange = 11,
    Pink = 12,
    Cyan = 13,
    Lime = 14,
}

/// Every color, in id order (the index is the `LED_COLOR_ID_*` value).
const COLORS: [LedColor; 15] = [
    LedColor::White,
    LedColor::Red,
    LedColor::Green,
    LedColor::Blue,
    LedColor::Amber,
    LedColor::Violet,
    LedColor::Yellow,
    LedColor::Ir,
    LedColor::Multi,
    LedColor::Rgb,
    LedColor::Purple,
    LedColor::Orange,
    LedColor::Pink,
    LedColor::Cyan,
    LedColor::Lime,
];

impl LedColor {
    /// The color for a `LED_COLOR_ID_*` value, `None` past the table.
    #[must_use]
    pub fn from_id(id: u32) -> Option<Self> {
        COLORS.get(id as usize).copied()
    }

    /// The name Linux prints in `multi_index` (`led_colors[]` in
    /// `drivers/leds/led-core.c`).
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            LedColor::White => "white",
            LedColor::Red => "red",
            LedColor::Green => "green",
            LedColor::Blue => "blue",
            LedColor::Amber => "amber",
            LedColor::Violet => "violet",
            LedColor::Yellow => "yellow",
            LedColor::Ir => "ir",
            LedColor::Multi => "multicolor",
            LedColor::Rgb => "rgb",
            LedColor::Purple => "purple",
            LedColor::Orange => "orange",
            LedColor::Pink => "pink",
            LedColor::Cyan => "cyan",
            LedColor::Lime => "lime",
        }
    }

    /// A channel may carry any single color. `multicolor` and `rgb`
    /// name a whole multicolor LED, never one of its channels (Linux
    /// rejects them in `led_classdev_multicolor_register_ext`).
    #[must_use]
    pub fn is_channel_color(self) -> bool {
        !matches!(self, LedColor::Multi | LedColor::Rgb)
    }
}

/// Most channels one multicolor LED may have. Linux caps
/// `num_colors` at `LED_COLOR_ID_MAX`; real parts have 2–4.
pub const MAX_CHANNELS: usize = 8;

// ── Hardware trait ──────────────────────────────────────────────────

/// A multicolor LED's hardware: a fixed set of colored channels driven
/// together.
pub trait MulticolorLed: Send + Sync + core::fmt::Debug {
    /// sysfs name (`/sys/class/leds/<name>/`).
    fn name(&self) -> &str;
    /// The channel colors, in the order `set_channels` receives levels.
    fn channels(&self) -> &[LedColor];
    /// The LED's `max_brightness`, which also bounds each intensity.
    fn max_brightness(&self) -> u32;
    /// Drive every channel at once. `levels[i]` is channel `i`'s
    /// level in `0..=max_brightness()`; `levels.len()` equals
    /// `channels().len()`.
    fn set_channels(&self, levels: &[u32]);
}

/// The LED-class face of a multicolor LED: brightness, trigger and the
/// per-channel intensities, with the hardware behind it.
pub struct McClassDev {
    /// Its name in the class: `hw`'s, unless another LED had that.
    name: String,
    hw: Arc<dyn MulticolorLed>,
    brightness: AtomicU32,
    intensity: IrqSafeSpinLock<Vec<u32>>,
    trigger: IrqSafeSpinLock<Trigger>,
}

impl core::fmt::Debug for McClassDev {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("McClassDev")
            .field("name", &self.name)
            .field("channels", &self.hw.channels())
            .field("brightness", &self.brightness.load(Ordering::Relaxed))
            .finish_non_exhaustive()
    }
}

/// Each channel's level: `brightness * intensity / max_brightness`
/// (Linux `led_mc_calc_color_components`). Pure, so the scaling is
/// testable on the host.
#[must_use]
pub fn color_components(brightness: u32, intensity: &[u32], max_brightness: u32) -> Vec<u32> {
    let max = u64::from(max_brightness.max(1));
    let b = u64::from(brightness.min(max_brightness));
    intensity
        .iter()
        .map(|&i| (b * u64::from(i.min(max_brightness)) / max) as u32)
        .collect()
}

/// Parse a `multi_intensity` write: exactly `channels` unsigned
/// integers separated by whitespace, each clamped to
/// `max_brightness` (Linux `multi_intensity_store` clamps rather than
/// rejects). `None` for a wrong count or a non-number.
#[must_use]
pub fn parse_intensity(s: &str, channels: usize, max_brightness: u32) -> Option<Vec<u32>> {
    let mut out = Vec::with_capacity(channels);
    for tok in s.split_ascii_whitespace() {
        if out.len() == channels {
            return None;
        }
        let v: u32 = tok.parse().ok()?;
        out.push(v.min(max_brightness));
    }
    (out.len() == channels).then_some(out)
}

impl McClassDev {
    fn new(name: String, hw: Arc<dyn MulticolorLed>) -> Self {
        let n = hw.channels().len();
        // Linux leaves the intensities at what the driver set — zero
        // unless it chose a default. Start white-balanced at full so
        // a fresh `brightness` write lights the LED rather than
        // producing black.
        let max = hw.max_brightness();
        Self {
            name,
            hw,
            brightness: AtomicU32::new(0),
            intensity: IrqSafeSpinLock::new(alloc::vec![max; n]),
            trigger: IrqSafeSpinLock::new(Trigger::None),
        }
    }

    /// The hardware behind this class device.
    #[must_use]
    pub fn hw(&self) -> &Arc<dyn MulticolorLed> {
        &self.hw
    }

    /// `multi_index`: the channel color names, space-separated.
    #[must_use]
    pub fn multi_index(&self) -> String {
        let mut s = String::new();
        for (i, c) in self.hw.channels().iter().enumerate() {
            if i > 0 {
                s.push(' ');
            }
            s.push_str(c.name());
        }
        s
    }

    /// The current per-channel intensities.
    #[must_use]
    pub fn intensity(&self) -> Vec<u32> {
        self.intensity.lock().clone()
    }

    /// `multi_intensity` as sysfs prints it.
    #[must_use]
    pub fn multi_intensity(&self) -> String {
        let mut s = String::new();
        for (i, v) in self.intensity().iter().enumerate() {
            if i > 0 {
                s.push(' ');
            }
            s.push_str(&alloc::format!("{v}"));
        }
        s
    }

    /// Set the intensities and re-drive the LED at its current
    /// brightness (Linux `multi_intensity_store` →
    /// `led_set_brightness(led_cdev, led_cdev->brightness)`). Values
    /// past `max_brightness` are clamped. `Err(-EINVAL)` when the
    /// count does not match the channel count.
    pub fn set_intensity(&self, values: &[u32]) -> Result<(), i32> {
        if values.len() != self.hw.channels().len() {
            return Err(-22);
        }
        let max = self.hw.max_brightness();
        {
            let mut g = self.intensity.lock();
            for (slot, v) in g.iter_mut().zip(values) {
                *slot = (*v).min(max);
            }
        }
        self.apply(self.brightness.load(Ordering::Acquire));
        Ok(())
    }

    fn apply(&self, brightness: u32) {
        let intensity = self.intensity();
        let levels = color_components(brightness, &intensity, self.hw.max_brightness());
        self.hw.set_channels(&levels);
    }
}

impl LedDevice for McClassDev {
    fn name(&self) -> &str {
        &self.name
    }

    fn max_brightness(&self) -> u32 {
        self.hw.max_brightness()
    }

    fn brightness(&self) -> u32 {
        self.brightness.load(Ordering::Acquire)
    }

    fn set_brightness(&self, level: u32) {
        let level = level.min(self.hw.max_brightness());
        self.brightness.store(level, Ordering::Release);
        self.apply(level);
    }

    fn current_trigger(&self) -> Trigger {
        self.trigger.lock().clone()
    }

    fn set_trigger(&self, trigger: Trigger) {
        *self.trigger.lock() = trigger;
    }
}

/// Published multicolor LEDs, by name. The LED class holds the same
/// objects as `Arc<dyn LedDevice>`; this table keeps the concrete type
/// so sysfs can add `multi_index` / `multi_intensity`.
static MC_LEDS: SharedRegistryLock<Vec<Arc<McClassDev>>> = SharedRegistryLock::new(Vec::new());

/// Why a multicolor registration was refused.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum McError {
    /// No channels, more than [`MAX_CHANNELS`], or a `multicolor` /
    /// `rgb` channel.
    BadChannels,
    /// `max_brightness` is zero.
    BadMaxBrightness,
}

/// Check a channel table the way Linux's
/// `led_classdev_multicolor_register_ext` does: at least one channel,
/// at most [`MAX_CHANNELS`], every one a single color.
pub fn validate_channels(channels: &[LedColor]) -> Result<(), McError> {
    if channels.is_empty()
        || channels.len() > MAX_CHANNELS
        || channels.iter().any(|c| !c.is_channel_color())
    {
        return Err(McError::BadChannels);
    }
    Ok(())
}

/// Register a multicolor LED with the LED class
/// (`devm_led_classdev_multicolor_register`). Publishes
/// `/sys/class/leds/<name>/` with `multi_index` and `multi_intensity`
/// beside the usual attributes. [`LedDevice::name`] of the device returned is
/// its name in the class, which is another than `hw`'s if an LED had that
/// already ([`crate::class::register_led`]).
pub fn register_multicolor_led(hw: Arc<dyn MulticolorLed>) -> Result<Arc<McClassDev>, McError> {
    narf_memory::debug_assert_shared(&*hw);
    validate_channels(hw.channels())?;
    if hw.max_brightness() == 0 {
        return Err(McError::BadMaxBrightness);
    }
    let asked = with_shared_alloc(|| String::from(hw.name()));
    let mut listed: Option<Arc<McClassDev>> = None;
    Ok(crate::class::register_as(&asked, |renamed| {
        let name = renamed.unwrap_or_else(|| asked.clone());
        let dev = Arc::new(McClassDev::new(name, hw.clone()));
        // Before the class has it, for sysfs to see that it is multicolor.
        let mut table = MC_LEDS.lock();
        if let Some(before) = listed.replace(dev.clone()) {
            table.retain(|d| !Arc::ptr_eq(d, &before));
        }
        table.push(dev.clone());
        (dev.clone() as Arc<dyn LedDevice>, dev)
    }))
}

/// The multicolor class device published as `name`, if that LED is
/// multicolor.
#[must_use]
pub fn lookup_multicolor_led(name: &str) -> Option<Arc<McClassDev>> {
    MC_LEDS.lock().iter().find(|d| d.name() == name).cloned()
}

/// Drop `name` from the multicolor and RGB tables. Called by
/// [`crate::class::unregister_led`], so neither outlives the class entry.
pub(crate) fn forget(name: &str) {
    MC_LEDS.lock().retain(|d| d.name() != name);
    RGB_LEDS.lock().retain(|(_, class)| class.name() != name);
}

fn same_object(a: &Arc<dyn LedDevice>, b: &Arc<McClassDev>) -> bool {
    core::ptr::eq(Arc::as_ptr(a).cast::<u8>(), Arc::as_ptr(b).cast::<u8>())
}

/// The multicolor class device behind `dev`, when `dev` is one. sysfs
/// uses it to add `multi_index` / `multi_intensity`.
#[must_use]
pub fn multicolor_for(dev: &Arc<dyn LedDevice>) -> Option<Arc<McClassDev>> {
    MC_LEDS.lock().iter().find(|d| same_object(dev, d)).cloned()
}

/// Number of published multicolor LEDs.
#[must_use]
pub fn multicolor_led_count() -> usize {
    MC_LEDS.lock().len()
}

// ── Three-channel RGB surface ───────────────────────────────────────

/// A three-channel RGB LED, the surface the BPF `ACTION_SET_COLOR`
/// command drives.
pub trait RgbLed: Send + Sync {
    /// sysfs-style name.
    fn name(&self) -> &str;
    /// Drive the LED to `(r, g, b)`, each `0..=255`.
    fn set_color(&self, r: u8, g: u8, b: u8);
    /// The last color set.
    fn color(&self) -> (u8, u8, u8);
}

/// An RGB LED and the class device that shows it.
type ShownRgbLed = (Arc<dyn RgbLed>, Arc<McClassDev>);

static RGB_LEDS: SharedRegistryLock<Vec<ShownRgbLed>> = SharedRegistryLock::new(Vec::new());

const RGB_CHANNELS: [LedColor; 3] = [LedColor::Red, LedColor::Green, LedColor::Blue];

/// An [`RgbLed`] seen as a `red green blue` multicolor LED.
struct RgbAdapter {
    name: String,
    inner: Arc<dyn RgbLed>,
}

impl core::fmt::Debug for RgbAdapter {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("RgbAdapter")
            .field("name", &self.name)
            .finish_non_exhaustive()
    }
}

impl MulticolorLed for RgbAdapter {
    fn name(&self) -> &str {
        &self.name
    }
    fn channels(&self) -> &[LedColor] {
        &RGB_CHANNELS
    }
    fn max_brightness(&self) -> u32 {
        255
    }
    fn set_channels(&self, levels: &[u32]) {
        let ch = |i: usize| levels.get(i).copied().unwrap_or(0).min(255) as u8;
        self.inner.set_color(ch(0), ch(1), ch(2));
    }
}

/// Register an RGB LED: publish it in the LED class as a `red green blue`
/// multicolor LED, under a name that is free
/// ([`crate::class::register_led`]).
pub fn register_rgb_led(dev: Arc<dyn RgbLed>) {
    narf_memory::debug_assert_shared(&*dev);
    let adapter = with_shared_alloc(|| {
        Arc::new(RgbAdapter {
            name: String::from(dev.name()),
            inner: dev.clone(),
        })
    });
    // Three single-color channels and max 255 always validate.
    if let Ok(class) = register_multicolor_led(adapter) {
        RGB_LEDS.lock().push((dev, class));
    }
}

/// Set RGB LED `idx` (in [`rgb_led_devices`] order) to `(r, g, b)` —
/// the BPF `ACTION_SET_COLOR` command. The color becomes the intensities of
/// its multicolor LED at full brightness, so sysfs reads back what was set.
pub fn set_rgb_color(idx: usize, r: u8, g: u8, b: u8) -> bool {
    let Some(class) = RGB_LEDS.lock().get(idx).map(|(_, class)| class.clone()) else {
        return false;
    };
    let _ = class.set_intensity(&[u32::from(r), u32::from(g), u32::from(b)]);
    class.set_brightness(class.max_brightness());
    true
}

/// Snapshot the registered RGB LEDs. Allocates — callers must be able
/// to sleep (the drain worker, not a BPF atomic kfunc).
pub fn rgb_led_devices() -> Vec<Arc<dyn RgbLed>> {
    RGB_LEDS.lock().iter().map(|(dev, _)| dev.clone()).collect()
}

/// Number of registered RGB LEDs.
pub fn rgb_led_count() -> usize {
    RGB_LEDS.lock().len()
}

/// Look an RGB LED up by its name in the class.
pub fn lookup_rgb_led_by_name(name: &str) -> Option<Arc<dyn RgbLed>> {
    let leds = RGB_LEDS.lock();
    let (dev, _) = leds.iter().find(|(_, class)| class.name() == name)?;
    Some(dev.clone())
}

#[doc(hidden)]
pub fn __reset_for_test() {
    RGB_LEDS.lock().clear();
    MC_LEDS.lock().clear();
}

/// A software RGB LED: stores the color, drives no hardware. The
/// registered stand-in for tests and headless boots.
#[derive(Debug)]
pub struct SimpleRgbLed {
    name: String,
    /// Packed `0x00RRGGBB`.
    rgb: AtomicU32,
}

impl SimpleRgbLed {
    #[must_use]
    pub fn new(name: &str) -> Self {
        Self {
            name: String::from(name),
            rgb: AtomicU32::new(0),
        }
    }
}

impl RgbLed for SimpleRgbLed {
    fn name(&self) -> &str {
        &self.name
    }
    fn set_color(&self, r: u8, g: u8, b: u8) {
        let packed = (u32::from(r) << 16) | (u32::from(g) << 8) | u32::from(b);
        self.rgb.store(packed, Ordering::Release);
    }
    fn color(&self) -> (u8, u8, u8) {
        let v = self.rgb.load(Ordering::Acquire);
        ((v >> 16) as u8, (v >> 8) as u8, v as u8)
    }
}

/// A software multicolor LED with any channel set: records the last
/// levels it was driven to. For tests and headless boots.
#[derive(Debug)]
pub struct SimpleMulticolorLed {
    name: String,
    channels: Vec<LedColor>,
    max: u32,
    levels: IrqSafeSpinLock<Vec<u32>>,
}

impl SimpleMulticolorLed {
    #[must_use]
    pub fn new(name: &str, channels: &[LedColor], max_brightness: u32) -> Self {
        Self {
            name: String::from(name),
            channels: channels.to_vec(),
            max: max_brightness,
            levels: IrqSafeSpinLock::new(alloc::vec![0; channels.len()]),
        }
    }

    /// The last per-channel levels driven.
    #[must_use]
    pub fn levels(&self) -> Vec<u32> {
        self.levels.lock().clone()
    }
}

impl MulticolorLed for SimpleMulticolorLed {
    fn name(&self) -> &str {
        &self.name
    }
    fn channels(&self) -> &[LedColor] {
        &self.channels
    }
    fn max_brightness(&self) -> u32 {
        self.max
    }
    fn set_channels(&self, levels: &[u32]) {
        let mut g = self.levels.lock();
        g.clear();
        g.extend_from_slice(levels);
    }
}
