// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Smoke tests for `narf-drivers-leds`.
//!
//! Coverage:
//! - Registry add/lookup/remove.
//! - GPIO LED: active-high and active-low brightness → pin state.
//! - PWM LED: duty cycle calculation.
//! - Trigger engine: Heartbeat ramp, Timer duty, AudioMute level,
//!   default trigger.
//! - HID kbd Caps Lock LED → SET_REPORT byte.

extern crate alloc;

use alloc::boxed::Box;
use alloc::sync::Arc;
use core::sync::atomic::{AtomicU32, AtomicU8, Ordering};

use narf_kernel_test::{kernel_test_in, TestResult};

use crate::class::{
    __reset_for_test, led_devices, lookup_led_by_name, register_led, unregister_led, LedDevice,
    SimpleLed,
};
use crate::leds_gpio::{DefaultState, LedGpio};
use crate::leds_input_caps::{
    register_set_report, unregister_set_report, LedCapsLock, HID_LED_BYTE, HID_LED_CAPS_LOCK,
};
use crate::leds_pwm::LedPwm;
use crate::sysfs_bridge::populate_leds_class;
use crate::triggers::{__compute_brightness_for_test, set_audio_muted, Trigger};

// ── Mock GPIO controller ───────────────────────────────────────────

use narf_drivers_gpio::{GpioController, GpioError, GpioIrqConfig, GpioPull};
use narf_lib::sync::IrqSafeSpinLock;

#[derive(Debug)]
struct MockGpio {
    pins: IrqSafeSpinLock<alloc::vec::Vec<bool>>,
}

impl MockGpio {
    fn new(count: u16) -> Self {
        Self {
            pins: IrqSafeSpinLock::new(alloc::vec![false; count as usize]),
        }
    }

    fn pin_state(&self, pin: u16) -> bool {
        self.pins.lock()[pin as usize]
    }
}

impl GpioController for MockGpio {
    fn name(&self) -> &str {
        "mock-gpio"
    }
    fn pin_count(&self) -> u16 {
        self.pins.lock().len() as u16
    }
    fn read_pin(&self, pin: u16) -> Result<bool, GpioError> {
        Ok(self.pins.lock()[pin as usize])
    }
    fn set_pin(&self, pin: u16, value: bool) -> Result<(), GpioError> {
        self.pins.lock()[pin as usize] = value;
        Ok(())
    }
    fn register_irq(
        &self,
        _pin: u16,
        _pull: GpioPull,
        _irq: GpioIrqConfig,
        _handler: narf_drivers_gpio::GpioIrqHandler,
    ) -> Result<(), GpioError> {
        Ok(())
    }
    fn unregister_irq(&self, _pin: u16) {}
}

// ── Mock PWM device ────────────────────────────────────────────────

use narf_pwm::{PwmConfig, PwmDevice, PwmError};

#[derive(Debug)]
struct MockPwm {
    last_duty: IrqSafeSpinLock<u64>,
}

impl MockPwm {
    fn new() -> Self {
        Self {
            last_duty: IrqSafeSpinLock::new(0),
        }
    }
    fn last_duty_ns(&self) -> u64 {
        *self.last_duty.lock()
    }
}

#[async_trait::async_trait]
impl PwmDevice for MockPwm {
    async fn set_config(&self, _channel: u32, config: &PwmConfig) -> Result<(), PwmError> {
        *self.last_duty.lock() = config.duty_cycle_ns;
        Ok(())
    }
    async fn enable(&self, _channel: u32) -> Result<(), PwmError> {
        Ok(())
    }
    async fn disable(&self, _channel: u32) -> Result<(), PwmError> {
        Ok(())
    }
    fn channel_count(&self) -> u32 {
        1
    }
}

// ── Test 1: registry add / lookup / remove ────────────────────────

fn smoke_led_registry_add_remove() -> TestResult {
    __reset_for_test();
    let gpio = Arc::new(MockGpio::new(4));
    let led = Arc::new(LedGpio::new(
        "test::power",
        gpio,
        0,
        false,
        DefaultState::Off,
    ));
    register_led(led);
    if lookup_led_by_name("test::power").is_none() {
        return TestResult::Fail("LED not found after register");
    }
    unregister_led("test::power");
    if lookup_led_by_name("test::power").is_some() {
        return TestResult::Fail("LED still present after unregister");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/leds", smoke_led_registry_add_remove);

// ── Test 2: names in the class are unique ───────────────────────────────

fn smoke_led_registry_unique_names() -> TestResult {
    __reset_for_test();
    let gpio = Arc::new(MockGpio::new(4));
    let led_a = Arc::new(LedGpio::new(
        "test::dup",
        gpio.clone(),
        0,
        false,
        DefaultState::Off,
    ));
    let led_b = Arc::new(LedGpio::new("test::dup", gpio, 1, false, DefaultState::Off));
    register_led(led_a);
    let second = register_led(led_b);
    if led_devices().len() != 2 || second.name() != "test::dup_1" {
        return TestResult::Fail("a second LED of a name should get the next free name");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/leds", smoke_led_registry_unique_names);

// ── Test 3: GPIO LED active-high set_brightness(1) → pin high ────

fn smoke_gpio_led_active_high_on() -> TestResult {
    let gpio = Arc::new(MockGpio::new(4));
    let led = LedGpio::new("test::ah", gpio.clone(), 0, false, DefaultState::Off);
    if gpio.pin_state(0) {
        return TestResult::Fail("pin should be low initially (active-high, off)");
    }
    led.set_brightness(1);
    if !gpio.pin_state(0) {
        return TestResult::Fail("set_brightness(1) on active-high LED should drive pin high");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/leds", smoke_gpio_led_active_high_on);

// ── Test 4: GPIO LED active-low set_brightness(1) → pin low ──────

fn smoke_gpio_led_active_low_on() -> TestResult {
    let gpio = Arc::new(MockGpio::new(4));
    // Active-low: DefaultState::Off drives pin high (inactive).
    let led = LedGpio::new("test::al", gpio.clone(), 1, true, DefaultState::Off);
    // Off → active-low → pin driven high.
    if !gpio.pin_state(1) {
        return TestResult::Fail("active-low off should drive pin high");
    }
    led.set_brightness(1);
    // On → active-low → pin driven low.
    if gpio.pin_state(1) {
        return TestResult::Fail("set_brightness(1) on active-low LED should drive pin low");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/leds", smoke_gpio_led_active_low_on);

// ── Test 5: PWM LED set_brightness(50) → 50% duty (max=100) ──────

fn smoke_pwm_led_50pct_duty() -> TestResult {
    let pwm = Arc::new(MockPwm::new());
    let period_ns = 1_000_000u64; // 1 ms = 1 kHz
    let led = LedPwm::new("test::pwm", pwm.clone(), 0, period_ns, 100);
    // duty for level=50 = 50 * 1_000_000 / 100 = 500_000 ns
    let expected_duty = 500_000u64;
    let computed = led.duty_ns(50);
    if computed != expected_duty {
        return TestResult::Fail("duty_ns(50) wrong for max=100 period=1ms");
    }
    led.set_brightness(50);
    let actual_duty = pwm.last_duty_ns();
    if actual_duty != expected_duty {
        return TestResult::Fail("PWM device did not receive 50% duty cycle");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/leds", smoke_pwm_led_50pct_duty);

// ── Test 6: Trigger::Heartbeat ramp values over time ─────────────

fn smoke_trigger_heartbeat_ramp() -> TestResult {
    let max = 255u32;
    // At tick 0 the first pulse should be max.
    let t0 = __compute_brightness_for_test(&Trigger::Heartbeat, 0, max);
    if t0 != max {
        return TestResult::Fail("heartbeat tick 0 should be max brightness");
    }
    // At tick 2 the second pulse should be max.
    let t2 = __compute_brightness_for_test(&Trigger::Heartbeat, 2, max);
    if t2 != max {
        return TestResult::Fail("heartbeat tick 2 should be max brightness");
    }
    // At tick 5 (middle of off phase) brightness should be 0.
    let t5 = __compute_brightness_for_test(&Trigger::Heartbeat, 5, max);
    if t5 != 0 {
        return TestResult::Fail("heartbeat tick 5 should be 0");
    }
    // Pattern repeats at tick 10.
    let t10 = __compute_brightness_for_test(&Trigger::Heartbeat, 10, max);
    if t10 != max {
        return TestResult::Fail("heartbeat should repeat at tick 10");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/leds", smoke_trigger_heartbeat_ramp);

// ── Test 7: Trigger::Timer on=200ms off=800ms → 20% duty ─────────

fn smoke_trigger_timer_duty() -> TestResult {
    let max = 1u32;
    let t = Trigger::Timer {
        on_ms: 200,
        off_ms: 800,
    };
    // period = 1000 ms = 10 ticks; on = 2 ticks.
    // tick 0 → on, tick 1 → on, tick 2 → off … tick 9 → off.
    let on_count = (0u32..10)
        .filter(|&i| __compute_brightness_for_test(&t, i, max) > 0)
        .count();
    if on_count != 2 {
        return TestResult::Fail("timer 200/800 should be on for 2 of 10 ticks (20%)");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/leds", smoke_trigger_timer_duty);

// ── Test 8: Trigger::AudioMute level follows reported mute state ────

fn smoke_trigger_audio_mute_level() -> TestResult {
    crate::triggers::__reset_for_test();
    // Default state is unmuted → off.
    if __compute_brightness_for_test(&Trigger::AudioMute, 0, 1) != 0 {
        return TestResult::Fail("audio-mute must be off while unmuted");
    }
    set_audio_muted(true);
    if __compute_brightness_for_test(&Trigger::AudioMute, 0, 1) != 1 {
        return TestResult::Fail("audio-mute must be on while muted");
    }
    if __compute_brightness_for_test(&Trigger::AudioMute, 7, 255) != 255 {
        return TestResult::Fail("audio-mute must drive max brightness while muted");
    }
    set_audio_muted(false);
    if __compute_brightness_for_test(&Trigger::AudioMute, 0, 1) != 0 {
        return TestResult::Fail("audio-mute must turn off on unmute");
    }
    crate::triggers::__reset_for_test();
    TestResult::Pass
}
kernel_test_in!("drivers/leds", smoke_trigger_audio_mute_level);

// ── Test 8b: mic-mute state bit defaults false, follows the feed ────
//
// The `audio-micmute` trigger is a module (tracker #2448); this pins
// the core-side contract it reads: the bit defaults `false` until
// the lane-4 sound feed calls `set_audio_micmuted`.

fn smoke_trigger_audio_micmute_state() -> TestResult {
    crate::triggers::__reset_for_test();
    if crate::triggers::audio_mic_muted() {
        return TestResult::Fail("mic-mute must default to unmuted (false)");
    }
    crate::triggers::set_audio_micmuted(true);
    if !crate::triggers::audio_mic_muted() {
        return TestResult::Fail("mic-mute must read true after the feed reports muted");
    }
    crate::triggers::set_audio_micmuted(false);
    if crate::triggers::audio_mic_muted() {
        return TestResult::Fail("mic-mute must read false after the feed reports unmuted");
    }
    crate::triggers::__reset_for_test();
    TestResult::Pass
}
kernel_test_in!("drivers/leds", smoke_trigger_audio_micmute_state);

// ── smoke: module-trigger registry + default-trigger map ──────────
// Tracker #2448: the `audio-micmute` trigger module registers
// through `narf_led_register_trigger`; the core keeps the registry
// and the default-trigger map, and the engine clamps the module's
// computed brightness to [0, max].

fn smoke_module_trigger_register_rules() -> TestResult {
    crate::triggers::__reset_for_test();
    let compute = alloc::sync::Arc::new(|max: u32, _ticks: u32| max);
    // Empty name rejected; builtin names win on collision.
    if crate::triggers::register_module_trigger("", compute.clone()).is_ok() {
        return TestResult::Fail("empty module-trigger name accepted");
    }
    if crate::triggers::register_module_trigger("audio-mute", compute.clone()).is_ok() {
        return TestResult::Fail("module trigger stole the builtin audio-mute name");
    }
    let handle = match crate::triggers::register_module_trigger("audio-micmute", compute.clone()) {
        Ok(h) => h,
        Err(_) => return TestResult::Fail("audio-micmute registration failed"),
    };
    if handle == 0 {
        return TestResult::Fail("module-trigger handle 0 is the invalid handle");
    }
    // Duplicate name rejected.
    if crate::triggers::register_module_trigger("audio-micmute", compute.clone()).is_ok() {
        return TestResult::Fail("duplicate module-trigger name accepted");
    }
    // Name ↔ trigger round-trip through the registry.
    if crate::triggers::trigger_from_name("audio-micmute")
        != Some(crate::triggers::Trigger::Module(handle))
    {
        return TestResult::Fail("module trigger name did not resolve to its handle");
    }
    if crate::triggers::name_of_trigger(&crate::triggers::Trigger::Module(handle))
        != Some(alloc::string::String::from("audio-micmute"))
    {
        return TestResult::Fail("module trigger handle did not resolve to its name");
    }
    // Engine clamps the module's computed brightness to [0, max].
    let over = alloc::sync::Arc::new(|_max: u32, _ticks: u32| u32::MAX);
    let over_handle = match crate::triggers::register_module_trigger("over-bright", over) {
        Ok(h) => h,
        Err(_) => return TestResult::Fail("over-bright registration failed"),
    };
    if crate::triggers::__compute_brightness_for_test(
        &crate::triggers::Trigger::Module(over_handle),
        0,
        7,
    ) != 7
    {
        return TestResult::Fail("module trigger brightness was not clamped to max");
    }
    // Unknown handle computes dark (unregistered between snapshot
    // and compute).
    if crate::triggers::__compute_brightness_for_test(
        &crate::triggers::Trigger::Module(u64::MAX),
        0,
        7,
    ) != 0
    {
        return TestResult::Fail("unknown module-trigger handle did not compute dark");
    }
    // Unknown name unregisters with -ENODEV.
    if crate::triggers::unregister_module_trigger("no-such-trigger") != Err(-19) {
        return TestResult::Fail("unregister of an unknown trigger did not return -ENODEV");
    }
    if crate::triggers::unregister_module_trigger("audio-micmute").is_err() {
        return TestResult::Fail("unregister of audio-micmute failed");
    }
    crate::triggers::__reset_for_test();
    TestResult::Pass
}
kernel_test_in!("drivers/leds", smoke_module_trigger_register_rules);

fn smoke_module_trigger_busy_and_force() -> TestResult {
    crate::triggers::__reset_for_test();
    crate::class::__reset_for_test();
    let compute = alloc::sync::Arc::new(|max: u32, _ticks: u32| max);
    let handle = match crate::triggers::register_module_trigger("audio-micmute", compute) {
        Ok(h) => h,
        Err(_) => return TestResult::Fail("audio-micmute registration failed"),
    };
    let led = alloc::sync::Arc::new(crate::class::SimpleLed::onoff("platform::micmute"));
    crate::class::register_led(led.clone());
    led.set_trigger(crate::triggers::Trigger::Module(handle));
    // Voluntary unregister refuses while a LED uses the trigger.
    if crate::triggers::unregister_module_trigger("audio-micmute") != Err(-16) {
        return TestResult::Fail("unregister of an in-use trigger did not return -EBUSY");
    }
    // The backstop force-reverts the LED to None, then removes it.
    if !crate::triggers::force_unregister_module_trigger("audio-micmute") {
        return TestResult::Fail("force-unregister reported no entry");
    }
    if led.current_trigger() != crate::triggers::Trigger::None {
        return TestResult::Fail("force-unregister did not revert the LED to None");
    }
    if crate::triggers::trigger_from_name("audio-micmute").is_some() {
        return TestResult::Fail("force-unregistered trigger still resolves by name");
    }
    crate::triggers::__reset_for_test();
    crate::class::__reset_for_test();
    TestResult::Pass
}
kernel_test_in!("drivers/leds", smoke_module_trigger_busy_and_force);

fn smoke_default_trigger_pending_resolution() -> TestResult {
    crate::triggers::__reset_for_test();
    crate::class::__reset_for_test();
    // Default recorded before the trigger module exists: the LED
    // stays on None until the trigger registers.
    let led = alloc::sync::Arc::new(crate::class::SimpleLed::onoff("platform::micmute"));
    crate::class::register_led(led.clone());
    crate::triggers::set_led_default_trigger("platform::micmute", "audio-micmute");
    if led.current_trigger() != crate::triggers::Trigger::None {
        return TestResult::Fail("pending default applied before its trigger existed");
    }
    // Trigger registers later: the pending default resolves.
    let compute = alloc::sync::Arc::new(|max: u32, _ticks: u32| max);
    let handle = match crate::triggers::register_module_trigger("audio-micmute", compute) {
        Ok(h) => h,
        Err(_) => return TestResult::Fail("audio-micmute registration failed"),
    };
    if led.current_trigger() != crate::triggers::Trigger::Module(handle) {
        return TestResult::Fail("pending default did not resolve when the trigger registered");
    }
    // Default recorded before the LED exists: applies at LED
    // registration time.
    crate::triggers::set_led_default_trigger("platform::mute", "audio-mute");
    let mute = alloc::sync::Arc::new(crate::class::SimpleLed::onoff("platform::mute"));
    crate::class::register_led(mute.clone());
    if mute.current_trigger() != crate::triggers::Trigger::AudioMute {
        return TestResult::Fail("default recorded before LED registration did not apply");
    }
    crate::triggers::__reset_for_test();
    crate::class::__reset_for_test();
    TestResult::Pass
}
kernel_test_in!("drivers/leds", smoke_default_trigger_pending_resolution);

// ── Test 9: trigger engine tick drives an AudioMute LED ─────────────

fn smoke_trigger_audio_mute_tick() -> TestResult {
    crate::__reset_all_for_test();
    let led = Arc::new(SimpleLed::onoff("test::audiomute"));
    led.set_trigger(Trigger::AudioMute);
    register_led(led.clone());
    // Muted → next tick lights the LED.
    set_audio_muted(true);
    crate::triggers::tick();
    if led.brightness() != 1 {
        unregister_led("test::audiomute");
        return TestResult::Fail("tick must light the audio-mute LED while muted");
    }
    // Unmuted → next tick turns it off.
    set_audio_muted(false);
    crate::triggers::tick();
    if led.brightness() != 0 {
        unregister_led("test::audiomute");
        return TestResult::Fail("tick must turn off the audio-mute LED on unmute");
    }
    unregister_led("test::audiomute");
    crate::__reset_all_for_test();
    TestResult::Pass
}
kernel_test_in!("drivers/leds", smoke_trigger_audio_mute_tick);

// ── Test 10: default trigger is None ──────────────────────────────

fn smoke_led_default_trigger_is_none() -> TestResult {
    let gpio = Arc::new(MockGpio::new(4));
    let led = LedGpio::new("test::def", gpio, 0, false, DefaultState::Off);
    if led.current_trigger() != Trigger::None {
        return TestResult::Fail("default trigger should be None");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/leds", smoke_led_default_trigger_is_none);

// ── Test 11: HID Caps Lock LED → SET_REPORT 0x02 byte ─────────────

fn smoke_hid_capslock_set_report() -> TestResult {
    // Reset shared HID LED byte.
    HID_LED_BYTE.store(0, Ordering::SeqCst);

    // Capture the byte that gets sent.
    static CAPTURED: AtomicU8 = AtomicU8::new(0);
    fn capture_report(byte: u8) {
        CAPTURED.store(byte, Ordering::SeqCst);
    }

    register_set_report(capture_report);

    let led = LedCapsLock::new("input0::capslock");
    led.set_brightness(1);

    unregister_set_report();

    let got = CAPTURED.load(Ordering::SeqCst);
    if got & HID_LED_CAPS_LOCK == 0 {
        return TestResult::Fail("SET_REPORT byte should have bit 1 (Caps Lock) set");
    }
    // Verify the exact bit value matches the standard.
    if HID_LED_CAPS_LOCK != 0x02 {
        return TestResult::Fail("HID_LED_CAPS_LOCK constant should be 0x02");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/leds", smoke_hid_capslock_set_report);

// ── Test 12: multiple LEDs coexist in registry ───────────────────

fn smoke_led_registry_multi() -> TestResult {
    __reset_for_test();
    for i in 0u16..4 {
        let gpio = Arc::new(MockGpio::new(8));
        let name = alloc::format!("test::led{i}");
        let led = Arc::new(LedGpio::new(name, gpio, i, false, DefaultState::Off));
        register_led(led);
    }
    let all = led_devices();
    if all.len() != 4 {
        return TestResult::Fail("expected 4 LEDs in registry");
    }
    for i in 0u16..4 {
        let name = alloc::format!("test::led{i}");
        if lookup_led_by_name(&name).is_none() {
            return TestResult::Fail("LED not found by name after multi-register");
        }
    }
    TestResult::Pass
}
kernel_test_in!("drivers/leds", smoke_led_registry_multi);

// ── engine worker: the BPF command mailbox ─────────────────────────

fn smoke_led_worker_applies_brightness_blink_off() -> TestResult {
    use crate::class::SimpleLed;
    use crate::worker::{drain, submit_command, ACTION_BLINK, ACTION_OFF, ACTION_SET_BRIGHTNESS};
    crate::__reset_all_for_test();
    register_led(Arc::new(SimpleLed::brightness_led("bpf-lvl")));
    let idx = led_devices()
        .iter()
        .position(|d| d.name() == "bpf-lvl")
        .expect("registered") as u32;

    // Brightness.
    if !submit_command(idx, ACTION_SET_BRIGHTNESS, 200) {
        return TestResult::Fail("mailbox rejected a brightness command");
    }
    drain();
    if led_devices()[idx as usize].brightness() != 200 {
        return TestResult::Fail("brightness command did not reach the LED");
    }

    // Blink → Timer trigger (on 250 ms, off 100 ms).
    let _ = submit_command(idx, ACTION_BLINK, (250u32 << 16) | 100);
    drain();
    match led_devices()[idx as usize].current_trigger() {
        Trigger::Timer {
            on_ms: 250,
            off_ms: 100,
        } => {}
        _ => return TestResult::Fail("blink command did not set a Timer trigger"),
    }

    // Off → trigger cleared + brightness 0.
    let _ = submit_command(idx, ACTION_OFF, 0);
    drain();
    if led_devices()[idx as usize].brightness() != 0
        || led_devices()[idx as usize].current_trigger() != Trigger::None
    {
        return TestResult::Fail("off command did not clear the LED");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/leds",
    smoke_led_worker_applies_brightness_blink_off
);

/// The engine runs as periodic delayed work: once started, a submitted
/// command reaches its LED within a few periods with nobody draining the
/// mailbox by hand.
fn smoke_led_engine_runs_as_delayed_work() -> TestResult {
    use crate::class::SimpleLed;
    use crate::worker::{__restart_for_test, start_worker, submit_command, ACTION_SET_BRIGHTNESS};
    crate::__reset_all_for_test();
    register_led(Arc::new(SimpleLed::brightness_led("wq-lvl")));
    let idx = led_devices()
        .iter()
        .position(|d| d.name() == "wq-lvl")
        .expect("registered") as u32;
    start_worker();
    // An earlier smoke's scheduler queue reset can strand the boot engine.
    __restart_for_test();
    if !submit_command(idx, ACTION_SET_BRIGHTNESS, 77) {
        return TestResult::Fail("mailbox rejected a brightness command");
    }
    let end = narf_time::monotonic_ns() + 1_000_000_000;
    while narf_time::monotonic_ns() < end && led_devices()[idx as usize].brightness() != 77 {
        let _ = narf_scheduler::poll_one_round();
        core::hint::spin_loop();
    }
    if led_devices()[idx as usize].brightness() != 77 {
        return TestResult::Fail("the engine work did not apply a queued command");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/leds", smoke_led_engine_runs_as_delayed_work);

fn smoke_led_worker_sets_rgb_color() -> TestResult {
    use crate::multicolor::{register_rgb_led, rgb_led_devices, SimpleRgbLed};
    use crate::worker::{drain, submit_command, ACTION_SET_COLOR};
    crate::__reset_all_for_test();
    register_rgb_led(Arc::new(SimpleRgbLed::new("bpf-rgb")));

    // 0xFF8000 = (255, 128, 0).
    if !submit_command(0, ACTION_SET_COLOR, 0x00FF_8000) {
        return TestResult::Fail("mailbox rejected a color command");
    }
    drain();
    let devs = rgb_led_devices();
    match devs.first() {
        Some(dev) if dev.color() == (0xFF, 0x80, 0x00) => TestResult::Pass,
        Some(_) => TestResult::Fail("color command did not reach the RGB LED"),
        None => TestResult::Fail("RGB LED vanished"),
    }
}
kernel_test_in!("drivers/leds", smoke_led_worker_sets_rgb_color);

fn smoke_led_worker_mailbox_bounds_and_frees() -> TestResult {
    use crate::class::SimpleLed;
    use crate::worker::{drain, submit_command, ACTION_SET_BRIGHTNESS};
    crate::__reset_all_for_test();
    register_led(Arc::new(SimpleLed::onoff("bpf-full")));

    // A lossy ring must eventually refuse rather than allocate or block —
    // that is what makes the kfunc atomic-context safe.
    while submit_command(0, ACTION_SET_BRIGHTNESS, 1) {}
    if submit_command(0, ACTION_SET_BRIGHTNESS, 1) {
        return TestResult::Fail("mailbox accepted past its capacity");
    }
    // Draining frees the slots.
    drain();
    if !submit_command(0, ACTION_SET_BRIGHTNESS, 1) {
        return TestResult::Fail("mailbox did not free slots after a drain");
    }
    drain();
    TestResult::Pass
}
kernel_test_in!("drivers/leds", smoke_led_worker_mailbox_bounds_and_frees);

fn smoke_led_worker_preserves_full_device_index() -> TestResult {
    use crate::class::SimpleLed;
    use crate::worker::{drain, submit_command, ACTION_SET_BRIGHTNESS};
    crate::__reset_all_for_test();
    register_led(Arc::new(SimpleLed::brightness_led("bpf-index-width")));

    // The old packed mailbox silently truncated idx to 16 bits, turning 65536
    // into device 0. A bad full-width index must remain bad at drain time.
    if !submit_command(1 << 16, ACTION_SET_BRIGHTNESS, 99) {
        return TestResult::Fail("mailbox rejected a representable u32 index");
    }
    drain();
    if led_devices()[0].brightness() != 0 {
        return TestResult::Fail("mailbox truncated a u32 device index");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/leds", smoke_led_worker_preserves_full_device_index);

// ── Composition: initcalls registered in a composed boot (#956) ──

fn smoke_led_composition_registers_initcalls() -> TestResult {
    // #956: the frame composition root must call this crate's
    // register_initcalls(), so a composed boot carries the LED
    // Stage::Device initcalls. Before the fix the list contained
    // no leds entries at all and none of the subsystem ever ran
    // in production.
    // The class and sysfs initcalls are Stage::Device; the trigger worker
    // runs as delayed work and registers at Stage::Late (0506a097a).
    for (stage, want) in [
        (narf_init::Stage::Device, "leds/class"),
        (narf_init::Stage::Device, "leds/sysfs"),
        (narf_init::Stage::Late, "leds/worker"),
    ] {
        if !narf_init::registered_names(stage).contains(&want) {
            return TestResult::Fail("LED initcall missing from composed boot");
        }
    }
    // The sysfs initcall's body guarantees the class directory
    // exists even on a machine with no LEDs. Run it, then verify
    // through the non-creating child lookup so the assertion
    // cannot create the class itself.
    populate_leds_class();
    let root = narf_filesystem::sysfs::sysfs_root();
    let class_dir = match root.get_child("class") {
        Some(c) => c,
        None => return TestResult::Fail("/sys/class missing"),
    };
    if class_dir.get_child("leds").is_none() {
        return TestResult::Fail("/sys/class/leds missing after populate");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/leds", smoke_led_composition_registers_initcalls);

// ── Trigger phase restarts on a trigger change ────────────────────
//
// Linux restarts a trigger's timer in its `activate` hook, so a
// `oneshot` installed on a LED that has been blinking for a while
// still fires its pulse first. The engine's per-LED tick counter
// restarts at 0 whenever the LED's trigger changes.

fn smoke_trigger_phase_restarts_on_change() -> TestResult {
    crate::__reset_all_for_test();
    let led = Arc::new(SimpleLed::onoff("test::phase"));
    register_led(led.clone());
    let dev: Arc<dyn LedDevice> = led.clone();
    crate::triggers::install_trigger(
        &dev,
        Trigger::Timer {
            on_ms: 100,
            off_ms: 100,
        },
    );
    for _ in 0..7 {
        crate::triggers::tick();
    }
    // A plain `set_trigger` (a driver bypassing the class path) must
    // restart the phase too: the engine notices the change itself.
    led.set_trigger(Trigger::OneShot {
        delay_ms: 0,
        on_ms: 200,
        off_ms: 0,
    });
    crate::triggers::tick();
    let first = led.brightness();
    crate::triggers::tick();
    let second = led.brightness();
    crate::triggers::tick();
    let third = led.brightness();
    crate::__reset_all_for_test();
    if first != 1 || second != 1 || third != 0 {
        return TestResult::Fail("oneshot after a timer did not start at its first phase");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/leds", smoke_trigger_phase_restarts_on_change);

// ── Module trigger attributes: registration rules ─────────────────

fn smoke_module_trigger_attr_rules() -> TestResult {
    crate::triggers::__reset_for_test();
    let compute: crate::triggers::ModuleCompute = Arc::new(|_led, max, _t| max);
    let reg = |name: &str, attrs: &[&str]| {
        crate::triggers::register_module_trigger_with_attrs(name, attrs, compute.clone(), None)
    };
    let bad: &[&[&str]] = &[
        &[""],
        &["brightness"],
        &["trigger"],
        &["Pattern"],
        &["has-dash"],
        &["a", "a"],
        &["a", "b", "c", "d", "e", "f", "g", "h", "i"],
        &["this_attribute_name_is_far_too_long_to_be_ok"],
        &["=default-without-name"],
        &["Bad=1"],
    ];
    for attrs in bad {
        if reg("bad-attrs", attrs).is_ok() {
            crate::triggers::__reset_for_test();
            return TestResult::Fail("an invalid trigger attribute list was accepted");
        }
    }
    let Ok(handle) = reg("good-attrs", &["pattern", "repeat=-1"]) else {
        crate::triggers::__reset_for_test();
        return TestResult::Fail("a valid trigger attribute list was refused");
    };
    let attrs = crate::triggers::trigger_attrs(&Trigger::Module(handle));
    crate::triggers::__reset_for_test();
    if attrs != ["pattern", "repeat"] {
        return TestResult::Fail("trigger attributes did not round-trip");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/leds", smoke_module_trigger_attr_rules);

// ── Module trigger attributes: per-LED values and phase restart ───

fn smoke_module_trigger_attr_values() -> TestResult {
    crate::__reset_all_for_test();
    use core::sync::atomic::{AtomicU32, Ordering};
    static LAST_TICKS: AtomicU32 = AtomicU32::new(u32::MAX);
    let compute: crate::triggers::ModuleCompute = Arc::new(|led, _max, ticks| {
        LAST_TICKS.store(ticks, Ordering::Release);
        crate::triggers::with_trigger_param_by_id(led, "level", |v| v.parse().unwrap_or(0))
            .unwrap_or(1)
    });
    let Ok(handle) = crate::triggers::register_module_trigger_with_attrs(
        "test-values",
        &["level"],
        compute,
        None,
    ) else {
        return TestResult::Fail("test-values registration failed");
    };
    let a = Arc::new(SimpleLed::brightness_led("test::va"));
    let b = Arc::new(SimpleLed::brightness_led("test::vb"));
    register_led(a.clone());
    register_led(b.clone());
    let fail = |msg| {
        crate::__reset_all_for_test();
        TestResult::Fail(msg)
    };
    // Not installed → the attribute does not exist on that LED.
    if crate::triggers::set_trigger_param("test::va", "level", "5") != Err(-2) {
        return fail("attribute store accepted on a LED without the trigger");
    }
    let da: Arc<dyn LedDevice> = a.clone();
    let db: Arc<dyn LedDevice> = b.clone();
    crate::triggers::install_trigger(&da, Trigger::Module(handle));
    crate::triggers::install_trigger(&db, Trigger::Module(handle));
    if crate::triggers::set_trigger_param("test::va", "level", "200\n").is_err() {
        return fail("attribute store failed");
    }
    if crate::triggers::set_trigger_param("test::va", "other", "1") != Err(-2) {
        return fail("store of an undeclared attribute was accepted");
    }
    crate::triggers::tick();
    // Values are per LED: b keeps the trigger's default.
    if a.brightness() != 200 || b.brightness() != 1 {
        return fail("trigger attribute values are not per LED");
    }
    crate::triggers::tick();
    crate::triggers::tick();
    // A store restarts the phase: the next compute sees tick 0.
    let _ = crate::triggers::set_trigger_param("test::vb", "level", "7");
    crate::triggers::tick();
    let ticks_after_store = LAST_TICKS.load(Ordering::Acquire);
    if b.brightness() != 7 || ticks_after_store != 0 {
        return fail("an attribute store did not restart the trigger phase");
    }
    crate::__reset_all_for_test();
    TestResult::Pass
}
kernel_test_in!("drivers/leds", smoke_module_trigger_attr_values);

// ── Multicolor: color math and parsing ────────────────────────────

fn smoke_multicolor_components_scale_by_brightness() -> TestResult {
    use crate::multicolor::color_components;
    // Linux leds-class-multicolor.rst example: max 255, intensity
    // 138 43 226, brightness 128 → 69 21 113.
    let cases: [(u32, &[u32], u32, &[u32]); 5] = [
        (128, &[138, 43, 226], 255, &[69, 21, 113]),
        (0, &[255, 255], 255, &[0, 0]),
        (255, &[10, 200], 255, &[10, 200]),
        // Out-of-range inputs clamp rather than overflow.
        (999, &[999], 100, &[100]),
        (5, &[5], 0, &[0]),
    ];
    for (b, intensity, max, want) in cases {
        if color_components(b, intensity, max) != want {
            return TestResult::Fail("multicolor component scaling is wrong");
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/leds",
    smoke_multicolor_components_scale_by_brightness
);

fn smoke_multicolor_intensity_parse() -> TestResult {
    use crate::multicolor::parse_intensity;
    let ok = parse_intensity("1 2 3", 3, 255).as_deref() == Some(&[1, 2, 3][..])
        && parse_intensity(" 300\t4 5\n", 3, 255).as_deref() == Some(&[255, 4, 5][..])
        && parse_intensity("1 2", 3, 255).is_none()
        && parse_intensity("1 2 3 4", 3, 255).is_none()
        && parse_intensity("1 x 3", 3, 255).is_none()
        && parse_intensity("-1 2 3", 3, 255).is_none();
    if !ok {
        return TestResult::Fail("multi_intensity parsing is wrong");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/leds", smoke_multicolor_intensity_parse);

fn smoke_multicolor_color_ids_match_linux() -> TestResult {
    use crate::multicolor::{validate_channels, LedColor, McError, MAX_CHANNELS};
    let ok = LedColor::from_id(1) == Some(LedColor::Red)
        && LedColor::from_id(9) == Some(LedColor::Rgb)
        && LedColor::from_id(14).map(LedColor::name) == Some("lime")
        && LedColor::from_id(15).is_none()
        && validate_channels(&[LedColor::Red, LedColor::Green]).is_ok()
        && validate_channels(&[]) == Err(McError::BadChannels)
        && validate_channels(&[LedColor::Red, LedColor::Rgb]) == Err(McError::BadChannels)
        && validate_channels(&[LedColor::Red; MAX_CHANNELS + 1]) == Err(McError::BadChannels);
    if !ok {
        return TestResult::Fail("LED color ids or channel validation differ from Linux");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/leds", smoke_multicolor_color_ids_match_linux);

// ── Hardware blink: `led_classdev::blink_set` ──────────────────────

/// An LED that blinks by itself, at rates that are whole seconds only.
#[derive(Debug)]
struct BlinkingLed {
    trigger: IrqSafeSpinLock<Trigger>,
    /// What it was told: rates, and levels.
    blinks: IrqSafeSpinLock<alloc::vec::Vec<(u32, u32)>>,
    levels: IrqSafeSpinLock<alloc::vec::Vec<u32>>,
}

impl LedDevice for BlinkingLed {
    fn name(&self) -> &str {
        "smoke::blinking"
    }
    fn max_brightness(&self) -> u32 {
        1
    }
    fn brightness(&self) -> u32 {
        1
    }
    fn set_brightness(&self, level: u32) {
        self.levels.lock().push(level);
    }
    fn blink_set(&self, on_ms: u32, off_ms: u32) -> bool {
        self.blinks.lock().push((on_ms, off_ms));
        on_ms % 1000 == 0 && off_ms % 1000 == 0
    }
    fn current_trigger(&self) -> Trigger {
        self.trigger.lock().clone()
    }
    fn set_trigger(&self, trigger: Trigger) {
        *self.trigger.lock() = trigger;
    }
}

fn smoke_led_blinks_in_hardware() -> TestResult {
    let led = Arc::new(BlinkingLed {
        trigger: IrqSafeSpinLock::new(Trigger::None),
        blinks: IrqSafeSpinLock::new(alloc::vec::Vec::new()),
        levels: IrqSafeSpinLock::new(alloc::vec::Vec::new()),
    });
    register_led(led.clone());
    let timer = |ms| Trigger::Timer {
        on_ms: ms,
        off_ms: ms,
    };
    let run = |trigger, ticks| {
        led.blinks.lock().clear();
        led.levels.lock().clear();
        led.set_trigger(trigger);
        for _ in 0..ticks {
            crate::triggers::tick();
        }
        (led.blinks.lock().clone(), led.levels.lock().clone())
    };
    let hardware = run(timer(1000), 3);
    // Another rate, which it cannot do.
    let software = run(timer(100), 4);
    let back = run(timer(1000), 3);
    // Off and on again at the same rate is a new start.
    let _ = run(Trigger::None, 1);
    let again = run(timer(1000), 2);
    // Without a trigger it is dark, and does not blink any more; also if the
    // engine did not see that there was none.
    led.levels.lock().clear();
    led.blinks.lock().clear();
    let device: Arc<dyn LedDevice> = led.clone();
    crate::triggers::install_trigger(&device, Trigger::None);
    let dark = led.levels.lock().clone();
    crate::triggers::install_trigger(&device, timer(1000));
    crate::triggers::tick();
    let anew = led.blinks.lock().clone();
    unregister_led("smoke::blinking");
    // The worker's own ticks may come between these.
    if hardware.0 != [(1000, 1000)] || !hardware.1.is_empty() {
        return TestResult::Fail("told once, an LED that blinks is left alone");
    }
    let alternates = software.1.windows(2).all(|pair| pair[0] != pair[1]);
    if software.0 != [(100, 100)] || software.1.len() < 4 || !alternates {
        return TestResult::Fail("a rate it cannot do is blinked in software");
    }
    if back != hardware || again != hardware {
        return TestResult::Fail("each new rate is offered to the LED");
    }
    if dark != [0] || anew != [(1000, 1000)] {
        return TestResult::Fail("a trigger that is taken away stops the blinking");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/leds", smoke_led_blinks_in_hardware);

/// An LED behind a bus that answers later, as an I2C one is.
#[derive(Debug)]
struct SlowLed {
    trigger: IrqSafeSpinLock<Trigger>,
    set: AtomicU32,
    set_under_spin_lock: AtomicU32,
}

impl LedDevice for SlowLed {
    fn name(&self) -> &str {
        "smoke::slow"
    }
    fn max_brightness(&self) -> u32 {
        1
    }
    fn brightness(&self) -> u32 {
        0
    }
    fn set_brightness(&self, _level: u32) {
        use narf_lib::context::{atomic_reason, AtomicReason};
        self.set.fetch_add(1, Ordering::Relaxed);
        if matches!(atomic_reason(), Some(AtomicReason::SpinlocksHeld(_))) {
            self.set_under_spin_lock.fetch_add(1, Ordering::Relaxed);
        }
        narf_scheduler::block_on_any(async {
            for _ in 0..3 {
                narf_scheduler::yield_now().await;
            }
        });
    }
    fn blink_set(&self, _on_ms: u32, _off_ms: u32) -> bool {
        true
    }
    fn current_trigger(&self) -> Trigger {
        self.trigger.lock().clone()
    }
    fn set_trigger(&self, trigger: Trigger) {
        *self.trigger.lock() = trigger;
    }
}

/// The engine and a change of trigger set an LED whose bus has to be waited
/// for with no spin lock held: it kept interrupts off for the transfer.
fn smoke_led_engine_waits_without_a_spin_lock() -> TestResult {
    let led = Arc::new(SlowLed {
        trigger: IrqSafeSpinLock::new(Trigger::DefaultOn),
        set: AtomicU32::new(0),
        set_under_spin_lock: AtomicU32::new(0),
    });
    register_led(led.clone());
    crate::triggers::tick();
    let by_tick = led.set.load(Ordering::Relaxed);
    let device: Arc<dyn LedDevice> = led.clone();
    // A trigger the LED runs by itself is stopped by turning the LED off.
    crate::triggers::install_trigger(
        &device,
        Trigger::Timer {
            on_ms: 10,
            off_ms: 10,
        },
    );
    crate::triggers::tick();
    let before = led.set.load(Ordering::Relaxed);
    crate::triggers::install_trigger(&device, Trigger::None);
    let by_change = led.set.load(Ordering::Relaxed) != before;
    unregister_led("smoke::slow");
    if by_tick == 0 || !by_change {
        return TestResult::Fail("the LED was not set");
    }
    if led.set_under_spin_lock.load(Ordering::Relaxed) != 0 {
        return TestResult::Fail("the LED was set with a spin lock held");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/leds", smoke_led_engine_waits_without_a_spin_lock);
