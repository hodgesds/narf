// SPDX-License-Identifier: GPL-2.0-only OR BSD-3-Clause
// SPDX-FileCopyrightText: NARF contributors

// Linux driver family: drivers/net/wireless/intel/iwlwifi/. See LICENSES.md.
//! The radio LED against Linux mvm/led.c, mld/led.c and mac80211 led.c.
use super::*;
use narf_kernel_test::{kernel_test_in, TestResult};

/// `phyN-led`, the `phyNradio` default trigger, user overrides and the
/// once-per-change `brightness_set`.
fn smoke_iwl_led_radio_trigger_and_brightness() -> TestResult {
    let led = Led::new(3);
    if led.name() != "phy3-led" || led.max_brightness() != 1 || led.on() || led.pending() {
        return TestResult::Fail("LED class device shape differs from iwl_m{vm,ld}_leds_init");
    }
    led.radio(true);
    if led.take_pending() != Some(true) || led.take_pending().is_some() {
        return TestResult::Fail("radio start did not light the LED once");
    }
    led.radio(false);
    if led.take_pending() != Some(false) {
        return TestResult::Fail("radio stop did not clear the LED");
    }
    led.set_brightness(5);
    if led.brightness() != 1 || led.take_pending() != Some(true) {
        return TestResult::Fail("brightness not clamped to max_brightness 1");
    }
    // A nonzero write keeps the default trigger, as Linux does.
    led.radio(false);
    if led.take_pending() != Some(false) {
        return TestResult::Fail("default trigger stopped after a nonzero write");
    }
    led.set_brightness(0);
    led.take_pending();
    led.radio(true);
    if led.on() || led.pending() {
        return TestResult::Fail("brightness 0 did not remove the radio trigger");
    }
    let user = Led::new(0);
    user.set_trigger(Trigger::DefaultOn);
    user.radio(true);
    if user.pending() || user.current_trigger() != Trigger::DefaultOn {
        return TestResult::Fail("a user trigger did not replace the radio trigger");
    }
    user.resync();
    if user.take_pending() != Some(false) {
        return TestResult::Fail("restart resync not requested");
    }
    if command(true) != [1, 0, 0, 0] || command(false) != [0; 4] {
        return TestResult::Fail("LEDS_CMD layout differs from iwl_led_cmd");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/iwlwifi/led",
    smoke_iwl_led_radio_trigger_and_brightness
);
