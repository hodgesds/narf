// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Sysfs bridge: `/sys/class/leds/<name>/` per registered LED device.
//!
//! Wires every [`crate::LedDevice`] in the global registry into the
//! kobject tree so that userspace can read/write LED brightness and
//! set/query triggers through the standard sysfs interface.
//!
//! # Attributes exposed
//!
//! Per device directory `/sys/class/leds/<name>/`:
//!
//! | file           | access | semantics                                        |
//! |----------------|--------|--------------------------------------------------|
//! | `brightness`   | rw     | current brightness 0..max; calls set_brightness  |
//! | `max_brightness` | ro   | maximum brightness level                         |
//! | `trigger`      | rw     | trigger name: "none", "heartbeat", "timer", …    |
//! | `delay_on`     | rw     | on-time ms (only meaningful when trigger=timer)   |
//! | `delay_off`    | rw     | off-time ms (only meaningful when trigger=timer)  |
//!
//! # Trigger naming
//!
//! Trigger names follow Linux convention (`drivers/leds/led-triggers.c`):
//! - `"none"` — `Trigger::None`
//! - `"default-on"` — `Trigger::DefaultOn`
//! - `"heartbeat"` — `Trigger::Heartbeat`
//! - `"timer"` — `Trigger::Timer { .. }`
//! - `"disk-activity"` — `Trigger::DiskActivity`
//! - `"netdev"` — `Trigger::NetworkActivity { .. }`
//! - `"ac-online"` — `Trigger::AcOnline`
//! - `"charging"` — `Trigger::BatteryCharging`
//! - `"audio-mute"` — `Trigger::AudioMute`
//!
//! `delay_on` / `delay_off` are read/write at all times; they only
//! take effect when the trigger is `timer` (written before or after).
//! Linux: `drivers/leds/trigger/ledtrig-timer.c`.
//!
//! References (GPL-2.0-or-later):
//! - `drivers/leds/led-class.c:brightness_show` (line 30)
//! - `drivers/leds/led-class.c:brightness_store` (line 44)
//! - `drivers/leds/led-class.c:max_brightness_show` (line 73)
//! - `drivers/leds/led-triggers.c:led_trigger_write` (line 36)
//! - `drivers/leds/led-triggers.c:led_trigger_read` (line 133)
//! - `drivers/leds/trigger/ledtrig-timer.c:led_delay_on_show` (line 18)
//! - `drivers/leds/trigger/ledtrig-timer.c:led_delay_on_store` (line 26)

extern crate alloc;

use alloc::format;
use alloc::sync::Arc;
use core::sync::atomic::{AtomicU32, Ordering};

use narf_filesystem::sysfs::{
    class_device_register, class_register, kobject_add_attr, kobject_add_writable_attr,
};
use narf_filesystem::FsError;

use crate::class::{led_devices, LedDevice};
use crate::triggers::Trigger;
use narf_lib::tcb_arena::TcbArc;

// ── Trigger ↔ name conversion ─────────────────────────────────────────
//
// Delegated to `triggers` (the single home for trigger-name logic):
// builtin names win on collision, module-trigger names resolve
// through the registry, and the default-trigger map lives there
// too. These wrappers keep the sysfs call sites' shapes.

/// Convert a `Trigger` to its Linux sysfs name string.
/// Linux ref: `drivers/leds/led-triggers.c` trigger list.
/// A module trigger whose registry entry is gone displays `"none"`.
fn trigger_name(t: &Trigger) -> alloc::string::String {
    crate::triggers::name_of_trigger(t).unwrap_or_else(|| alloc::string::String::from("none"))
}

/// Parse a trigger name into a `Trigger` value.
/// Returns `None` for unrecognised names.
/// Linux ref: `led_trigger_write` (led-triggers.c:52) string comparison.
fn parse_trigger(name: &str) -> Option<Trigger> {
    crate::triggers::trigger_from_name(name)
}

// ── Per-device timer delay state ──────────────────────────────────────

/// Timer delay atoms for `delay_on` / `delay_off` sysfs attrs.
/// Separate from the `Trigger` so userspace can write delays before
/// setting the trigger, matching Linux behaviour.
///
/// Linux ref: `drivers/leds/trigger/ledtrig-timer.c` — `delay_on` /
/// `delay_off` stored in `trig->private_data`.
#[derive(Debug)]
struct TimerDelays {
    on_ms: AtomicU32,
    off_ms: AtomicU32,
}

impl TimerDelays {
    const fn new() -> Self {
        Self {
            on_ms: AtomicU32::new(500),
            off_ms: AtomicU32::new(500),
        }
    }
}

// ── populate ─────────────────────────────────────────────────────────

/// Reconcile `/sys/class/leds` with the LED registry.
///
/// The class directory is created if absent (so it exists even on
/// a machine with no LEDs), any published child whose device is no
/// longer registered is removed, and every registered device is
/// published if it is not already. The reconciliation is derived
/// from the kobject tree itself rather than shadow state, so it
/// converges to the current registry regardless of the order
/// registrations, unregistrations, and test resets interleave.
///
/// Called from [`crate::register_led`] and
/// [`crate::unregister_led`] after the registry lock is dropped;
/// concurrent reconciliations are idempotent and the last one to
/// run observes the final registry.
///
/// Linux ref: `led_classdev_register` calls
/// `device_create_with_groups` which runs `sysfs_create_group`
/// for each `led_groups` entry
/// (`drivers/leds/led-class.c`).
///
/// Mirrors the backlight bridge's `sync_publication` (#952):
/// the earlier one-shot snapshot taken by a Stage::Device initcall
/// could never publish probe-registered devices, because crate
/// Device initcalls run before `probe_all_pci` within the stage.
pub fn sync_publication() {
    let class = class_register("leds");
    let devs = led_devices();
    for child in class.child_names() {
        if !devs.iter().any(|d| d.name() == child.as_str()) {
            class.remove_child(&child);
        }
    }
    for dev in devs {
        if class.get_child(dev.name()).is_none() {
            register_one(class.clone(), dev);
        }
    }
}

/// Remove `name`'s sysfs directory if it is published.
///
/// Used when an LED goes: the published attribute closures capture
/// its `Arc`, so if another one has taken the name since, the
/// following [`sync_publication`] builds the directory for that one.
pub fn unpublish(name: &str) {
    let class = class_register("leds");
    class.remove_child(name);
}

/// Populate `/sys/class/leds` for the registered LED devices.
///
/// Kept as the body of the `leds/sysfs` initcall (Stage::Device):
/// it guarantees the class directory exists from boot even before
/// any device registers, and reconciles publication with whatever
/// the initcalls registered. Probe-time registrations afterwards
/// publish themselves via [`sync_publication`].
pub fn populate_leds_class() {
    sync_publication();
}

fn register_one(class: TcbArc<narf_filesystem::sysfs::Kobject>, dev: Arc<dyn LedDevice>) {
    let name = dev.name();
    let kobj = class_device_register(class, name);

    // ── brightness (rw) ───────────────────────────────────────────
    // Linux ref: `brightness_show` (led-class.c:30), `brightness_store` (44).
    {
        let d = dev.clone();
        let d2 = dev.clone();
        kobject_add_writable_attr(
            &kobj,
            "brightness",
            move || format!("{}\n", d.brightness()),
            move |buf| {
                let s = core::str::from_utf8(buf)
                    .map_err(|_| FsError::InvalidData)?
                    .trim();
                let v: u32 = s.parse().map_err(|_| FsError::InvalidData)?;
                // Linux `brightness_store` (led-class.c): writing 0
                // removes the trigger before setting the level, so a
                // blinking LED can be switched off from sysfs.
                if v == 0 && d2.current_trigger() != Trigger::None {
                    crate::triggers::install_trigger(&d2, Trigger::None);
                }
                d2.set_brightness(v);
                Ok(())
            },
        );
    }

    // ── max_brightness (ro) ───────────────────────────────────────
    // Linux ref: `max_brightness_show` (led-class.c:73).
    {
        let d = dev.clone();
        kobject_add_attr(&kobj, "max_brightness", move || {
            format!("{}\n", d.max_brightness())
        });
    }

    // ── trigger (rw) ─────────────────────────────────────────────
    // Linux ref: `led_trigger_read` (led-triggers.c:133),
    //            `led_trigger_write` (led-triggers.c:36).
    {
        let d = dev.clone();
        let d2 = dev.clone();
        kobject_add_writable_attr(
            &kobj,
            "trigger",
            move || format!("{}\n", trigger_name(&d.current_trigger())),
            move |buf| {
                let s = core::str::from_utf8(buf)
                    .map_err(|_| FsError::InvalidData)?
                    .trim();
                match parse_trigger(s) {
                    Some(t) => {
                        crate::triggers::install_trigger(&d2, t);
                        Ok(())
                    }
                    None => Err(FsError::InvalidData),
                }
            },
        );
    }

    // `led_cdev->blink_delay_on` and `blink_delay_off`.
    let delays = Arc::new(TimerDelays::new());

    // ── delay_on (rw) ────────────────────────────────────────────
    // Linux ref: `led_delay_on_show` / `led_delay_on_store`
    //            (`drivers/leds/trigger/ledtrig-timer.c:18,26`).
    {
        let dr = delays.clone();
        let dw = delays.clone();
        let dev_dw = dev.clone();
        kobject_add_writable_attr(
            &kobj,
            "delay_on",
            move || format!("{}\n", dr.on_ms.load(Ordering::Acquire)),
            move |buf| {
                let s = core::str::from_utf8(buf)
                    .map_err(|_| FsError::InvalidData)?
                    .trim();
                let v: u32 = s.parse().map_err(|_| FsError::InvalidData)?;
                dw.on_ms.store(v, Ordering::Release);
                // Re-arm the timer trigger with new delays if currently active.
                if matches!(dev_dw.current_trigger(), Trigger::Timer { .. }) {
                    let off = dw.off_ms.load(Ordering::Acquire);
                    dev_dw.set_trigger(Trigger::Timer {
                        on_ms: v,
                        off_ms: off,
                    });
                }
                Ok(())
            },
        );
    }

    // ── delay_off (rw) ───────────────────────────────────────────
    // Linux ref: `led_delay_off_show` / `led_delay_off_store`
    //            (`drivers/leds/trigger/ledtrig-timer.c:43,51`).
    {
        let dr2 = delays.clone();
        let dw2 = delays;
        let dev_dw2 = dev.clone();
        kobject_add_writable_attr(
            &kobj,
            "delay_off",
            move || format!("{}\n", dr2.off_ms.load(Ordering::Acquire)),
            move |buf| {
                let s = core::str::from_utf8(buf)
                    .map_err(|_| FsError::InvalidData)?
                    .trim();
                let v: u32 = s.parse().map_err(|_| FsError::InvalidData)?;
                dw2.off_ms.store(v, Ordering::Release);
                // Re-arm the timer trigger with new delays if currently active.
                if matches!(dev_dw2.current_trigger(), Trigger::Timer { .. }) {
                    let on = dw2.on_ms.load(Ordering::Acquire);
                    dev_dw2.set_trigger(Trigger::Timer {
                        on_ms: on,
                        off_ms: v,
                    });
                }
                Ok(())
            },
        );
    }

    // ── multi_index (ro) / multi_intensity (rw) ──────────────────
    // Linux ref: `multi_index_show`, `multi_intensity_show` /
    // `multi_intensity_store` (`drivers/leds/led-class-multicolor.c`).
    // Only a multicolor LED has them.
    if let Some(mc) = crate::multicolor::multicolor_for(&dev) {
        let mi = mc.clone();
        kobject_add_attr(&kobj, "multi_index", move || {
            format!("{}\n", mi.multi_index())
        });
        let mr = mc.clone();
        let mw = mc;
        kobject_add_writable_attr(
            &kobj,
            "multi_intensity",
            move || format!("{}\n", mr.multi_intensity()),
            move |buf| {
                let s = core::str::from_utf8(buf).map_err(|_| FsError::InvalidData)?;
                let channels = mw.hw().channels().len();
                let values =
                    crate::multicolor::parse_intensity(s, channels, mw.hw().max_brightness())
                        .ok_or(FsError::InvalidData)?;
                mw.set_intensity(&values).map_err(|_| FsError::InvalidData)
            },
        );
    }

    // ── trigger attributes (rw, while the trigger is installed) ───
    sync_attrs_on(&kobj, &dev);
}

/// Publish exactly the current trigger's attribute group on the LED's
/// sysfs directory: add the attributes the trigger declares, remove
/// those a previous trigger left behind.
///
/// Linux ref: `led_trigger_set` (`drivers/leds/led-triggers.c`) —
/// `device_remove_groups(old->groups)` on deactivate,
/// `device_add_groups(trig->groups)` on activate.
pub fn sync_trigger_attrs(dev: &Arc<dyn LedDevice>) {
    let class = class_register("leds");
    if let Some(kobj) = class.get_child(dev.name()) {
        sync_attrs_on(&kobj, dev);
    }
}

fn sync_attrs_on(kobj: &narf_filesystem::sysfs::Kobject, dev: &Arc<dyn LedDevice>) {
    let wanted = crate::triggers::trigger_attrs(&dev.current_trigger());
    for attr in crate::triggers::known_trigger_attrs() {
        if !wanted.contains(&attr) && kobj.has_attr(attr) {
            narf_filesystem::sysfs::kobject_remove_attr(kobj, attr);
        }
    }
    for attr in wanted {
        if kobj.has_attr(attr) {
            continue;
        }
        let led_r = alloc::string::String::from(dev.name());
        let led_w = led_r.clone();
        kobject_add_writable_attr(
            kobj,
            attr,
            move || {
                let mut v = crate::triggers::trigger_param(&led_r, attr).unwrap_or_default();
                v.push('\n');
                v
            },
            move |buf| {
                let s = core::str::from_utf8(buf).map_err(|_| FsError::InvalidData)?;
                match crate::triggers::set_trigger_param(&led_w, attr, s) {
                    Ok(()) => Ok(()),
                    Err(-19) | Err(-2) => Err(FsError::NotFound),
                    Err(_) => Err(FsError::InvalidData),
                }
            },
        );
    }
}

// ── Tests ─────────────────────────────────────────────────────────────

#[cfg(any(test, feature = "kernel-test"))]
pub mod tests {
    extern crate alloc;

    use alloc::string::ToString;
    use alloc::sync::Arc;

    use narf_filesystem::sysfs::__reset_for_test as sysfs_reset;
    use narf_kernel_test::{kernel_test_in, TestResult};

    use super::populate_leds_class;
    use crate::class::{
        __reset_for_test as led_reset, register_led, unregister_led, LedDevice, SimpleLed,
    };

    fn read_attr(kobj: &narf_filesystem::sysfs::Kobject, attr: &str) -> alloc::string::String {
        kobj.attr_show(attr).unwrap_or_default()
    }

    fn reset() {
        led_reset();
        sysfs_reset();
    }

    // ── smoke 1: LED brightness write "1" → set_brightness(1) ──────

    fn smoke_led_brightness_write() -> TestResult {
        reset();
        let led = Arc::new(SimpleLed::onoff("input0::capslock"));
        register_led(led.clone() as Arc<dyn LedDevice>);
        populate_leds_class();

        let class = narf_filesystem::sysfs::class_register("leds");
        let kobj = match class.get_child("input0::capslock") {
            Some(k) => k,
            None => {
                reset();
                return TestResult::Fail("input0::capslock kobj missing");
            }
        };

        match kobj.attr_store("brightness", b"1") {
            Some(Ok(())) => {}
            _ => {
                reset();
                return TestResult::Fail("brightness store(1) failed");
            }
        }
        // SimpleLed.brightness uses AtomicU32.
        let got = led.brightness();
        reset();
        if got != 1 {
            return TestResult::Fail("LED brightness not 1 after store");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/leds", smoke_led_brightness_write);

    // ── smoke 2: max_brightness == 1 for onoff LED ──────────────────

    fn smoke_led_max_brightness_one() -> TestResult {
        reset();
        let led = Arc::new(SimpleLed::onoff("input0::capslock"));
        register_led(led.clone() as Arc<dyn LedDevice>);
        populate_leds_class();

        let class = narf_filesystem::sysfs::class_register("leds");
        let kobj = match class.get_child("input0::capslock") {
            Some(k) => k,
            None => {
                reset();
                return TestResult::Fail("kobj missing");
            }
        };
        let got = read_attr(&kobj, "max_brightness").trim().to_string();
        reset();
        if got != "1" {
            return TestResult::Fail("max_brightness should be 1 for onoff LED");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/leds", smoke_led_max_brightness_one);

    // ── smoke 3: trigger write "heartbeat" → Trigger::Heartbeat ────

    fn smoke_led_trigger_write_heartbeat() -> TestResult {
        reset();
        let led = Arc::new(SimpleLed::brightness_led("platform::power"));
        register_led(led.clone() as Arc<dyn LedDevice>);
        populate_leds_class();

        let class = narf_filesystem::sysfs::class_register("leds");
        let kobj = match class.get_child("platform::power") {
            Some(k) => k,
            None => {
                reset();
                return TestResult::Fail("kobj missing");
            }
        };
        match kobj.attr_store("trigger", b"heartbeat") {
            Some(Ok(())) => {}
            _ => {
                reset();
                return TestResult::Fail("trigger store failed");
            }
        }
        use crate::triggers::Trigger;
        let got = (led as Arc<dyn LedDevice>).current_trigger();
        reset();
        if got != Trigger::Heartbeat {
            return TestResult::Fail("trigger not Heartbeat after store");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/leds", smoke_led_trigger_write_heartbeat);

    // ── smoke 4: trigger read returns "none" initially ──────────────

    fn smoke_led_trigger_read_none() -> TestResult {
        reset();
        let led = Arc::new(SimpleLed::onoff("input0::numlock"));
        register_led(led.clone() as Arc<dyn LedDevice>);
        populate_leds_class();

        let class = narf_filesystem::sysfs::class_register("leds");
        let kobj = match class.get_child("input0::numlock") {
            Some(k) => k,
            None => {
                reset();
                return TestResult::Fail("kobj missing");
            }
        };
        let got = read_attr(&kobj, "trigger").trim().to_string();
        reset();
        if got != "none" {
            return TestResult::Fail("default trigger should be none");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/leds", smoke_led_trigger_read_none);

    // ── smoke 5: enumerate /sys/class/leds → ≥4 entries ────────────

    fn smoke_led_class_enumerate_min4() -> TestResult {
        reset();
        for name in &[
            "input0::capslock",
            "input0::numlock",
            "input0::scrolllock",
            "platform::power",
        ] {
            let led = Arc::new(SimpleLed::onoff(name));
            register_led(led as Arc<dyn LedDevice>);
        }
        populate_leds_class();

        let class = narf_filesystem::sysfs::class_register("leds");
        let names = class.child_names();
        reset();
        if names.len() < 4 {
            return TestResult::Fail("expected ≥4 LED entries in /sys/class/leds/");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/leds", smoke_led_class_enumerate_min4);

    // ── smoke 6: brightness read returns current value ───────────────

    fn smoke_led_brightness_read() -> TestResult {
        reset();
        let led = Arc::new(SimpleLed::brightness_led("test::kbd"));
        led.set_brightness(77);
        register_led(led.clone() as Arc<dyn LedDevice>);
        populate_leds_class();

        let class = narf_filesystem::sysfs::class_register("leds");
        let kobj = match class.get_child("test::kbd") {
            Some(k) => k,
            None => {
                reset();
                return TestResult::Fail("kobj missing");
            }
        };
        let got = read_attr(&kobj, "brightness").trim().to_string();
        reset();
        if got != "77" {
            return TestResult::Fail("brightness read wrong value");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/leds", smoke_led_brightness_read);

    // ── smoke 7: delay_on write updates and re-arms timer trigger ───

    fn smoke_led_delay_on_write() -> TestResult {
        reset();
        let led = Arc::new(SimpleLed::brightness_led("test::timer"));
        register_led(led.clone() as Arc<dyn LedDevice>);
        populate_leds_class();

        let class = narf_filesystem::sysfs::class_register("leds");
        let kobj = match class.get_child("test::timer") {
            Some(k) => k,
            None => {
                reset();
                return TestResult::Fail("kobj missing");
            }
        };

        // First set trigger to timer.
        let _ = kobj.attr_store("trigger", b"timer");
        // Now write delay_on.
        match kobj.attr_store("delay_on", b"200") {
            Some(Ok(())) => {}
            _ => {
                reset();
                return TestResult::Fail("delay_on store failed");
            }
        }
        let got = read_attr(&kobj, "delay_on").trim().to_string();
        reset();
        if got != "200" {
            return TestResult::Fail("delay_on read wrong after write");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/leds", smoke_led_delay_on_write);

    // ── smoke 8: invalid trigger name → InvalidData ─────────────────

    fn smoke_led_trigger_invalid_name() -> TestResult {
        reset();
        let led = Arc::new(SimpleLed::onoff("test::bad"));
        register_led(led.clone() as Arc<dyn LedDevice>);
        populate_leds_class();

        let class = narf_filesystem::sysfs::class_register("leds");
        let kobj = match class.get_child("test::bad") {
            Some(k) => k,
            None => {
                reset();
                return TestResult::Fail("kobj missing");
            }
        };
        let r = kobj.attr_store("trigger", b"not-a-real-trigger");
        reset();
        if !matches!(r, Some(Err(narf_filesystem::FsError::InvalidData))) {
            return TestResult::Fail("expected InvalidData for unknown trigger");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/leds", smoke_led_trigger_invalid_name);

    // ── smoke 9: publication follows registration, no populate ──────
    //
    // #956: a device registered after the Stage::Device initcalls
    // (the probe order that defeated the old one-shot snapshot)
    // publishes immediately, with no populate call anywhere in
    // this fixture.

    fn smoke_led_dynamic_publication_on_register() -> TestResult {
        reset();
        let led = Arc::new(SimpleLed::onoff("test::dyn"));
        register_led(led.clone() as Arc<dyn LedDevice>);

        let class = narf_filesystem::sysfs::class_register("leds");
        let kobj = match class.get_child("test::dyn") {
            Some(k) => k,
            None => {
                reset();
                return TestResult::Fail("LED not published on register");
            }
        };
        match kobj.attr_store("brightness", b"1") {
            Some(Ok(())) => {}
            _ => {
                reset();
                return TestResult::Fail("brightness store(1) failed");
            }
        }
        let got = led.brightness();
        reset();
        if got != 1 {
            return TestResult::Fail("store did not reach the published LED");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/leds", smoke_led_dynamic_publication_on_register);

    // ── smoke 10: a second LED of a name gets its own directory ────
    //
    // `led_classdev_next_name`: the first LED keeps the name and its
    // directory, each later one gets the next free suffix, and a name
    // is free again once its LED is gone.

    fn smoke_led_name_collision_renames() -> TestResult {
        reset();
        let fail = |msg| {
            reset();
            TestResult::Fail(msg)
        };
        let [first, second, third] =
            [(); 3].map(|()| Arc::new(SimpleLed::brightness_led("test::twin")));
        let names = [&first, &second, &third]
            .map(|led| alloc::string::String::from(register_led(led.clone()).name()));
        if names != ["test::twin", "test::twin_1", "test::twin_2"] {
            return fail("LEDs of one name were not given the next free names");
        }
        let class = narf_filesystem::sysfs::class_register("leds");
        for (name, level) in names.iter().zip([b"11", b"22", b"33"]) {
            let stored = class
                .get_child(name)
                .and_then(|kobj| kobj.attr_store("brightness", level));
            if !matches!(stored, Some(Ok(()))) {
                return fail("an LED of a taken name has no directory of its own");
            }
        }
        if [&first, &second, &third].map(|led| led.brightness()) != [11, 22, 33] {
            return fail("a store reached another LED than its directory's");
        }
        // The trigger engine and the default triggers go by the same name.
        crate::set_led_default_trigger(&names[1], "default-on");
        crate::triggers::tick();
        if [&first, &second, &third].map(|led| led.brightness()) != [11, 255, 33] {
            return fail("a default trigger did not find the LED under its new name");
        }
        // One leaves, and the others keep their names and directories.
        unregister_led(&names[0]);
        let left = [0, 1, 2].map(|i: usize| class.get_child(&names[i]).is_some());
        if left != [false, true, true] {
            return fail("unregistering one LED of a name touched another");
        }
        if register_led(first.clone()).name() != names[0] {
            return fail("a name was not free again after its LED had gone");
        }
        crate::triggers::__reset_for_test();
        reset();
        TestResult::Pass
    }
    kernel_test_in!("drivers/leds", smoke_led_name_collision_renames);

    // ── smoke 11: publication follows unregistration ─────────
    //
    // #956: unregistering the last device removes its directory;
    // the class directory itself persists.

    fn smoke_led_dynamic_publication_on_unregister() -> TestResult {
        reset();
        let a = Arc::new(SimpleLed::onoff("test::gone-a"));
        let b = Arc::new(SimpleLed::onoff("test::gone-b"));
        register_led(a as Arc<dyn LedDevice>);
        register_led(b as Arc<dyn LedDevice>);
        let class = narf_filesystem::sysfs::class_register("leds");
        let both_published =
            class.get_child("test::gone-a").is_some() && class.get_child("test::gone-b").is_some();
        if !both_published {
            reset();
            return TestResult::Fail("LEDs not published on register");
        }
        unregister_led("test::gone-a");
        if class.get_child("test::gone-a").is_some() {
            reset();
            return TestResult::Fail("unregistered LED still published");
        }
        if class.get_child("test::gone-b").is_none() {
            reset();
            return TestResult::Fail("surviving LED unpublished by a sibling unregister");
        }
        unregister_led("test::gone-b");
        let empty = class.child_names().is_empty();
        reset();
        if !empty {
            return TestResult::Fail("class not empty after last unregister");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/leds", smoke_led_dynamic_publication_on_unregister);

    // ── smoke 12: trigger attributes follow the installed trigger ──
    //
    // Linux `led_trigger_set` adds the trigger's attribute group on
    // activate and removes it on deactivate; a store reaches the
    // trigger's per-LED value, the validator can refuse it, and a
    // `brightness` write of 0 removes the trigger.

    fn smoke_led_trigger_attrs_follow_trigger() -> TestResult {
        reset();
        crate::triggers::__reset_for_test();
        let compute: crate::triggers::ModuleCompute = Arc::new(|led, max, _ticks| {
            crate::triggers::with_trigger_param_by_id(led, "level", |v| v.parse().unwrap_or(0))
                .unwrap_or(max)
        });
        let validate: crate::triggers::ModuleValidate =
            Arc::new(|_attr, value| value.parse::<u32>().is_ok());
        if crate::triggers::register_module_trigger_with_attrs(
            "test-level",
            &["level", "mode=fast"],
            compute,
            Some(validate),
        )
        .is_err()
        {
            reset();
            return TestResult::Fail("test-level registration failed");
        }
        let led = Arc::new(SimpleLed::brightness_led("test::attrs"));
        register_led(led.clone() as Arc<dyn LedDevice>);
        let class = narf_filesystem::sysfs::class_register("leds");
        let Some(kobj) = class.get_child("test::attrs") else {
            reset();
            return TestResult::Fail("kobj missing");
        };
        let fail = |msg| {
            reset();
            crate::triggers::__reset_for_test();
            TestResult::Fail(msg)
        };
        if kobj.has_attr("level") {
            return fail("trigger attribute published before its trigger was installed");
        }
        if !matches!(kobj.attr_store("trigger", b"test-level"), Some(Ok(()))) {
            return fail("trigger store of a module trigger failed");
        }
        if !kobj.has_attr("level") || !kobj.has_attr("mode") {
            return fail("trigger attributes not published on install");
        }
        if read_attr(&kobj, "mode").trim() != "fast" || read_attr(&kobj, "level").trim() != "" {
            return fail("trigger attribute defaults did not read back");
        }
        if !matches!(kobj.attr_store("level", b"42\n"), Some(Ok(()))) {
            return fail("trigger attribute store failed");
        }
        if read_attr(&kobj, "level").trim() != "42" {
            return fail("trigger attribute did not read back");
        }
        if !matches!(kobj.attr_store("level", b"nope"), Some(Err(_))) {
            return fail("validator did not refuse a bad value");
        }
        crate::triggers::tick();
        if led.brightness() != 42 {
            return fail("compute did not see the stored attribute");
        }
        // brightness 0 removes the trigger and its attribute group.
        if !matches!(kobj.attr_store("brightness", b"0"), Some(Ok(()))) {
            return fail("brightness 0 store failed");
        }
        if led.current_trigger() != crate::triggers::Trigger::None {
            return fail("brightness 0 did not remove the trigger");
        }
        if kobj.has_attr("level") || kobj.has_attr("mode") {
            return fail("trigger attributes survived the trigger's removal");
        }
        // Reinstalling starts from defaults (values were dropped).
        let _ = kobj.attr_store("trigger", b"test-level");
        if crate::triggers::trigger_param("test::attrs", "level").is_some() {
            return fail("trigger attribute value survived a trigger change");
        }
        reset();
        crate::triggers::__reset_for_test();
        TestResult::Pass
    }
    kernel_test_in!("drivers/leds", smoke_led_trigger_attrs_follow_trigger);

    // ── smoke 13: multicolor LED publishes multi_index / multi_intensity ──
    //
    // Linux `Documentation/leds/leds-class-multicolor.rst`: the
    // intensities pick the color, `brightness` scales it.

    fn smoke_led_multicolor_sysfs() -> TestResult {
        use crate::multicolor::{register_multicolor_led, LedColor, SimpleMulticolorLed};
        crate::__reset_all_for_test();
        sysfs_reset();
        let hw = Arc::new(SimpleMulticolorLed::new(
            "test::mc",
            &[LedColor::Red, LedColor::Green, LedColor::Blue],
            255,
        ));
        if register_multicolor_led(hw.clone()).is_err() {
            return TestResult::Fail("a valid multicolor LED was refused");
        }
        register_led(Arc::new(SimpleLed::onoff("test::mono")) as Arc<dyn LedDevice>);
        let class = narf_filesystem::sysfs::class_register("leds");
        let fail = |msg| {
            crate::__reset_all_for_test();
            sysfs_reset();
            TestResult::Fail(msg)
        };
        let Some(kobj) = class.get_child("test::mc") else {
            return fail("multicolor LED not published");
        };
        if class
            .get_child("test::mono")
            .is_none_or(|k| k.has_attr("multi_index"))
        {
            return fail("a single-color LED grew multicolor attributes");
        }
        if read_attr(&kobj, "multi_index") != "red green blue\n" {
            return fail("multi_index does not list the channel colors");
        }
        if kobj.attr_is_writable("multi_index") || !kobj.attr_is_writable("multi_intensity") {
            return fail("multi_index must be read-only and multi_intensity writable");
        }
        if !matches!(
            kobj.attr_store("multi_intensity", b"138 43 226\n"),
            Some(Ok(()))
        ) {
            return fail("multi_intensity store failed");
        }
        if !matches!(kobj.attr_store("brightness", b"128"), Some(Ok(()))) {
            return fail("brightness store failed");
        }
        if hw.levels() != [69, 21, 113] {
            return fail("channels were not scaled by brightness");
        }
        // A wrong count is refused and leaves the color alone.
        if !matches!(kobj.attr_store("multi_intensity", b"1 2"), Some(Err(_)))
            || !matches!(kobj.attr_store("multi_intensity", b"1 2 3 4"), Some(Err(_)))
        {
            return fail("a multi_intensity with the wrong count was accepted");
        }
        if read_attr(&kobj, "multi_intensity") != "138 43 226\n" {
            return fail("a refused store changed the intensities");
        }
        // Past max_brightness clamps; the LED re-drives at once.
        if !matches!(kobj.attr_store("multi_intensity", b"300 0 0"), Some(Ok(()))) {
            return fail("an over-range intensity was refused rather than clamped");
        }
        if read_attr(&kobj, "multi_intensity") != "255 0 0\n" || hw.levels() != [128, 0, 0] {
            return fail("intensity store did not clamp and re-drive");
        }
        if !matches!(kobj.attr_store("brightness", b"0"), Some(Ok(()))) || hw.levels() != [0, 0, 0]
        {
            return fail("brightness 0 did not turn every channel off");
        }
        crate::__reset_all_for_test();
        sysfs_reset();
        TestResult::Pass
    }
    kernel_test_in!("drivers/leds", smoke_led_multicolor_sysfs);

    // ── smoke 14: triggers blink a multicolor LED in its color ──────

    fn smoke_led_multicolor_trigger_keeps_color() -> TestResult {
        use crate::multicolor::{register_multicolor_led, LedColor, SimpleMulticolorLed};
        use crate::triggers::Trigger;
        crate::__reset_all_for_test();
        sysfs_reset();
        let hw = Arc::new(SimpleMulticolorLed::new(
            "test::mc-trig",
            &[LedColor::White, LedColor::Amber],
            100,
        ));
        let Ok(mc) = register_multicolor_led(hw.clone()) else {
            return TestResult::Fail("multicolor registration refused");
        };
        let _ = mc.set_intensity(&[100, 50]);
        let dev: Arc<dyn LedDevice> = mc.clone();
        crate::triggers::install_trigger(&dev, Trigger::DefaultOn);
        crate::triggers::tick();
        let on = hw.levels();
        crate::__reset_all_for_test();
        sysfs_reset();
        if on != [100, 50] {
            return TestResult::Fail("default-on did not light the LED in its color");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/leds", smoke_led_multicolor_trigger_keeps_color);

    // ── smoke 15: names and removal of multicolor LEDs ──────────────

    fn smoke_led_multicolor_names_and_remove() -> TestResult {
        use crate::multicolor::{
            lookup_multicolor_led, multicolor_led_count, register_multicolor_led, LedColor,
            SimpleMulticolorLed,
        };
        crate::__reset_all_for_test();
        sysfs_reset();
        let fail = |msg| {
            crate::__reset_all_for_test();
            sysfs_reset();
            TestResult::Fail(msg)
        };
        let mk = |name: &str| {
            Arc::new(SimpleMulticolorLed::new(
                name,
                &[LedColor::Red, LedColor::Green],
                255,
            ))
        };
        // Bad channel tables are refused (Linux rejects these too).
        let bad = Arc::new(SimpleMulticolorLed::new("test::bad", &[LedColor::Rgb], 255));
        let zero = Arc::new(SimpleMulticolorLed::new("test::zero", &[LedColor::Red], 0));
        if register_multicolor_led(bad).is_ok() || register_multicolor_led(zero).is_ok() {
            return fail("an invalid multicolor LED was accepted");
        }
        // A single-color LED and a multicolor one after it, of one name: each
        // has its own directory, and only the second has the colors.
        register_led(Arc::new(SimpleLed::onoff("test::twin-mc")) as Arc<dyn LedDevice>);
        let renamed = register_multicolor_led(mk("test::twin-mc"))
            .is_ok_and(|led| led.name() == "test::twin-mc_1");
        let class = narf_filesystem::sysfs::class_register("leds");
        let colors = |name| {
            class
                .get_child(name)
                .map(|kobj| kobj.has_attr("multi_intensity"))
        };
        if !renamed
            || lookup_multicolor_led("test::twin-mc").is_some()
            || lookup_multicolor_led("test::twin-mc_1").is_none()
            || colors("test::twin-mc") != Some(false)
            || colors("test::twin-mc_1") != Some(true)
        {
            return fail("a multicolor LED of a taken name was not given its own");
        }
        unregister_led("test::twin-mc_1");
        let _ = register_multicolor_led(mk("test::gone"));
        unregister_led("test::gone");
        if multicolor_led_count() != 0 || class.get_child("test::gone").is_some() {
            return fail("unregister left multicolor state behind");
        }
        crate::__reset_all_for_test();
        sysfs_reset();
        TestResult::Pass
    }
    kernel_test_in!("drivers/leds", smoke_led_multicolor_names_and_remove);

    // ── smoke 16: RGB LEDs are published as multicolor LEDs ─────────

    fn smoke_led_rgb_published_as_multicolor() -> TestResult {
        use crate::multicolor::{register_rgb_led, RgbLed, SimpleRgbLed};
        use crate::worker::{drain, submit_command, ACTION_SET_COLOR};
        crate::__reset_all_for_test();
        sysfs_reset();
        let rgb = Arc::new(SimpleRgbLed::new("test::rgb"));
        register_rgb_led(rgb.clone());
        let class = narf_filesystem::sysfs::class_register("leds");
        let fail = |msg| {
            crate::__reset_all_for_test();
            sysfs_reset();
            TestResult::Fail(msg)
        };
        let Some(kobj) = class.get_child("test::rgb") else {
            return fail("RGB LED not published in the LED class");
        };
        if read_attr(&kobj, "multi_index") != "red green blue\n"
            || read_attr(&kobj, "max_brightness") != "255\n"
        {
            return fail("RGB LED is not a red green blue multicolor LED");
        }
        // The BPF color command lands in sysfs, too.
        if !submit_command(0, ACTION_SET_COLOR, 0x00FF_8000) {
            return fail("mailbox rejected a color command");
        }
        drain();
        if read_attr(&kobj, "multi_intensity") != "255 128 0\n"
            || read_attr(&kobj, "brightness") != "255\n"
            || rgb.color() != (0xFF, 0x80, 0x00)
        {
            return fail("a color command did not show in sysfs");
        }
        // And a sysfs brightness write dims the RGB LED in its color.
        if !matches!(kobj.attr_store("brightness", b"0"), Some(Ok(()))) || rgb.color() != (0, 0, 0)
        {
            return fail("brightness 0 did not turn the RGB LED off");
        }
        crate::__reset_all_for_test();
        sysfs_reset();
        TestResult::Pass
    }
    kernel_test_in!("drivers/leds", smoke_led_rgb_published_as_multicolor);
}
