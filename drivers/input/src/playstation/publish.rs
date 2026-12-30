// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Copyright (c) 2020-2022 Sony Interactive Entertainment
// Linux sources for this file:
// - drivers/hid/hid-playstation.c (GPL-2.0-or-later)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v6.8/drivers/hid/hid-playstation.c
// Modified 2026-12-24: rewritten in Rust for NARF against its LED class and
// sysfs.
// Linux kernel credits: see LICENSES.md.

//! What a controller shows in sysfs: its LEDs, its battery and its versions.

use alloc::format;
use alloc::string::String;
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use core::fmt::Write as _;

use narf_drivers_leds::class::{register_led, unregister_led, LedDevice};
use narf_drivers_leds::multicolor::{register_multicolor_led, LedColor, MulticolorLed};
use narf_drivers_leds::triggers::Trigger;
use narf_filesystem::sysfs::class_glue::{class_device_virtual, class_device_with_parent};
use narf_filesystem::sysfs::{
    class_register, kobject_add_attr, kobject_add_uevent_attr, kobject_emit_uevent, Kobject,
};
use narf_filesystem::uevent::UeventAction;
use narf_input::hid_device::HidDevice;
use narf_lib::sync::IrqSafeSpinLock;

use super::report::Battery;
use super::{Fault, Pad};
use narf_lib::tcb_arena::TcbArc;

// ── LEDs ──────────────────────────────────────────────────────────────

/// `DS4_LIGHTBAR_MAX_BLINK`, in centiseconds.
const MAX_BLINK: u32 = 255;

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum Role {
    /// One of the white LEDs under a DualSense's touch pad.
    Player(u8),
    /// One channel of a DualShock 4's lightbar.
    Channel(u8),
    /// Whether that lightbar is on: "Compatible behavior with hid-sony, which
    /// used a dummy global LED to allow enabling/disabling the lightbar."
    Global,
}

struct Led {
    pad: Weak<Pad>,
    name: String,
    role: Role,
    trigger: IrqSafeSpinLock<Trigger>,
}

impl core::fmt::Debug for Led {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Led")
            .field("name", &self.name)
            .field("role", &self.role)
            .finish_non_exhaustive()
    }
}

impl LedDevice for Led {
    fn name(&self) -> &str {
        &self.name
    }

    fn max_brightness(&self) -> u32 {
        match self.role {
            Role::Channel(_) => 255,
            Role::Player(_) | Role::Global => 1,
        }
    }

    /// `dualsense_player_led_get_brightness`, `dualshock4_led_get_brightness`.
    fn brightness(&self) -> u32 {
        let Some(pad) = self.pad.upgrade() else {
            return 0;
        };
        let state = pad.state.lock();
        match self.role {
            Role::Player(at) => u32::from(state.players >> at & 1),
            Role::Channel(at) => u32::from(state.colour[usize::from(at)]),
            Role::Global => u32::from(state.lit),
        }
    }

    /// `dualsense_player_led_set_brightness`, `dualshock4_led_set_brightness`.
    fn set_brightness(&self, level: u32) {
        let Some(pad) = self.pad.upgrade() else {
            return;
        };
        pad.change(|state| match self.role {
            Role::Player(at) => {
                state.players = state.players & !(1 << at) | u8::from(level != 0) << at;
                state.changes.players = Some(state.players);
            }
            Role::Channel(at) => {
                state.colour[usize::from(at)] = level.min(255) as u8;
                state.show_colour();
            }
            Role::Global => {
                state.lit = level != 0;
                state.show_colour();
            }
        });
    }

    /// `dualshock4_led_set_blink`.
    fn blink_set(&self, on_ms: u32, off_ms: u32) -> bool {
        if self.role != Role::Global {
            return false;
        }
        let Some(pad) = self.pad.upgrade() else {
            return false;
        };
        let blink = if on_ms == 0 && off_ms == 0 {
            // "Default to 1 Hz (50 centiseconds on, 50 centiseconds off)."
            (50, 50)
        } else {
            let centiseconds = |ms: u32| (ms / 10).min(MAX_BLINK) as u8;
            (centiseconds(on_ms), centiseconds(off_ms))
        };
        pad.change(|state| state.changes.blink = Some(blink));
        true
    }

    fn current_trigger(&self) -> Trigger {
        self.trigger.lock().clone()
    }

    fn set_trigger(&self, trigger: Trigger) {
        *self.trigger.lock() = trigger;
    }
}

/// A DualSense's lightbar (`ps_lightbar_register`).
struct Lightbar {
    pad: Weak<Pad>,
    name: String,
}

impl core::fmt::Debug for Lightbar {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Lightbar")
            .field("name", &self.name)
            .finish_non_exhaustive()
    }
}

impl MulticolorLed for Lightbar {
    fn name(&self) -> &str {
        &self.name
    }

    fn channels(&self) -> &[LedColor] {
        &[LedColor::Red, LedColor::Green, LedColor::Blue]
    }

    fn max_brightness(&self) -> u32 {
        255
    }

    /// `dualsense_set_lightbar`.
    fn set_channels(&self, levels: &[u32]) {
        let (Some(pad), &[red, green, blue]) = (self.pad.upgrade(), levels) else {
            return;
        };
        let colour = [red, green, blue].map(|level| level.min(255) as u8);
        pad.change(|state| {
            state.colour = colour;
            state.changes.colour = Some(colour);
        });
    }
}

/// The LEDs a controller has in `/sys/class/leds`, by the names the class has.
pub(super) struct Lights(Vec<String>);

impl Lights {
    /// `ps_led_register` and `ps_lightbar_register`, for the LEDs of a pad
    /// whose input device is `input`.
    pub(super) fn new(pad: &Pad, input: &str) -> Self {
        // The class devices and their names are read in every domain.
        let _shared = narf_lib::shared_alloc::SharedAllocScope::enter();
        let mut names = Vec::new();
        let mut add = |name: String, role| {
            let led = register_led(narf_lib::sync::shared_arc(Led {
                pad: pad.this.clone(),
                name,
                role,
                trigger: IrqSafeSpinLock::new(Trigger::None),
            }));
            names.push(String::from(led.name()));
        };
        if !pad.model.is_dualsense() {
            // "Ideally would have been "<device_name>:<color>:indicator", but
            // that would break existing applications (e.g. Android)."
            for (at, colour) in (0..).zip(["red", "green", "blue"]) {
                add(format!("{input}:{colour}"), Role::Channel(at));
            }
            add(format!("{input}:global"), Role::Global);
            return Self(names);
        }
        for at in 0..5 {
            add(format!("{input}:white:player-{}", at + 1), Role::Player(at));
        }
        let name = format!("{input}:rgb:indicator");
        let lightbar = Lightbar {
            pad: pad.this.clone(),
            name,
        };
        if let Ok(class) = register_multicolor_led(narf_lib::sync::shared_arc(lightbar)) {
            names.push(String::from(class.name()));
            // As Linux has it from the start, whatever the colour then is:
            // no intensities, at full brightness.
            let _ = class.set_intensity(&[0; 3]);
            class.set_brightness(255);
        }
        Self(names)
    }
}

impl Drop for Lights {
    fn drop(&mut self) {
        for name in &self.0 {
            unregister_led(name);
        }
    }
}

// ── Battery ───────────────────────────────────────────────────────────

const SUPPLIES: &str = "power_supply";

/// `/sys/class/power_supply/ps-controller-battery-<address>`.
pub(super) struct Supply {
    node: TcbArc<Kobject>,
    parent: Option<TcbArc<Kobject>>,
}

impl Supply {
    /// `ps_device_register_battery`.
    pub(super) fn new(pad: &Pad, address: &str) -> Result<Self, Fault> {
        let name = format!("ps-controller-battery-{address}");
        let parent = narf_filesystem::hidraw::kobject_of(&pad.hid);
        let node = match &parent {
            Some(parent) => class_device_with_parent(parent, SUPPLIES, &name),
            None => class_device_virtual(SUPPLIES, &name),
        }
        .ok_or(Fault::BatteryName)?;

        // `ps_battery_get_property`. The battery outlives no controller, but
        // a file of it may.
        let pad = pad.this.clone();
        let read = move || {
            pad.upgrade()
                .map_or(Battery::UNREAD, |pad| pad.state.lock().battery)
        };
        kobject_add_attr(&node, "type", || String::from("Battery\n"));
        kobject_add_attr(&node, "present", || String::from("1\n"));
        kobject_add_attr(&node, "scope", || String::from("Device\n"));
        let battery = read.clone();
        kobject_add_attr(&node, "status", move || {
            format!("{}\n", battery().charge.text())
        });
        let battery = read.clone();
        kobject_add_attr(&node, "capacity", move || {
            format!("{}\n", battery().percent)
        });
        kobject_add_uevent_attr(&node, String::new());
        kobject_add_attr(&node, "uevent", move || {
            let battery = read();
            let mut env = format!("POWER_SUPPLY_NAME={name}\nPOWER_SUPPLY_TYPE=Battery\n");
            let _ = writeln!(env, "POWER_SUPPLY_STATUS={}", battery.charge.text());
            let _ = writeln!(env, "POWER_SUPPLY_PRESENT=1");
            let _ = writeln!(env, "POWER_SUPPLY_CAPACITY={}", battery.percent);
            let _ = writeln!(env, "POWER_SUPPLY_SCOPE=Device");
            env
        });
        kobject_emit_uevent(&node, UeventAction::Add);
        Ok(Self { node, parent })
    }
}

impl Drop for Supply {
    /// `power_supply_unregister`.
    fn drop(&mut self) {
        kobject_emit_uevent(&self.node, UeventAction::Remove);
        let name = self.node.name();
        class_register(SUPPLIES).remove_symlink(name);
        let glue = match &self.parent {
            Some(parent) => parent.get_child(SUPPLIES),
            None => narf_filesystem::sysfs::get_root()
                .get_child("devices")
                .and_then(|devices| devices.get_child("virtual"))
                .and_then(|devices| devices.get_child(SUPPLIES)),
        };
        if let Some(glue) = glue {
            glue.remove_child(name);
        }
        // `cleanup_glue_dir`
        if let Some(parent) = &self.parent {
            parent.remove_child(SUPPLIES);
        }
    }
}

/// `firmware_version` and `hardware_version` of the HID device
/// (`ps_device_groups`). They go with its directory.
pub(super) fn add_versions(hid: &Arc<HidDevice>, hardware: u32, firmware: u32) {
    if let Some(kobj) = narf_filesystem::hidraw::kobject_of(hid) {
        kobject_add_attr(&kobj, "firmware_version", move || {
            format!("{firmware:#010x}\n")
        });
        kobject_add_attr(&kobj, "hardware_version", move || {
            format!("{hardware:#010x}\n")
        });
    }
}
